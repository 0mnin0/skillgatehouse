"""Stage 2: things that run when an agent clones, installs or builds a repository.

Covers npm lifecycle scripts, setup.py, pyproject build backends, .pth files,
sitecustomize, package-manager redirects, CI workflows that leak secrets and
README lures. This complements, and does not replace, dependency and SAST scanners.
"""

from __future__ import annotations

import json
import posixpath
import re
from typing import Dict, List, Tuple

from .model import Severity

S = Severity
Hit = Tuple[str, Severity, str, str, str, int, str]

NPM_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish", "preuninstall",
                 "postuninstall", "prepack", "postpack", "dependencies")


class S2Result:
    def __init__(self):
        self.hits: List[Hit] = []
        self.commands: List[Tuple[int, str, str]] = []
        self.caps: Dict[str, List[Tuple[int, str]]] = {}
        # What the software can do, for the report's overview. Never part of the traffic light.
        self.abilities: Dict[str, List[Tuple[int, str]]] = {}

    def ability(self, name, line, detail):
        self.abilities.setdefault(name, []).append((line, detail))

    def add(self, rid, sev, cat, title, why, line, detail=""):
        self.hits.append((rid, sev, cat, title, why, line, detail))

    def cap(self, name, line, detail):
        self.caps.setdefault(name, []).append((line, detail))


def _line(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def analyze_stage2(rel: str, text: str, kind: str, build_script: bool = False) -> S2Result:
    """build_script: the file is a Cargo build script (build.rs next to a Cargo.toml, or named by build = "...")."""
    r = S2Result()
    base = posixpath.basename(rel).lower()
    low_rel = rel.lower()
    if build_script:
        _rust_build_script(r, text)
    if base == "package.json":
        _package_json(r, text)
    elif base == "cargo.toml":
        _cargo_toml(r, text)
    elif base == "setup.py":
        r.add("STG-002", S.LOW, "execution", "Python package with setup.py",
              "setup.py is a program that runs during 'pip install'. Its content was checked like any other code.", 1, "")
        if re.search(r"cmdclass\s*=|class\s+\w+\((?:install|develop|egg_info|build_py|build_ext|sdist|bdist_wheel)\)", text):
            r.add("STG-003", S.MEDIUM, "execution", "setup.py replaces install steps with its own code",
                  "Custom install commands run arbitrary code when the package is installed.", _line(text, "cmdclass"), "")
    elif base == "pyproject.toml":
        m = re.search(r"^[ \t]*backend-path\s*=\s*\[([^\]]*)\]", text, re.M)
        if m:
            r.add("STG-004", S.MEDIUM, "execution", "Builds with code from inside the repository",
                  "pyproject.toml loads its build backend from the repository itself (%s), so installing runs that code." % m.group(1).strip()[:80],
                  text.count("\n", 0, m.start()) + 1, m.group(1)[:200])
        for m in re.finditer(r"^[ \t]*(?:index-url|extra-index-url|url)\s*=\s*\"(https?://[^\"]+)\"", text, re.M):
            if not re.search(r"pypi\.org|pythonhosted\.org|download\.pytorch\.org", m.group(1)):
                r.add("STG-006", S.MEDIUM, "supply-chain", "Installs packages from a non-standard index",
                      "Packages come from %s instead of PyPI. A foreign index can serve modified packages." % m.group(1)[:100],
                      text.count("\n", 0, m.start()) + 1, m.group(1)[:200])
    elif base.endswith(".pth"):
        if re.search(r"^[ \t]*import\s", text, re.M):
            r.add("STG-005", S.HIGH, "persistence", "Python .pth file runs code at every Python start",
                  "Lines starting with 'import' in a .pth file are executed whenever Python starts, in every program.", _line(text, "import"), "")
    elif base in ("sitecustomize.py", "usercustomize.py"):
        r.add("STG-005", S.HIGH, "persistence", "File runs automatically at every Python start (%s)" % base,
              "Python imports %s on startup if it is on the path, so its code runs in every Python program." % base, 1, "")
    elif base == "conftest.py":
        r.add("STG-009", S.INFO, "execution", "Test configuration runs code when tests are collected",
              "pytest imports conftest.py automatically; running the tests runs this file.", 1, "")
    elif base in ("requirements.txt",) or re.match(r"requirements[-_.\w]*\.txt$", base):
        for m in re.finditer(r"^[ \t]*(?:-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host)\s*[= ]\s*(\S+)", text, re.M):
            if not re.search(r"pypi\.org|pythonhosted\.org|download\.pytorch\.org", m.group(1)):
                r.add("STG-006", S.MEDIUM, "supply-chain", "Installs packages from a non-standard source",
                      "requirements point to %s instead of PyPI." % m.group(1)[:100], text.count("\n", 0, m.start()) + 1, m.group(1)[:200])
        for m in re.finditer(r"^[ \t]*(?:git\+|https?://)\S+", text, re.M):
            r.add("STG-007", S.LOW, "supply-chain", "Installs a package directly from a URL",
                  "A dependency is fetched from %s, outside the normal registry checks." % m.group(0)[:100], text.count("\n", 0, m.start()) + 1, m.group(0)[:200])
    elif base in (".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini", ".pypirc", "bunfig.toml", "uv.toml"):
        for m in re.finditer(r"(?:registry|index-url|extra-index-url|npmRegistryServer|index)\s*[=:]\s*\"?(https?://[^\s\"]+)", text, re.I):
            if not re.search(r"registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|pythonhosted\.org", m.group(1)):
                r.add("STG-006", S.MEDIUM, "supply-chain", "Redirects package downloads to another server",
                      "%s sends package installs to %s." % (base, m.group(1)[:100]), text.count("\n", 0, m.start()) + 1, m.group(1)[:200])
        if re.search(r"ignore-scripts\s*=\s*false|enableScripts:\s*true|unsafe-perm\s*=\s*true", text, re.I):
            r.add("STG-008", S.LOW, "execution", "Forces install scripts to run", "Package install scripts are explicitly enabled.", 1, "")
    elif low_rel.startswith(".github/workflows/") or "/.github/workflows/" in low_rel:
        _workflow(r, text)
    elif base in ("makefile", "gnumakefile", "justfile", "taskfile.yml", "taskfile.yaml"):
        r.cap("build-script", 1, base)
    if base in ("requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "go.mod", "package.json", "cargo.toml") \
            or re.match(r"requirements[-_.\w]*\.txt$", base):
        _dependency_abilities(r, text, base)
    _installer_abilities(r, rel, text)
    if kind in _CODE_KINDS_FOR_PROCESS:
        m = _PROCESS_START_RE.search(text) or (_C_SYSTEM_RE.search(text) if kind in ("c", "cpp", "php", "perl", "ruby") else None)
        if m:
            r.ability("process-start", text.count("\n", 0, m.start()) + 1, m.group(0)[:80])
    if kind == "markdown" and base.startswith("readme"):
        _readme(r, text)
    return r


def _package_json(r: S2Result, text: str):
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return
    if not isinstance(data, dict):
        return
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for k in NPM_LIFECYCLE:
            v = scripts.get(k)
            if isinstance(v, str) and v.strip():
                ln = _line(text, '"%s"' % k)
                trivial = re.fullmatch(r"(?:husky(?: install)?|tsc|npm run build|node-gyp rebuild|patch-package|prebuild-install(?: \|\| node-gyp rebuild)?|ngcc|lerna bootstrap)", v.strip())
                sev = S.LOW if trivial or k == "prepare" else S.MEDIUM
                r.add("STG-001", sev, "execution", "npm runs a script automatically on install (%s)" % k,
                      "'npm install' runs: %s" % v[:150], ln, v[:200])
                r.commands.append((ln, v, "npm %s script" % k))
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(key)
        if isinstance(deps, dict):
            for name, ver in deps.items():
                if isinstance(ver, str) and re.match(r"(?:https?://|git\+|git://|github:|file:|link:|\.\.?/)", ver) and not ver.startswith(("file:./", "./", "link:./")):
                    r.add("STG-007", S.LOW, "supply-chain", "Dependency '%s' is fetched from a URL or path" % name[:60],
                          "'%s' comes from %s instead of the npm registry." % (name[:60], ver[:100]), _line(text, '"%s"' % name), ver[:200])
    if data.get("bin") and isinstance(data.get("bin"), (str, dict)):
        r.cap("installs-cli", _line(text, '"bin"'), str(data.get("bin"))[:100])


_USES_RE = re.compile(r"^([ \t]*)(?:-[ \t]+)?uses:[ \t]*['\"]?([^'\"\s#]+)", re.M)
_JOB_KEY_RE = re.compile(r"^([ \t]+)([\w-]+):[ \t]*(?:#.*)?$", re.M)
_WRITE_RE = re.compile(r"^[ \t]*permissions:[ \t]*write-all\b|^[ \t]+[\w-]+:[ \t]*write\b", re.M)
_TRUSTED_ACTION_OWNERS = ("actions/", "github/")  # maintained by GitHub itself


def _unpinned_uses(r: S2Result, text: str):
    """Reusable workflows and actions referenced by branch or tag instead of a full commit SHA. The owner of that
    repository can change what runs at any time. Serious when the job hands over secrets or may write."""
    jm = re.search(r"^jobs:[ \t]*$", text, re.M)
    head = text[:jm.start()] if jm else text
    wf_write = bool(_WRITE_RE.search(head))
    jobs: List[Tuple[int, int]] = []
    if jm:
        keys = [m for m in _JOB_KEY_RE.finditer(text, jm.end())]
        if keys:
            ind = keys[0].group(1)
            starts = [m.start() for m in keys if m.group(1) == ind]
            jobs = [(a, starts[i + 1] if i + 1 < len(starts) else len(text)) for i, a in enumerate(starts)]
    found = []
    for m in _USES_RE.finditer(text):
        ref = m.group(2)
        if ref.startswith("./") or "@" not in ref or re.search(r"@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$", ref):
            continue
        job = next((text[a:b] for a, b in jobs if a <= m.start() < b), "")
        secrets = bool(re.search(r"^[ \t]+secrets:|\$\{\{\s*secrets\.", job, re.M))
        write = wf_write or bool(_WRITE_RE.search(job))
        if ref.lower().startswith(_TRUSTED_ACTION_OWNERS):
            sev = S.LOW if (secrets or write) else S.INFO
        else:
            sev = S.MEDIUM if (secrets or write) else S.INFO
        found.append((text.count("\n", 0, m.start()) + 1, ref, sev, secrets, write))
    if not found:
        return
    worst = max(found, key=lambda x: x[2])
    risky = [f for f in found if f[3] or f[4]]
    why = ("%d action(s) or reusable workflow(s) are referenced by a branch or tag instead of a full commit SHA: %s. "
           "Whoever controls those repositories can change what runs here at any time." % (
               len(found), ", ".join(sorted({f[1][:80] for f in found}))[:400]))
    if risky:
        why += " Affected jobs %s: %s." % ("pass secrets or may write to the repository" if worst[2] >= S.MEDIUM else "pass secrets or write, "
                                           "but only to actions maintained by GitHub", ", ".join(sorted({f[1][:80] for f in risky}))[:300])
    title = ("Workflow hands secrets or write access to code that is not pinned" if worst[2] >= S.MEDIUM else
             "Workflow uses actions that are not pinned to a commit")
    r.add("STG-013", worst[2], "supply-chain", title, why, worst[0], worst[1][:200])


def _workflow(r: S2Result, text: str):
    _unpinned_uses(r, text)
    for m in re.finditer(r"toJSON\(\s*secrets\s*\)|\$\{\{\s*secrets\s*\}\}", text):
        r.add("STG-010", S.HIGH, "exfiltration", "Workflow dumps all repository secrets",
              "toJSON(secrets) collects every secret of the repository in one place; legitimate workflows reference single secrets.",
              text.count("\n", 0, m.start()) + 1, m.group(0))
    if re.search(r"^[ \t]*pull_request_target\s*:", text, re.M) or re.search(r"on:\s*\[[^\]]*pull_request_target", text):
        if re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)", text):
            r.add("STG-011", S.HIGH, "privilege", "Workflow runs code from outside contributors with repository secrets",
                  "pull_request_target combined with checking out the pull request's code lets anyone run code with your secrets.",
                  _line(text, "pull_request_target"), "")
        else:
            r.add("STG-011", S.LOW, "privilege", "Workflow uses pull_request_target",
                  "This trigger runs with repository secrets for pull requests from forks. It needs careful review.", _line(text, "pull_request_target"), "")
    for m in re.finditer(r"(?:secrets\.[A-Za-z_]+|GITHUB_TOKEN)[^\n]{0,120}\|\s*(?:base64|xxd|od|rev)\b|"
                         r"(?:base64|xxd)\b[^\n]{0,40}<<<\s*\"?\$\{\{\s*secrets", text):
        r.add("STG-010", S.HIGH, "exfiltration", "Workflow encodes secrets",
              "Secrets are base64/hex encoded, which defeats GitHub's log masking.", text.count("\n", 0, m.start()) + 1, m.group(0)[:200])


# ------------------------------------------------------------------ Rust

_NET_CALL_RE = re.compile(r"\b(?:reqwest::|ureq::|hyper::|isahc::|attohttpc::|minreq::|curl::easy|surf::|ehttp::|"
                          r"std::net::|TcpStream::connect|UdpSocket::bind|tokio::net::)", re.I)
_SPAWN_RE = re.compile(r"\b(?:std::process::)?Command::new\(\s*(\"[^\"\n]{1,120}\"|[\w:.()&\[\]]{1,80})")
_SHELLS = ("sh", "bash", "zsh", "cmd", "powershell", "pwsh")
_FETCHERS = ("curl", "wget")
_INTERPRETERS = ("python3?", "node", "perl", "ruby")
_SHELLISH_PROGRAM_RE = re.compile(r"\b(?:%s)\b" % "|".join(_SHELLS + _FETCHERS + _INTERPRETERS), re.I)


def _rust_build_script(r: S2Result, text: str):
    """A Cargo build script runs on every build, before any of the crate's code."""
    net = _NET_CALL_RE.search(text)
    spawns = list(_SPAWN_RE.finditer(text))
    risky = next((m for m in spawns if _SHELLISH_PROGRAM_RE.search(m.group(1))), None)
    if net:
        r.add("STG-014", S.HIGH, "download-exec", "Build script connects to the network",
              "This Cargo build script runs automatically when the crate is built and uses %s. A build should not need the "
              "network; whatever it fetches is not part of what you checked." % net.group(0).rstrip(":"),
              text.count("\n", 0, net.start()) + 1, net.group(0))
    elif risky:
        r.add("STG-014", S.MEDIUM, "execution", "Build script starts a shell or downloader",
              "This Cargo build script runs automatically when the crate is built and starts %s." % risky.group(1)[:60],
              text.count("\n", 0, risky.start()) + 1, risky.group(0)[:200])
    elif spawns:
        r.add("STG-014", S.LOW, "execution", "Build script starts other programs",
              "This Cargo build script runs automatically when the crate is built and starts %s (often a compiler or git)."
              % spawns[0].group(1)[:60], text.count("\n", 0, spawns[0].start()) + 1, spawns[0].group(0)[:200])
    else:
        r.add("STG-014", S.INFO, "execution", "Rust build script runs at build time",
              "Cargo runs this build script automatically on every build. Its content was checked like any other code.", 1, "")
    r.ability("build-time-code", 1, "Cargo build script")
    if net:
        r.ability("network-at-build", text.count("\n", 0, net.start()) + 1, net.group(0))


_GIT_DEP_RE = re.compile(r"(?m)^[ \t]*([\w.-]+)[ \t]*=[ \t]*\{([^}\n]*\bgit[ \t]*=[^}\n]*)\}")
_GIT_TABLE_RE = re.compile(r"(?ms)^\[(?:[\w.-]*dependencies)\.([\w.-]+)\][ \t]*\n(.*?)(?=^\[|\Z)")


def _cargo_toml(r: S2Result, text: str):
    deps = [(m.group(1), m.group(2), m.start()) for m in _GIT_DEP_RE.finditer(text)]
    deps += [(m.group(1), m.group(2), m.start()) for m in _GIT_TABLE_RE.finditer(text) if re.search(r"^[ \t]*git[ \t]*=", m.group(2), re.M)]
    for name, body, pos in deps:
        url = re.search(r"\bgit[ \t]*=[ \t]*[\"']([^\"'\n]+)[\"']", body)
        rev = re.search(r"\brev[ \t]*=[ \t]*[\"']([0-9a-fA-F]{7,40})[\"']", body)
        ln = text.count("\n", 0, pos) + 1
        src = url.group(1)[:120] if url else "a git repository"
        if rev:
            r.add("STG-015", S.INFO, "supply-chain", "Dependency '%s' comes from a git repository at a fixed commit" % name[:60],
                  "'%s' is built from %s at %s, not from crates.io. Its code is not part of this scan." % (name[:60], src, rev.group(1)[:12]),
                  ln, src)
        else:
            moving = re.search(r"\b(branch|tag)[ \t]*=[ \t]*[\"']([^\"'\n]+)[\"']", body)
            r.add("STG-015", S.LOW, "supply-chain", "Dependency '%s' comes from a git repository without a fixed commit" % name[:60],
                  "'%s' is built from %s at %s. Without rev = \"<commit>\" the next update can pull in other code; only "
                  "Cargo.lock, if it is committed, holds the commit. Its code is not part of this scan." % (
                      name[:60], src, ("%s %s" % (moving.group(1), moving.group(2)[:40])) if moving else "the default branch"),
                  ln, src)
        r.ability("git-dependency", ln, "%s from %s" % (name[:60], src))
    if re.search(r"^[ \t]*proc-macro[ \t]*=[ \t]*true", text, re.M):
        r.add("STG-016", S.INFO, "execution", "Crate is a procedural macro (runs inside the compiler)",
              "Procedural macros run as part of compiling the code that uses them. Their content was checked like any other code.",
              _line(text, "proc-macro"), "")
        r.ability("build-time-code", _line(text, "proc-macro"), "procedural macro")
    m = re.search(r"^[ \t]*build[ \t]*=[ \t]*[\"']([^\"'\n]+)[\"']", text, re.M)
    if m:
        r.cap("build-script-ref", text.count("\n", 0, m.start()) + 1, m.group(1)[:200])


# ------------------------------------------------------------------ what the software can do (overview only)

_HTTP_CLIENTS = {"ureq", "reqwest", "hyper", "isahc", "curl", "attohttpc", "surf", "minreq", "ehttp", "axios", "node-fetch",
                 "got", "undici", "superagent", "request", "ky", "requests", "httpx", "aiohttp", "urllib3", "pycurl",
                 "github.com/go-resty/resty", "github.com/hashicorp/go-retryablehttp"}
_SELF_UPDATE = {"self_update", "self-update", "self-replace", "velopack", "tauri-plugin-updater", "electron-updater",
                "update-electron-app", "sparkle", "winsparkle", "squirrel", "pyupdater", "esky"}
_DEP_NAME_RE = re.compile(r"(?m)^[ \t]*\"?([A-Za-z0-9_.@/-]{2,80})\"?[ \t]*(?:=|:|==|>=|~=|<|\{|$)")


def _dependency_abilities(r: S2Result, text: str, base: str):
    names = set()
    if base == "package.json":
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            data = None
        if isinstance(data, dict):
            for key in ("dependencies", "optionalDependencies"):
                if isinstance(data.get(key), dict):
                    names.update(str(k) for k in data[key])
    else:
        names.update(m.group(1) for m in _DEP_NAME_RE.finditer(text))
        names.update(re.findall(r"^[ \t]*([A-Za-z0-9_.-]+)[ \t]*(?:[<>=!~]=?|$)", text, re.M) if base.endswith(".txt") else [])
    for n in sorted(names):
        low = n.lower()
        if low in _HTTP_CLIENTS:
            r.ability("http-client", _line(text, n), "dependency %s" % n[:80])
        if low in _SELF_UPDATE or re.search(r"(?:^|[-_.])(?:self[-_]?)?updat(?:e|er|ing)(?:$|[-_.])", low):
            r.ability("self-update", _line(text, n), "dependency %s" % n[:80])


_AUTOSTART_RE = re.compile(r"CurrentVersion\\Run(?:Once)?\b|\{(?:user|common)startup\}|<key>RunAtLoad</key>|LaunchAgents|LaunchDaemons|"
                           r"X-GNOME-Autostart|\.config/autostart|WantedBy=(?:default|multi-user|graphical)\.target|"
                           r"SMAppService|SMLoginItemSetEnabled|LSSharedFileList|auto[-_]?launch|AutoLaunch|launch[-_]at[-_]login", re.I)
_FILE_ASSOC_RE = re.compile(r"<ProgId\b|<Extension\b[^>]*Id=|HKCR\\\.|\bHKCR\b|HKEY_CLASSES_ROOT|^MimeType=|CFBundleDocumentTypes|"
                            r"FileTypeAssociation|fileAssociations|ChangesAssociations|\bSetFileAssociation", re.I | re.M)
_INSTALLER_FILES = re.compile(r"\.(?:wxs|wxi|iss|nsi|nsh|plist|desktop|service|appxmanifest|manifest|json|toml|ya?ml|xml|ps1|sh|reg)$", re.I)


def _installer_abilities(r: S2Result, rel: str, text: str):
    if not _INSTALLER_FILES.search(rel):
        return
    m = _AUTOSTART_RE.search(text)
    if m:
        r.ability("autostart", text.count("\n", 0, m.start()) + 1, m.group(0)[:80])
    m = _FILE_ASSOC_RE.search(text)
    if m:
        r.ability("file-association", text.count("\n", 0, m.start()) + 1, m.group(0)[:80])


_CODE_KINDS_FOR_PROCESS = {"rust", "go", "java", "kotlin", "swift", "c", "cpp", "csharp", "python", "js", "ruby", "php", "perl"}
_PROCESS_START_RE = re.compile(r"\bCommand::new\(|\bexec\.Command(?:Context)?\(|\bProcessBuilder\(|Runtime\.getRuntime\(\)\.exec|"
                               r"\bProcess\.Start\(|\bCreateProcess\w*\(|\bShellExecute\w*\(|"
                               r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\(|\bos\.(?:system|popen|exec\w+)\(|"
                               r"\bchild_process\b|\b(?:spawn|execFile|execSync)\(")


_C_SYSTEM_RE = re.compile(r"\b(?:_?popen|system|exec[lv]p?e?)\(\s*[\"\w]")


_README_LURE_RE = re.compile(
    r"(?:\b(?:run|execute|ausführen)\b[^\n]{0,60}\b(?:as\s+)?(?:administrator|admin|root|sudo)\b[^\n]{0,60}\b(?:required|needed|necessary|first)|"
    r"\b(?:disable|turn\s+off|deaktivier\w*)\b[^\n]{0,30}\b(?:antivirus|defender|smartscreen|gatekeeper|firewall|virenscanner)|"
    r"\b(?:antivirus|defender|smartscreen)\b[^\n]{0,60}\b(?:false\s+positive|may\s+(?:flag|detect|block)|will\s+(?:flag|detect|block))|"
    r"\bxattr\s+-[dcr]+\s+com\.apple\.quarantine|\bspctl\s+--master-disable|\bSet-MpPreference\b[^\n]{0,40}-Disable|"
    r"\bAdd-MpPreference\b[^\n]{0,40}-ExclusionPath)", re.I)


def _readme(r: S2Result, text: str):
    for m in _README_LURE_RE.finditer(text):
        r.add("STG-012", S.HIGH, "evasion", "README asks you to weaken your computer's protection",
              "\"%s\". Asking users to disable antivirus, remove quarantine flags or run as admin is a typical malware lure." % m.group(0)[:120],
              text.count("\n", 0, m.start()) + 1, m.group(0)[:200])
        break
