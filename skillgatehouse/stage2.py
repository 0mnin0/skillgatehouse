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

    def add(self, rid, sev, cat, title, why, line, detail=""):
        self.hits.append((rid, sev, cat, title, why, line, detail))

    def cap(self, name, line, detail):
        self.caps.setdefault(name, []).append((line, detail))


def _line(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def analyze_stage2(rel: str, text: str, kind: str) -> S2Result:
    r = S2Result()
    base = posixpath.basename(rel).lower()
    low_rel = rel.lower()
    if base == "package.json":
        _package_json(r, text)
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


def _workflow(r: S2Result, text: str):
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
