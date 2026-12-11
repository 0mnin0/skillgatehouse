"""Optional code-quality stage using Semgrep (off by default).

This is a separate question from the main scan. The main scan asks "is this skill hostile?"; this stage asks
"does its code have common bugs that an attacker could use?" (SQL built from input, shell=True, unsafe
deserialisation, loops without an exit, TLS checks turned off). Its results are listed in their own section and
never change the traffic light or the exit code.

How it runs, and what it never does:
- Semgrep is an external program that the user installs. We call it with a fixed argument list (no shell), with
  metrics and the version check turned off, and with our own rules only (no registry download).
- Semgrep parses code; it does not run it. It only sees copies of the code files that the main scan already read,
  written into a fresh private folder. Links, archives and any Semgrep settings inside the skill are not copied.
- The rules below are our own and ship as Python data, so the package stays plain Python.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

from .textio import sanitize

LANG_BY_KIND = {"python": "python", "js": "js"}
MAX_TOTAL_BYTES = 20 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
TIMEOUT_SECONDS = 180

_LOOP_EXITS = ["break", "return", "return ...", "raise ...", "sys.exit(...)", "os._exit(...)", "exit(...)"]


def _no_exit(head: str) -> List[Dict[str, str]]:
    return [{"pattern-not": "%s\n  ...\n  %s\n" % (head, e)} for e in _LOOP_EXITS]


RULES: List[Dict] = [
    # ---------------------------------------------------------------- Python
    {"id": "QA-PY-001", "languages": ["python"], "severity": "WARNING",
     "message": "SQL text is built from variables. Use query parameters instead.",
     "metadata": {"title": "SQL built from input", "cwe": "CWE-89"},
     "patterns": [
         {"pattern-either": [{"pattern": 'f"..."'}, {"pattern": '"..." % $X'}, {"pattern": '"..." + $X'},
                             {"pattern": '"...".format(...)'}]},
         {"pattern-regex": r"(?is)\b(select\s.+?\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b"}]},
    {"id": "QA-PY-002", "languages": ["python"], "severity": "WARNING",
     "message": "A shell runs a command built at runtime. Pass a list of arguments without shell=True.",
     "metadata": {"title": "Shell command built from input", "cwe": "CWE-78"},
     "patterns": [
         {"pattern-either": [{"pattern": "subprocess.$F($CMD, ..., shell=True, ...)"},
                             {"pattern": "os.system($CMD)"}, {"pattern": "os.popen($CMD, ...)"}]},
         {"pattern-not": 'subprocess.$F("...", ..., shell=True, ...)'},
         {"pattern-not": 'os.system("...")'},
         {"pattern-not": 'os.popen("...", ...)'}]},
    {"id": "QA-PY-003", "languages": ["python"], "severity": "WARNING",
     "message": "Code is compiled or evaluated from a value known only at runtime.",
     "metadata": {"title": "Dynamic code evaluation", "cwe": "CWE-95"},
     "patterns": [
         {"pattern-either": [{"pattern": "eval($X, ...)"}, {"pattern": "exec($X, ...)"}, {"pattern": "compile($X, ...)"}]},
         {"pattern-not": 'eval("...", ...)'}, {"pattern-not": 'exec("...", ...)'}, {"pattern-not": 'compile("...", ...)'},
         {"pattern-not": "$RE.compile(...)"}]},
    {"id": "QA-PY-004", "languages": ["python"], "severity": "INFO",
     "message": "A file path comes straight from a function argument and is opened without being checked against a "
                "base folder. Make sure callers cannot reach files outside the intended folder (../).",
     "metadata": {"title": "Unchecked file path", "cwe": "CWE-22"},
     "mode": "taint",
     "pattern-sources": [{"patterns": [{"pattern-inside": "def $FN(..., $P, ...):\n  ...\n"}, {"pattern": "$P"}]}],
     "pattern-sanitizers": [{"pattern-either": [{"pattern": "os.path.basename(...)"}, {"pattern": "secure_filename(...)"},
                                                {"pattern": "os.path.realpath(...)"}, {"pattern": "$X.resolve(...)"}]}],
     "pattern-sinks": [{"pattern-either": [{"pattern": "open($PATH, ...)"}, {"pattern": "io.open($PATH, ...)"},
                                           {"pattern": "os.remove($PATH)"}, {"pattern": "os.unlink($PATH)"},
                                           {"pattern": "shutil.rmtree($PATH, ...)"}]}]},
    {"id": "QA-PY-005", "languages": ["python"], "severity": "WARNING",
     "message": "Loop has no exit (no break, return, raise or exit inside), so it can run forever.",
     "metadata": {"title": "Loop without exit", "cwe": "CWE-835"},
     "patterns": [{"pattern": "while True:\n  ...\n"}] + _no_exit("while True:")
                 + [{"pattern-not": "while 1:\n  ...\n"}]},
    {"id": "QA-PY-006", "languages": ["python"], "severity": "WARNING",
     "message": "Unsafe deserialisation: this format can run code while loading. Use JSON or yaml.safe_load.",
     "metadata": {"title": "Unsafe deserialisation", "cwe": "CWE-502"},
     "pattern-either": [{"pattern": "pickle.load(...)"}, {"pattern": "pickle.loads(...)"}, {"pattern": "cPickle.loads(...)"},
                        {"pattern": "marshal.loads(...)"}, {"pattern": "shelve.open(...)"}, {"pattern": "dill.loads(...)"},
                        {"pattern": "jsonpickle.decode(...)"},
                        {"patterns": [{"pattern": "yaml.load(...)"}, {"pattern-not": "yaml.load(..., Loader=yaml.SafeLoader, ...)"},
                                      {"pattern-not": "yaml.load(..., Loader=SafeLoader, ...)"},
                                      {"pattern-not": "yaml.load(..., Loader=yaml.CSafeLoader, ...)"}]},
                        {"pattern": "yaml.unsafe_load(...)"}]},
    {"id": "QA-PY-007", "languages": ["python"], "severity": "WARNING",
     "message": "TLS certificate checks are turned off, so a network attacker can read or change the traffic.",
     "metadata": {"title": "TLS verification disabled", "cwe": "CWE-295"},
     "pattern-either": [{"pattern": "requests.$M(..., verify=False, ...)"}, {"pattern": "httpx.$M(..., verify=False, ...)"},
                        {"pattern": "$S.request(..., verify=False, ...)"}, {"pattern": "ssl._create_unverified_context(...)"},
                        {"pattern": "urllib3.disable_warnings(...)"}, {"pattern": "$CTX.verify_mode = ssl.CERT_NONE"}]},
    {"id": "QA-PY-008", "languages": ["python"], "severity": "INFO",
     "message": "tempfile.mktemp is unsafe (another process can take the name first). Use mkstemp or NamedTemporaryFile.",
     "metadata": {"title": "Insecure temporary file", "cwe": "CWE-377"},
     "pattern": "tempfile.mktemp(...)"},
    {"id": "QA-PY-009", "languages": ["python"], "severity": "INFO",
     "message": "A server listens on every network interface or runs in debug mode, which exposes it to the local network.",
     "metadata": {"title": "Server exposed", "cwe": "CWE-668"},
     "pattern-either": [{"pattern": '$S.bind(("0.0.0.0", $P))'}, {"pattern": '$APP.run(..., host="0.0.0.0", ...)'},
                        {"pattern": "$APP.run(..., debug=True, ...)"}]},
    {"id": "QA-PY-010", "languages": ["python"], "severity": "INFO",
     "message": "Files are made writable for everyone.",
     "metadata": {"title": "World-writable permissions", "cwe": "CWE-732"},
     "pattern-either": [{"pattern": "os.chmod($P, 0o777)"}, {"pattern": "os.chmod($P, 0o666)"}, {"pattern": "os.chmod($P, 511)"}]},
    {"id": "QA-PY-011", "languages": ["python"], "severity": "INFO",
     "message": "Network call without a timeout can hang forever.",
     "metadata": {"title": "Request without timeout", "cwe": "CWE-400"},
     "patterns": [{"pattern-either": [{"pattern": "requests.$M(...)"}]},
                  {"metavariable-regex": {"metavariable": "$M", "regex": "^(get|post|put|patch|delete|head|request)$"}},
                  {"pattern-not": "requests.$M(..., timeout=$T, ...)"}]},
    # ---------------------------------------------------------------- JavaScript / TypeScript
    {"id": "QA-JS-001", "languages": ["js", "ts"], "severity": "WARNING",
     "message": "Code is evaluated from a value known only at runtime.",
     "metadata": {"title": "Dynamic code evaluation", "cwe": "CWE-95"},
     "pattern-either": [{"patterns": [{"pattern": "eval($X)"}, {"pattern-not": 'eval("...")'}]},
                        {"pattern": "new Function(...)"},
                        {"pattern": 'setTimeout("..." + $X, ...)'}, {"pattern": 'setInterval("..." + $X, ...)'},
                        {"pattern": "setTimeout(`...${$X}...`, ...)"}]},
    {"id": "QA-JS-002", "languages": ["js", "ts"], "severity": "WARNING",
     "message": "A shell runs a command built at runtime. Use execFile or spawn with an argument list.",
     "metadata": {"title": "Shell command built from input", "cwe": "CWE-78"},
     "patterns": [{"pattern-either": [{"pattern": "$CP.exec($CMD, ...)"}, {"pattern": "$CP.execSync($CMD, ...)"},
                                      {"pattern": "exec($CMD, ...)"}, {"pattern": "execSync($CMD, ...)"}]},
                  {"pattern-not": '$CP.exec("...", ...)'}, {"pattern-not": '$CP.execSync("...", ...)'},
                  {"pattern-not": 'exec("...", ...)'}, {"pattern-not": 'execSync("...", ...)'},
                  {"pattern-not": "$RE.exec($S)"}]},
    {"id": "QA-JS-003", "languages": ["js", "ts"], "severity": "WARNING",
     "message": "SQL text is built from variables. Use query parameters instead.",
     "metadata": {"title": "SQL built from input", "cwe": "CWE-89"},
     "patterns": [{"pattern-either": [{"pattern": "`...${$X}...`"}, {"pattern": '"..." + $X'}]},
                  {"pattern-regex": r"(?is)\b(select\s.+?\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b"}]},
    {"id": "QA-JS-004", "languages": ["js", "ts"], "severity": "WARNING",
     "message": "TLS certificate checks are turned off, so a network attacker can read or change the traffic.",
     "metadata": {"title": "TLS verification disabled", "cwe": "CWE-295"},
     "pattern-either": [{"pattern": "{..., rejectUnauthorized: false, ...}"},
                        {"pattern": 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"'}]},
    {"id": "QA-JS-005", "languages": ["js", "ts"], "severity": "WARNING",
     "message": "Loop has no exit (no break, return or throw inside), so it can run forever.",
     "metadata": {"title": "Loop without exit", "cwe": "CWE-835"},
     "patterns": [{"pattern": "while (true) { ... }"},
                  {"pattern-not": "while (true) { ... break; ... }"}, {"pattern-not": "while (true) { ... return; ... }"},
                  {"pattern-not": "while (true) { ... return $X; ... }"}, {"pattern-not": "while (true) { ... throw $E; ... }"},
                  {"pattern-not": "while (true) { ... process.exit(...); ... }"}]},
]

TITLES = {r["id"]: r["metadata"]["title"] for r in RULES}
SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def find_semgrep(explicit: Optional[str] = None) -> Optional[str]:
    if explicit:
        return explicit if os.path.isfile(explicit) and os.access(explicit, os.X_OK) else None
    return shutil.which("semgrep")


def _semgrep_env(home: str) -> Dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "LANG": "C.UTF-8",
           "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_FORCE_COLOR": "",
           "NO_COLOR": "1", "XDG_CONFIG_HOME": home, "XDG_CACHE_HOME": home}
    for k in ("SYSTEMROOT", "TMPDIR", "TEMP", "TMP"):  # Windows needs SYSTEMROOT; temp folders are harmless
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def run(files: Dict[str, Tuple[str, bytes]], semgrep: Optional[str] = None, timeout: int = TIMEOUT_SECONDS) -> Dict:
    """Run Semgrep over copies of `files` (relative path -> (kind, bytes)). Returns the report section (never raises)."""
    out: Dict = {"tool": "semgrep", "status": "ok", "files": 0, "findings": [], "note":
                 "Code quality only. These findings do not change the result or the exit code."}
    exe = find_semgrep(semgrep)
    if exe is None:
        out["status"] = "not-installed"
        out["message"] = "Semgrep was not found. Install it (for example 'pipx install semgrep') or pass --semgrep PATH."
        return out
    if not files:
        out["status"] = "no-code"
        return out
    work = tempfile.mkdtemp(prefix="sa-quality-")
    try:
        os.chmod(work, 0o700)
        src = os.path.join(work, "src")
        home = os.path.join(work, "home")
        os.makedirs(src, mode=0o700)
        os.makedirs(home, mode=0o700)
        names: Dict[str, str] = {}
        total = 0
        for i, (rel, (kind, data)) in enumerate(sorted(files.items())):
            if total + len(data) > MAX_TOTAL_BYTES:
                out["skipped_for_size"] = len(files) - i
                break
            low = rel.lower()
            ext = ".py" if kind == "python" else next((e for e in (".tsx", ".ts", ".mts", ".cts", ".jsx") if low.endswith(e)), ".js")
            name = "f%05d%s" % (i, ext)  # neutral names: nothing from the skill decides where a file lands
            with open(os.path.join(src, name), "wb") as fh:
                fh.write(data)
            names[name] = rel
            total += len(data)
        out["files"] = len(names)
        rules = os.path.join(work, "rules.json")
        with open(rules, "w", encoding="utf-8") as fh:
            json.dump({"rules": RULES}, fh)
        argv = [exe, "scan", "--config", rules, "--json", "--metrics=off", "--disable-version-check", "--quiet",
                "--no-git-ignore", "--timeout", "20", "--max-target-bytes", str(MAX_FILE_BYTES), "--jobs", "1", src]
        try:
            p = subprocess.run(argv, cwd=work, env=_semgrep_env(home), stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            out["status"] = "timeout"
            return out
        except OSError as e:
            out["status"] = "error"
            out["message"] = "Semgrep could not be started: %s" % e.strerror
            return out
        try:
            data = json.loads(p.stdout.decode("utf-8", "replace") or "{}")
        except ValueError:
            out["status"] = "error"
            out["message"] = "Semgrep returned no readable result (exit code %d)." % p.returncode
            return out
        try:
            ver = subprocess.run([exe, "--version", "--disable-version-check"], env=_semgrep_env(home), cwd=work,
                                 stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
            out["version"] = sanitize(ver.stdout.decode("utf-8", "replace").strip().splitlines()[-1], 40) if ver.stdout else None
        except (OSError, subprocess.TimeoutExpired, IndexError):
            out["version"] = None
        if data.get("errors"):
            out["errors"] = len(data["errors"])
        seen = set()
        for r in data.get("results", [])[:500]:
            rid = str(r.get("check_id", "")).rsplit(".", 1)[-1]
            if rid not in TITLES:
                continue
            fname = os.path.basename(str(r.get("path", "")))
            rel = names.get(fname)
            if rel is None:
                continue
            line = int((r.get("start") or {}).get("line") or 0)
            key = (rid, rel, line)
            if key in seen:
                continue
            seen.add(key)
            extra = r.get("extra") or {}
            out["findings"].append({
                "rule_id": rid, "severity": SEVERITY.get(str(extra.get("severity", "")).upper(), "low"),
                "title": TITLES[rid], "message": sanitize(str(extra.get("message", "")), 300), "file": rel, "line": line,
                "cwe": next((r_["metadata"]["cwe"] for r_ in RULES if r_["id"] == rid), None)})
        out["findings"].sort(key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f["severity"]], f["file"], f["line"]))
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)
