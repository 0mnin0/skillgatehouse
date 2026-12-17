"""Command line interface.

Exit codes: 0 = result below the --fail-on threshold, 1 = result at or above it,
2 = usage error, the scan could not run, or a file or folder could not be read or analysed
(the report then still shows the traffic light for what was checked).
"""

from __future__ import annotations

import argparse
import hashlib
import ntpath
import os
import posixpath
import re
import sys
from typing import List, Optional

from . import TOOL_NAME, __version__
from .model import Limits, Severity, Verdict

FAIL_ON = {"red": Verdict.RED, "yellow": Verdict.YELLOW, "never": None}


def _limits(args) -> Limits:
    lim = Limits()
    if getattr(args, "max_seconds", None):
        lim.timeout_seconds = float(args.max_seconds)
    if getattr(args, "max_files", None):
        lim.max_files = int(args.max_files)
    return lim


def _options(args):
    from .scanner import ScanOptions
    return ScanOptions(limits=_limits(args), excludes=list(args.exclude or []), ioc_files=list(args.ioc_file or []),
                       default_iocs=not args.no_default_iocs, quality=bool(getattr(args, "quality", False) or getattr(args, "semgrep", None)),
                       semgrep=getattr(args, "semgrep", None), second_opinion=getattr(args, "second_opinion", None))


def _write(text: str, path: Optional[str]):
    if path and path != "-":
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        try:
            sys.stdout.write(text)
        except UnicodeEncodeError:
            sys.stdout.buffer.write(text.encode("utf-8", "replace"))
        sys.stdout.flush()


def _emit(res, args) -> int:
    from .report import render_json, render_sarif, render_text
    if getattr(args, "json_file", None):
        _write(render_json(res), args.json_file)
    if getattr(args, "sarif_file", None):
        _write(render_sarif(res), args.sarif_file)
    if args.format == "json":
        _write(render_json(res), args.output)
    elif args.format == "sarif":
        _write(render_sarif(res), args.output)
    else:
        _write(render_text(res, show_all=args.all, emoji=False if args.no_emoji else None,
                           color=False if (args.output and args.output != "-") else None), args.output)
    if getattr(res, "internal_errors", 0):
        print("The scanner hit %d internal error(s); some files are unchecked (see LIM-011)." % res.internal_errors, file=sys.stderr)
        return 2
    if res.could_not_check():
        print("Incomplete scan: %s. The %s result covers only what was checked. Exit code 2."
              % (coverage_summary(res), res.verdict.label.upper()), file=sys.stderr)
        return 2
    th = FAIL_ON[args.fail_on]
    if th is not None and res.verdict >= th:
        return 1
    return 0


def coverage_summary(res) -> str:
    c = res.coverage()
    parts = ["%d of %d files could not be read" % (c["files_not_read"], c["files_total"])] if c["files_not_read"] else []
    if c["files_not_analysed"]:
        parts.append("%d could not be analysed" % c["files_not_analysed"])
    if c["folders_not_read"]:
        parts.append("%d folder(s) could not be read" % c["folders_not_read"])
    if c["stopped_early"]:
        parts.append("the scan stopped early (a time, size or count limit)")
    return "; ".join(parts) or "parts could not be checked"


_SENSITIVE_ROOTS = ("/", "/etc", "/private/etc", "/root", "/home", "/Users", "/var", "/private/var", "/System", "/Library", "/usr", "/opt")
_SENSITIVE_TREES = ("/etc", "/private/etc", "/root")
_USERS_ROOTS = ("/home", "/Users")
_SKILL_PARTS = {"skills", "plugins", "commands", "agents", "extensions"}
_SHORT_NAME_RE = re.compile(r"~\d")


def _home_guard(path: str) -> Optional[str]:
    """Refuse to scan places that hold personal credentials or system secrets as a whole.

    A scan reads every file below the path and quotes matching lines in its report, so the home folder,
    its hidden folders and system configuration are off limits. Skill folders inside hidden folders
    (for example ~/.claude/skills/<name>) are allowed. The path is resolved first (links, junctions and on
    Windows 8.3 short names), so another spelling of the same place is refused too."""
    nt = os.name == "nt"
    p = os.path.realpath(os.path.expanduser(path))
    home = os.path.realpath(os.path.expanduser("~"))
    if _guard_refuses(p, home, nt, os.environ):
        return ("Refusing to scan %s: that location holds personal credentials or system settings. Use '%s installed' to check "
                "installed skills, or point at a single skill folder." % (path, TOOL_NAME))
    return None


def _guard_refuses(p: str, home: str, nt: bool, env) -> bool:
    """The decision of _home_guard on already resolved paths. Pure, so the Windows rules are tested on every platform."""
    pm = ntpath if nt else posixpath
    norm = (lambda x: pm.normcase(pm.normpath(x))) if nt else pm.normpath
    p, home = norm(p), norm(home)

    def under(x: str, root: str) -> bool:
        return x == root or x.startswith(root.rstrip(pm.sep) + pm.sep)

    def parts_below(x: str, root: str):
        return [q for q in x[len(root.rstrip(pm.sep)) + 1:].split(pm.sep) if q] if x != root else []

    profiles = [home]
    if nt:
        if _SHORT_NAME_RE.search(pm.splitdrive(p)[1]):  # an 8.3 short name that could not be resolved: could hide AppData
            return True
        drive, tail = pm.splitdrive(p)
        if tail in ("", pm.sep):  # drive root or network share root
            return True
        sysdrive = norm((env.get("SystemDrive") or "C:") + pm.sep)
        trees = {norm(pm.join(sysdrive, "Windows")), norm(pm.join(sysdrive, "ProgramData"))}
        for var in ("SystemRoot", "windir", "ProgramData", "ALLUSERSPROFILE"):
            if env.get(var):
                trees.add(norm(env[var]))
        if any(under(p, t) for t in trees if pm.splitdrive(t)[1] not in ("", pm.sep)):
            return True
        users_roots = {norm(pm.join(sysdrive, "Users")), norm(pm.dirname(home))}
    else:
        # /root is root's home: when it is the own home, the profile rules below decide. /etc never is.
        trees = [t for t in _SENSITIVE_TREES if not (t == "/root" and home == "/root")]
        if (p in _SENSITIVE_ROOTS and p != home) or any(under(p, t) for t in trees):
            return True
        users_roots = set(_USERS_ROOTS)
    if p in users_roots:
        return True
    for root in users_roots:  # every user profile, not only one's own (whose location the environment could misstate)
        if under(p, root) and p != root:
            profiles.append(pm.join(root, parts_below(p, root)[0]))
    for prof in profiles:
        if p == prof:
            return True
        if not under(p, prof):
            continue
        parts = parts_below(p, prof)
        low = [q.lower() for q in parts]
        if low[0].startswith(".") or low[0] in ("library", "appdata"):
            # Windows temp folder: <profile>\AppData\Local\Temp\<something>, never Temp itself. Derived from the profile,
            # not from TEMP, so pointing TEMP at a sensitive folder does not open it up.
            if nt and low[:3] == ["appdata", "local", "temp"] and len(low) >= 4:
                continue
            if not _SKILL_PARTS.intersection(low[1:]):
                return True
    return False


def cmd_scan(args) -> int:
    from .scanner import Scanner
    msg = _home_guard(args.path)
    if msg:
        print(msg, file=sys.stderr)
        return 2
    if not os.path.lexists(args.path):
        print("Path not found: %s" % args.path, file=sys.stderr)
        return 2
    res = Scanner(_options(args)).scan(args.path)
    if getattr(args, "write_baseline", None):
        from .baseline import write
        n = write(res, args.write_baseline)
        print("Wrote %d finding(s) to %s. Review every entry before you commit it." % (n, args.write_baseline), file=sys.stderr)
    if getattr(args, "baseline", None):
        from .baseline import apply, load
        try:
            accepted = load(args.baseline)
        except (OSError, ValueError) as e:
            print("Cannot read baseline %s: %s" % (args.baseline, e), file=sys.stderr)
            return 2
        apply(res, accepted, args.baseline, args.path)
    return _emit(res, args)


def installed_locations(extra: List[str]) -> List[str]:
    home = os.path.expanduser("~")
    cands = [
        os.path.join(home, ".claude", "skills"), os.path.join(home, ".claude", "plugins"), os.path.join(home, ".claude", "agents"),
        os.path.join(home, ".claude", "commands"), os.path.join(home, ".claude", "hooks"),
        os.path.join(home, ".claude", "settings.json"), os.path.join(home, ".claude", "settings.local.json"),
        os.path.join(home, ".claude", "CLAUDE.md"),
        os.path.join(home, ".codex", "skills"), os.path.join(home, ".codex", "config.toml"), os.path.join(home, ".codex", "AGENTS.md"),
        os.path.join(home, ".agents", "skills"), os.path.join(home, ".cursor", "mcp.json"), os.path.join(home, ".gemini", "settings.json"),
        os.path.join(".claude", "skills"), os.path.join(".claude", "agents"), os.path.join(".claude", "commands"),
        os.path.join(".claude", "settings.json"), os.path.join(".claude", "settings.local.json"), ".mcp.json", "CLAUDE.md", "AGENTS.md",
    ]
    if sys.platform == "darwin":
        cands.append(os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"))
    elif os.name == "nt":
        cands.append(os.path.join(os.environ.get("APPDATA", ""), "Claude", "claude_desktop_config.json"))
    else:
        cands.append(os.path.join(home, ".config", "Claude", "claude_desktop_config.json"))
    seen = set()
    out = []
    for c in cands + list(extra or []):
        rp = os.path.realpath(c)
        if rp in seen or not os.path.lexists(c):
            continue
        seen.add(rp)
        out.append(c)
    return out


def cmd_installed(args) -> int:
    from .scanner import Scanner
    from .crossskill import analyze_cross
    from .scanner import ScanResult
    locs = installed_locations(args.dir)
    if not locs:
        print("No installed skills, plugins or agent settings found.", file=sys.stderr)
        return 0
    sc = Scanner(_options(args))
    merged = ScanResult(target=", ".join(locs))
    units = []
    for loc in locs:
        r = sc.scan(loc)
        prefix = loc.replace(os.path.expanduser("~"), "~", 1)
        for f in r.files:
            f.path = prefix + "/" + f.path if os.path.isdir(loc) else prefix
        for f in r.findings:
            if f.file:
                f.file = prefix + "/" + f.file if os.path.isdir(loc) else prefix
            f.skill = (prefix + "/" + f.skill) if f.skill and f.skill != "." else prefix
        for u in r.skills:
            u.path = prefix if u.path == "." else prefix + "/" + u.path
            if u.kind in ("skill", "plugin"):
                units.append(u)
        merged.files.extend(r.files)
        merged.findings.extend(r.findings)
        merged.skills.extend(u for u in r.skills if u.kind in ("skill", "plugin"))
        merged.errors.extend(r.errors)
        merged.partial = merged.partial or r.partial
        merged.internal_errors += r.internal_errors
        merged.skipped += r.skipped
        merged.not_opened.extend(prefix + "/" + x if os.path.isdir(loc) else prefix for x in r.not_opened)
        merged.unread_dirs.extend(prefix + "/" + x if x != "." else prefix for x in r.unread_dirs)
        for name, lst in r.abilities.items():
            merged.abilities.setdefault(name, []).extend((prefix + "/" + f if os.path.isdir(loc) else prefix, ln, d) for f, ln, d in lst)
        merged.duration += r.duration
        merged.ioc_sources, merged.ioc_count = r.ioc_sources, r.ioc_count
    merged.findings.extend(analyze_cross(units))
    return _emit(merged, args)


def cmd_rules(args) -> int:
    from .rules import RULES
    from .injection import INJ_RULES
    for r in RULES + INJ_RULES:
        print("%-8s %-8s %-14s %s" % (r.id, r.severity.label, r.category, r.title))
    print("\nFurther checks (not regex based): PY-*, JS-*, AGC-*, MAN-*, ARC-*, BIN-*, ENC-*, UNI-*, IOC-*, KIT-*, BEH-*, XSK-*, STG-*, LNK-*, FS-*, LIM-*.")
    return 0


def cmd_hash(args) -> int:
    from .lockfile import tree_digest
    p = args.path
    if os.path.isfile(p):
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1048576), b""):
                h.update(chunk)
        print("%s  %s" % (h.hexdigest(), p))
        return 0
    digest, files = tree_digest(p)
    for rel, sha in files:
        print("%s  %s" % (sha, rel))
    print("tree-sha256 %s" % digest)
    return 0


def _add_scan_opts(p):
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text", help="output format (default: text)")
    p.add_argument("-o", "--output", help="write the report to this file")
    p.add_argument("--json-file", metavar="FILE", help="also write a JSON report to this file")
    p.add_argument("--sarif-file", metavar="FILE", help="also write a SARIF report to this file")
    p.add_argument("--fail-on", choices=("red", "yellow", "never"), default="red",
                   help="exit with code 1 when the result is at least this level (default: red)")
    p.add_argument("--exclude", action="append", metavar="GLOB", help="skip paths matching this pattern (listed in the report)")
    p.add_argument("--ioc-file", action="append", metavar="FILE", help="additional indicator file (JSON, same format as data/iocs.json)")
    p.add_argument("--no-default-iocs", action="store_true", help="do not load the bundled indicator file")
    p.add_argument("--all", action="store_true", help="show every finding, including informational ones")
    p.add_argument("--no-emoji", action="store_true", help="plain text traffic light")
    p.add_argument("--max-seconds", type=float, help="overall time limit (default 300)")
    p.add_argument("--max-files", type=int, help="maximum number of files (default 20000)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=TOOL_NAME, description="Check AI agent skills, plugins, hooks and MCP configs before installing them. "
                                                             "Read-only: nothing from the checked files is ever executed.")
    ap.add_argument("--version", action="version", version="%s %s" % (TOOL_NAME, __version__))
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("scan", help="scan a skill, plugin or repository folder (or a single file)")
    p.add_argument("path")
    _add_scan_opts(p)
    p.add_argument("--baseline", metavar="FILE", help="accept the findings listed in this reviewed baseline file (they stay visible in the report)")
    p.add_argument("--write-baseline", metavar="FILE", help="write all current findings to a baseline file for review")
    p.add_argument("--quality", action="store_true",
                   help="also run the optional code-quality stage with Semgrep (must be installed; reported separately, never changes the result)")
    p.add_argument("--semgrep", metavar="PATH", help="path to the semgrep program for --quality (implies --quality)")
    p.add_argument("--second-opinion", metavar="MODEL_DIR",
                   help="also ask the pinned local prompt-injection model in MODEL_DIR (needs torch and transformers; "
                        "at most a yellow finding, never red on its own; no network)")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("installed", help="scan skills, plugins and agent settings that are already installed")
    p.add_argument("--dir", action="append", help="additional folder to include")
    _add_scan_opts(p)
    p.set_defaults(func=cmd_installed)

    p = sub.add_parser("install", help="scan, then install safely (original / instructions-only / block)")
    p.add_argument("source", help="local folder, or github:OWNER/REPO[/PATH][@REF], or https://github.com/OWNER/REPO/tree/REF/PATH")
    p.add_argument("--mode", choices=("auto", "original", "instructions-only", "block"), default="auto")
    p.add_argument("--dest", help="skills folder to install into (default ~/.claude/skills)")
    p.add_argument("--name", help="folder name for the installed skill")
    p.add_argument("--yes", action="store_true", help="accept a YELLOW result without asking")
    p.add_argument("--accept-incomplete", action="store_true",
                   help="install even if some files could not be checked (too large, time limit, unreadable). Review them yourself first")
    p.add_argument("--lockfile", help="lockfile path (default: <dest>/skills.lock.json)")
    p.add_argument("--online", action="store_true", help="allow GitHub lookups (needed for github: sources and provenance)")
    p.add_argument("--github-token-env", metavar="VAR", help="name of an environment variable holding a GitHub token (optional)")
    p.add_argument("--original", help="local copy of the original to compare against")
    p.add_argument("--dry-run", action="store_true", help="show what would happen, change nothing")
    _add_scan_opts(p)
    p.set_defaults(func=lambda a: _lazy("install", "cmd_install", a))

    p = sub.add_parser("verify", help="check installed skills against the lockfile")
    p.add_argument("--dest", help="skills folder (default ~/.claude/skills)")
    p.add_argument("--lockfile")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(func=lambda a: _lazy("install", "cmd_verify", a))

    p = sub.add_parser("update", help="update an installed skill; only the changes are reviewed")
    p.add_argument("name")
    p.add_argument("--source", help="new source (default: the source recorded in the lockfile)")
    p.add_argument("--dest")
    p.add_argument("--lockfile")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--accept-incomplete", action="store_true", help="apply even if some changed files could not be checked")
    p.add_argument("--online", action="store_true")
    p.add_argument("--github-token-env", metavar="VAR")
    p.add_argument("--dry-run", action="store_true")
    _add_scan_opts(p)
    p.set_defaults(func=lambda a: _lazy("install", "cmd_update", a))

    p = sub.add_parser("provenance", help="check where a skill comes from (copies, forks, repository age)")
    p.add_argument("source")
    p.add_argument("--online", action="store_true", help="allow GitHub lookups")
    p.add_argument("--github-token-env", metavar="VAR")
    p.add_argument("--original", help="local copy of the original to compare against")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(func=lambda a: _lazy("provenance", "cmd_provenance", a))

    p = sub.add_parser("mcp", help="run as an MCP server over stdio (tools: scan_path, scan_installed, verify_installed)")
    p.set_defaults(func=lambda a: _lazy("mcp_server", "main", a))

    p = sub.add_parser("rules", help="list the pattern rules")
    p.set_defaults(func=cmd_rules)

    p = sub.add_parser("hash", help="print SHA-256 of a file, or of every file in a folder plus a tree hash")
    p.add_argument("path")
    p.set_defaults(func=cmd_hash)
    return ap


def _lazy(module: str, func: str, args) -> int:
    # Static imports only: no module name is ever taken from input.
    if module == "install":
        from . import install as mod
    elif module == "provenance":
        from . import provenance as mod  # type: ignore[no-redef]
    elif module == "mcp_server":
        from . import mcp_server as mod  # type: ignore[no-redef]
    else:
        raise ValueError(module)
    return getattr(mod, func)(args)


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "cmd", None):
        ap.print_help()
        return 2
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        return 2
    except BrokenPipeError:
        return 0
