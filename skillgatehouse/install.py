"""Safe installation in three modes, with a quarantine folder and a lockfile.

Flow: fetch into a private quarantine folder -> scan -> check provenance -> decide -> copy
into the skills folder atomically -> record exact source and SHA-256 of every file.

Modes
  original           install the files as published by the real author. If the source is a
                     modified copy of a known official skill, the official original is fetched
                     instead (needs --online for GitHub). Manipulated code is never "repaired".
  instructions-only  install only readable instructions and documents; everything executable
                     (scripts, programs, archives, agent configuration, hooks) stays in quarantine
                     and is listed.
  block              install nothing.
  auto (default)     GREEN installs as published, YELLOW asks first, RED blocks and explains
                     which other mode would be possible.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shutil
import stat
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

from .filetypes import ARCHIVE_KINDS, EXECUTABLE_KINDS
from .github import GitHub, GitHubError, Source, check_path, parse_source
from .fsutil import O_BINARY, O_NOFOLLOW, is_link, open_listed
from .lockfile import Lockfile, sha256_file, verify_entry, walk_files
from .model import Finding, Severity, Verdict, verdict_for
from .provenance import compare_with_known, github_checks, load_known, local_units
from .scanner import ScanResult, Scanner
from .textio import terminal_safe

S = Severity
from .lockfile import NAME_RE  # noqa: E402  (one definition, always used with fullmatch)
MAX_COPY_FILES = 5000
MAX_COPY_BYTES = 256 * 1024 * 1024
KEEP_KINDS_INSTRUCTIONS = {"markdown", "text", "png", "jpeg", "gif", "webp", "bmp", "ico", "pdf", "woff", "woff2", "ttf", "otf", "svg-no"}
INSTRUCTION_EXT = {".md", ".markdown", ".txt", ".csv", ".tsv", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
                   ".woff", ".woff2", ".ttf", ".otf", ".rst", ".xsd", ".dtd"}


class InstallError(Exception):
    pass


def default_dest() -> str:
    return os.path.join(os.path.expanduser("~"), ".claude", "skills")


def default_lock(dest: str) -> str:
    return os.path.join(dest, ".skillgatehouse.lock.json")


def quarantine_store() -> str:
    return os.path.join(os.path.expanduser("~"), ".skillgatehouse", "quarantine")


def _say(msg: str):
    """Every line shown to the user goes through here: file names and lockfile keys come from untrusted content."""
    print("\n".join(terminal_safe(x) for x in str(msg).split("\n")), file=sys.stderr)


def _out(msg: str):
    print("\n".join(terminal_safe(x) for x in str(msg).split("\n")))


# ----------------------------------------------------------------------------- fetching

def fetch_local(src_dir: str, into: str) -> List[str]:
    """Copy regular files (never links) from src_dir to into. Returns notes about skipped entries."""
    if not os.path.isdir(src_dir) or os.path.islink(src_dir):
        raise InstallError("source folder not found: %s" % src_dir)
    files, problems = walk_files(src_dir, max_files=MAX_COPY_FILES)
    total = 0
    for rel in files:
        sp = os.path.join(src_dir, *rel.split("/"))
        st = os.lstat(sp)
        total += st.st_size
        if total > MAX_COPY_BYTES:
            raise InstallError("source is larger than %d MB" % (MAX_COPY_BYTES // 1048576))
        dp = os.path.join(into, *rel.split("/"))
        os.makedirs(os.path.dirname(dp), mode=0o700, exist_ok=True)
        _copy_file(sp, dp, executable=bool(st.st_mode & 0o100), listed=st)
    return problems


def _copy_file(sp: str, dp: str, executable: bool = False, listed=None):
    """Copy one regular file. The source must still be the file that was listed (`listed`, or its lstat now):
    a file swapped for a link or another file in between is refused, also on Windows where open() follows links."""
    try:
        listed = listed if listed is not None else os.lstat(sp)
        if is_link(listed) or not stat.S_ISREG(listed.st_mode):
            raise InstallError("not a regular file: %s" % sp)
        fd = open_listed(sp, listed)
    except OSError as e:
        raise InstallError("%s: %s" % (sp, getattr(e, "strerror", None) or e))
    try:
        out = os.open(dp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW | O_BINARY,
                      0o700 if executable else 0o600)
        try:
            while True:
                b = os.read(fd, 1048576)
                if not b:
                    break
                os.write(out, b)
        finally:
            os.close(out)
    finally:
        os.close(fd)


def fetch_github(gh: GitHub, src: Source, into: str) -> Tuple[str, List[str]]:
    commit = gh.resolve_commit(src.owner, src.repo, src.ref)
    tree = gh.tree(src.owner, src.repo, commit)
    prefix = (src.subpath + "/") if src.subpath else ""
    notes: List[str] = []
    count = 0
    for e in tree:
        p = e.get("path", "")
        if prefix and not p.startswith(prefix):
            continue
        rel = p[len(prefix):]
        if e.get("type") == "commit":
            notes.append("submodule not fetched: " + rel)
            continue
        if e.get("type") != "blob":
            continue
        if e.get("mode") == "120000":
            notes.append("link not fetched: " + rel)
            continue
        rel = check_path(rel)
        count += 1
        if count > MAX_COPY_FILES:
            raise InstallError("too many files in source")
        data = gh.raw(src.owner, src.repo, commit, p, e.get("sha", ""))
        dp = os.path.join(into, *rel.split("/"))
        os.makedirs(os.path.dirname(dp), mode=0o700, exist_ok=True)
        with open(dp, "xb") as fh:
            fh.write(data)
        os.chmod(dp, 0o700 if e.get("mode") == "100755" else 0o600)
    if count == 0:
        raise InstallError("no files found at %s" % src.describe())
    return commit, notes


# ----------------------------------------------------------------------------- decisions

def _instruction_file(fi) -> bool:
    ext = posixpath.splitext(fi.path)[1].lower()
    if fi.kind in EXECUTABLE_KINDS or fi.kind in ARCHIVE_KINDS or fi.kind == "binary":
        return False
    if fi.role in ("agent-config", "code", "program", "archive"):
        return False
    if posixpath.basename(fi.path).lower() in ("claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules"):
        return False
    return ext in INSTRUCTION_EXT and fi.kind in KEEP_KINDS_INSTRUCTIONS | {"text"}


_BEHAVIOUR_IN_INSTRUCTIONS = {"MAN-012", "MAN-019", "MAN-020"}


def plan_instructions_only(res: ScanResult) -> Tuple[List[str], List[str], Verdict]:
    keep, quarantine = [], []
    for fi in res.files:
        if "!/" in fi.path:
            continue
        (keep if _instruction_file(fi) else quarantine).append(fi.path)
    kept = set(keep)
    sevs = [f.severity for f in res.findings if f.file in kept and not f.rule_id.startswith("PRV-")]
    # "Instructions only" must not carry behaviour: hooks, auto-run commands and blanket tool approval in SKILL.md
    # would still execute or pre-approve commands, so they block this mode.
    if any(f.rule_id in _BEHAVIOUR_IN_INSTRUCTIONS and f.file in kept for f in res.findings):
        sevs.append(Severity.HIGH)
    for f in res.findings:
        if f.rule_id == "PRV-011":
            touched = set(f.evidence.get("changed", [])) | set(f.evidence.get("added", []))
            if touched & kept:
                sevs.append(S.MEDIUM)  # the instructions themselves differ from the official original
    return keep, quarantine, verdict_for(sevs)


def _confirm(question: str, yes: bool) -> bool:
    if yes:
        return True
    if not sys.stdin.isatty():
        _say("%s -> not confirmed (no terminal). Re-run with --yes to accept." % question)
        return False
    try:
        ans = input("%s [y/N] " % question)
    except EOFError:
        return False
    return ans.strip().lower() in ("y", "yes", "j", "ja")


def _skill_root(pkg: str) -> Tuple[str, Optional[str]]:
    units = local_units(pkg)
    if not units:
        raise InstallError("no SKILL.md found in the source; this does not look like a skill")
    if len(units) > 1 and not any(u[0] == "." for u in units):
        raise InstallError("the source contains several skills: %s. Point at one of them (github:OWNER/REPO/PATH)." %
                           ", ".join(u[0] for u in units[:12]))
    root = [u for u in units if u[0] == "."]
    unit = root[0] if root else units[0]
    return (pkg if unit[0] == "." else os.path.join(pkg, *unit[0].split("/"))), unit[1]


def _summary(res: ScanResult) -> Dict[str, int]:
    return {k: v for k, v in res.counts().items() if v}


def _print_result(res: ScanResult, args):
    from .report import render_text
    if getattr(args, "format", "text") == "text":
        sys.stdout.write(render_text(res, show_all=getattr(args, "all", False), emoji=False if getattr(args, "no_emoji", False) else None))
    elif args.format == "json":
        from .report import render_json
        sys.stdout.write(render_json(res))


def _install_tree(src_root: str, files: List[str], target: str, dest: str, expected=None):
    os.makedirs(dest, exist_ok=True)
    staging = tempfile.mkdtemp(prefix=".skillgatehouse-staging-", dir=dest)
    try:
        for rel in files:
            sp = os.path.join(src_root, *rel.split("/"))
            dp = os.path.join(staging, *rel.split("/"))
            os.makedirs(os.path.dirname(dp), exist_ok=True)
            ex = bool(os.lstat(sp).st_mode & 0o100)
            _copy_file(sp, dp, executable=ex)
            os.chmod(dp, 0o755 if ex else 0o644)
        for dirpath, dirnames, _ in os.walk(staging):
            for d in dirnames:
                os.chmod(os.path.join(dirpath, d), 0o755)
        os.chmod(staging, 0o755)
        if expected is not None and [(rel, sha256_file(os.path.join(staging, *rel.split("/")))) for rel, _ in expected] != list(expected):
            raise InstallError("installed files differ from the checked files; nothing was installed")
        os.rename(staging, target)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _store_quarantine(src_root: str, files: List[str], name: str, reason: str) -> str:
    base = quarantine_store()
    os.makedirs(base, mode=0o700, exist_ok=True)
    qdir = os.path.join(base, "%s-%s" % (name, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())))
    os.makedirs(qdir, mode=0o700)
    listing = []
    for rel in files:
        sp = os.path.join(src_root, *rel.split("/"))
        dp = os.path.join(qdir, "files", *rel.split("/"))
        os.makedirs(os.path.dirname(dp), mode=0o700, exist_ok=True)
        _copy_file(sp, dp, executable=False)
        os.chmod(dp, 0o600)
        listing.append({"path": rel, "sha256": sha256_file(sp)})
    with open(os.path.join(qdir, "QUARANTINE.json"), "w", encoding="utf-8") as fh:
        json.dump({"skill": name, "reason": reason, "files": listing,
                   "note": "These files were NOT installed. They are stored without execute permission for review only."}, fh, indent=2)
    return qdir


# ----------------------------------------------------------------------------- commands

def _scan(path: str, args) -> ScanResult:
    from .cli import _options
    opts = _options(args)
    # The content sits in our private quarantine and is not the user's own: files named like key stores are
    # attacker data here and must be checked, not skipped.
    opts.read_credential_named = True
    return Scanner(opts).scan(path)


def _unchecked(res: ScanResult) -> Tuple[bool, List[str]]:
    """(the scan as a whole is incomplete, files that were not fully checked)."""
    whole = bool(res.partial)
    files = set()
    for f in res.findings:
        if f.rule_id.startswith("LIM-") or f.rule_id == "FS-005":
            if f.file:
                files.add(f.file.split("!/", 1)[0])
            else:
                whole = True
    for fi in res.files:
        if fi.partial or not fi.analyzed:
            files.add(fi.path.split("!/", 1)[0])
    return whole, sorted(files)


def _coverage_block(res: ScanResult, args, installed_files: Optional[List[str]] = None) -> bool:
    """True (and explains why) if files that would be installed were not fully checked."""
    whole, files = _unchecked(res)
    if installed_files is not None:
        files = [f for f in files if f in set(installed_files)]
    if not (whole or files) or getattr(args, "accept_incomplete", False):
        return False
    _say("\nBLOCKED: parts of the skill could not be checked, so nothing was installed.")
    if whole:
        _say("  The scan stopped early (time, file count, folder depth or an unreadable folder).")
    for f in files[:20]:
        _say("  not fully checked: %s" % f)
    _say("Review these files yourself, then re-run with --accept-incomplete if you still want to install.")
    return True


def _provenance(res: ScanResult, pkg_root: str, name: Optional[str], origin_repo: Optional[str]) -> Optional[Dict[str, Any]]:
    from .github import git_blob_sha1
    files, _ = walk_files(pkg_root)
    blobs = {}
    for rel in files:
        with open(os.path.join(pkg_root, *rel.split("/")), "rb") as fh:
            blobs[rel] = git_blob_sha1(fh.read())
    fnd, k = compare_with_known(name, blobs, origin_repo, ".", load_known())
    for f in fnd:
        if not any(x.rule_id == f.rule_id for x in res.findings):
            res.findings.append(f)
    return k


def cmd_install(args) -> int:
    dest = os.path.abspath(os.path.expanduser(args.dest or default_dest()))
    lock = Lockfile(args.lockfile or default_lock(dest))
    if lock.error:
        _say(lock.error)
        return 2
    src = parse_source(args.source)
    work = tempfile.mkdtemp(prefix="skillgatehouse-q-")
    os.chmod(work, 0o700)
    try:
        return _install(args, src, dest, lock, work)
    except (InstallError, GitHubError, OSError) as e:
        _say("Install stopped: %s" % e)
        return 2
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _install(args, src: Source, dest: str, lock: Lockfile, work: str) -> int:
    pkg = os.path.join(work, "pkg")
    os.makedirs(pkg, mode=0o700)
    commit = None
    gh = None
    if src.kind == "github":
        if not args.online:
            raise InstallError("GitHub sources need --online (no network access otherwise)")
        gh = GitHub(args.github_token_env)
        commit, notes = fetch_github(gh, src, pkg)
    else:
        notes = fetch_local(src.path, pkg)
    for n in notes:
        _say("note: " + n)
    root, unit_name = _skill_root(pkg)
    res = _scan(root, args)
    origin_repo = "%s/%s" % (src.owner, src.repo) if src.kind == "github" else None
    original = _provenance(res, root, unit_name, origin_repo)
    if gh is not None:
        try:
            pf, _ = github_checks(gh, src.owner, src.repo)
            res.findings.extend(pf)
        except GitHubError as e:
            res.errors.append("provenance: %s" % e)
    res.findings.sort(key=lambda f: -int(f.severity))
    name = args.name or unit_name or posixpath.basename(src.subpath or src.path.rstrip("/\\")) or "skill"
    name = name.lower()
    if not NAME_RE.fullmatch(name):
        raise InstallError("invalid skill name %r; pass --name with lowercase letters, digits and hyphens" % name)
    target = os.path.join(dest, name)
    if os.path.lexists(target):
        raise InstallError("%s already exists. Use 'update %s' to update it." % (target, name))
    _print_result(res, args)
    v = res.verdict
    mode = args.mode
    if mode != "block" and mode != "instructions-only" and v != Verdict.RED and _coverage_block(res, args):
        return 1
    copy_of = original is not None and not (origin_repo and original["repo"].lower() == origin_repo.lower())
    modified_copy = any(f.rule_id == "PRV-011" for f in res.findings)

    if mode == "block":
        _say("Mode 'block': nothing installed.")
        return 1
    if mode == "auto":
        if v == Verdict.RED:
            _say("\nBLOCKED: the result is RED, nothing was installed.")
            if modified_copy:
                _say("This is a modified copy of the official skill '%s'. Install the original instead:\n  --mode original%s" % (
                    original["name"], "" if args.online else " --online"))
            else:
                keep, quarantine, kv = plan_instructions_only(res)
                if kv != Verdict.RED and keep:
                    _say("The instructions themselves look %s. You could install only them (%d file(s); %d executable file(s) stay in quarantine):\n"
                         "  --mode instructions-only" % (kv.label.upper(), len(keep), len(quarantine)))
            return 1
        if v == Verdict.YELLOW and not _confirm("The result is YELLOW. Install anyway?", args.yes):
            _say("Not installed.")
            return 1
        mode = "original"
        if copy_of:
            _say("note: this is an unmodified copy of '%s' from %s." % (original["name"], original["repo"]))
    if mode == "original":
        if modified_copy or (copy_of and v == Verdict.RED):
            # the clean original goes in under its own name ("pdf"), not under the copy's ("pdf-pro"), unless --name was given
            official = original.get("name") if original and isinstance(original.get("name"), str) and NAME_RE.fullmatch(original.get("name")) else None
            return _install_official(args, original, dest, args.name or official or name, lock)
        if v == Verdict.RED:
            _say("\nBLOCKED: the published files are RED and no clean original is known. Nothing was installed. "
                 "The scanner never repairs manipulated code.")
            return 1
        if v == Verdict.YELLOW and args.mode != "auto" and not _confirm("The result is YELLOW. Install anyway?", args.yes):
            _say("Not installed.")
            return 1
        files, _ = walk_files(root)
        return _finish(args, root, files, [], target, dest, name, lock, src.to_dict(commit), "original", v, res)
    if mode == "instructions-only":
        keep, quarantine, kv = plan_instructions_only(res)
        if kv == Verdict.RED:
            _say("\nBLOCKED: the instructions themselves are RED. Nothing was installed.")
            return 1
        if "SKILL.md" not in keep:
            _say("\nBLOCKED: SKILL.md is not plain instructions. Nothing was installed.")
            return 1
        if _coverage_block(res, args, keep):
            return 1
        if kv == Verdict.YELLOW and not _confirm("The instructions are YELLOW. Install them anyway?", args.yes):
            _say("Not installed.")
            return 1
        return _finish(args, root, keep, quarantine, target, dest, name, lock, src.to_dict(commit), "instructions-only", kv, res)
    raise InstallError("unknown mode %s" % mode)


def _install_official(args, original: Optional[Dict[str, Any]], dest: str, name: str, lock: Lockfile) -> int:
    if original is None:
        _say("No official original is known for this skill. Nothing was installed.")
        return 1
    if args.original:
        src = Source("local", path=args.original)
    else:
        if not args.online:
            _say("The official original is %s/%s. Re-run with --online to fetch it, or pass --original <folder>." % (original["repo"], original["path"]))
            return 1
        owner, repo = original["repo"].split("/", 1)
        pinned = original.get("commit") if isinstance(original.get("commit"), str) and re.fullmatch(r"[0-9a-f]{40}", original["commit"]) else None
        src = Source("github", owner=owner, repo=repo, subpath=original["path"], ref=pinned)  # the reviewed commit, not today's HEAD
    _say("\nInstalling the official original from %s instead of the modified copy." % src.describe())
    args2 = _clone_args(args, source=src.describe() if src.kind == "github" else src.path, mode="auto", name=name)
    work = tempfile.mkdtemp(prefix="skillgatehouse-q-")
    try:
        return _install(args2, src, dest, lock, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)


class _Args:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _clone_args(args, **over):
    d = dict(vars(args))
    d.update(over)
    return _Args(**d)


def _finish(args, root: str, files: List[str], quarantined: List[str], target: str, dest: str, name: str, lock: Lockfile,
            source: Dict[str, Any], mode: str, verdict: Verdict, res: ScanResult) -> int:
    if args.dry_run:
        _say("\nDry run: would install %d file(s) to %s (mode %s)%s." % (len(files), target, mode,
                                                                       ", %d file(s) to quarantine" % len(quarantined) if quarantined else ""))
        return 0
    qdir = None
    if quarantined:
        qdir = _store_quarantine(root, quarantined, name, "instructions-only install")
    pairs = [(rel, sha256_file(os.path.join(root, *rel.split("/")))) for rel in sorted(files)]  # the scanned bytes
    _install_tree(root, files, target, dest, expected=pairs)  # compared again in the staging folder before it goes live
    if [(rel, sha256_file(os.path.join(target, *rel.split("/")))) for rel in sorted(files)] != pairs:
        shutil.rmtree(target, ignore_errors=True)
        raise InstallError("installed files differ from the checked files; nothing was installed")
    lock.record(name, source, mode, verdict.label, pairs, quarantined, _summary(res))
    lock.save()
    _say("\nInstalled '%s' to %s (mode %s, %d file(s)). Lockfile: %s" % (name, target, mode, len(files), lock.path))
    if qdir:
        _say("Kept in quarantine (not installed, no execute permission): %s" % qdir)
        for q in quarantined[:30]:
            _say("  - %s" % q)
        _say("The skill's instructions may refer to these files; they will not work until you review and add them yourself.")
    return 0


def cmd_verify(args) -> int:
    dest = os.path.abspath(os.path.expanduser(args.dest or default_dest()))
    lock = Lockfile(args.lockfile or default_lock(dest))
    if lock.error:
        _say(lock.error)
        return 2
    report = {}
    bad = bool(lock.invalid)
    for name in lock.invalid:
        _say("Ignored an invalid lockfile entry (name or file path could point outside %s): %r" % (dest, name[:80]))
    for name, entry in sorted(lock.skills.items()):
        r = verify_entry(os.path.join(dest, name), entry)
        report[name] = r
        if any(r[k] for k in ("modified", "missing", "added", "problems")):
            bad = True
    if args.format == "json":
        print(json.dumps({"ok": not bad, "skills": report}, indent=2))
    else:
        if not lock.skills:
            _out("No skills recorded in %s." % lock.path)
        for name, r in report.items():
            state = "OK" if not any(r[k] for k in ("modified", "missing", "added", "problems")) else "CHANGED"
            _out("%-30s %s" % (name, state))
            for k in ("modified", "missing", "added", "problems"):
                for x in r[k][:20]:
                    _out("    %s: %s" % (k, x))
    return 1 if bad else 0


def cmd_update(args) -> int:
    dest = os.path.abspath(os.path.expanduser(args.dest or default_dest()))
    lock = Lockfile(args.lockfile or default_lock(dest))
    entry = lock.skills.get(args.name)
    if entry is None:
        _say("'%s' is not in the lockfile %s." % (args.name, lock.path))
        return 2
    target = os.path.join(dest, args.name)
    drift = verify_entry(target, entry)
    if any(drift[k] for k in ("modified", "missing", "added")):
        _say("The installed copy was changed since installation (%s). Run 'verify' and resolve this first." %
             ", ".join("%s: %d" % (k, len(drift[k])) for k in ("modified", "missing", "added") if drift[k]))
        return 1
    s = entry.get("source", {})
    if args.source:
        src = parse_source(args.source)
    elif s.get("type") == "github":
        src = Source("github", owner=s["owner"], repo=s["repo"], subpath=s.get("path", ""), ref=s.get("ref"))
    else:
        src = Source("local", path=s.get("path", ""))
    work = tempfile.mkdtemp(prefix="skillgatehouse-q-")
    try:
        pkg = os.path.join(work, "pkg")
        os.makedirs(pkg, mode=0o700)
        commit = None
        gh = None
        if src.kind == "github":
            if not args.online:
                _say("Updating from GitHub needs --online.")
                return 2
            gh = GitHub(args.github_token_env)
            commit, _ = fetch_github(gh, src, pkg)
            if commit == s.get("commit"):
                _out("'%s' is up to date (commit %s)." % (args.name, commit[:12]))
                return 0
        else:
            fetch_local(src.path, pkg)
        root, unit_name = _skill_root(pkg)
        new_files, _ = walk_files(root)
        new_pairs = {rel: sha256_file(os.path.join(root, *rel.split("/"))) for rel in new_files}
        old = entry.get("files", {})
        old_all = dict(old)
        for q in entry.get("quarantined", []):
            old_all.setdefault(q, None)
        changed = sorted(r for r in new_pairs if r in old and old[r] != new_pairs[r])
        added = sorted(r for r in new_pairs if r not in old_all)
        removed = sorted(r for r in old if r not in new_pairs)
        if not (changed or added or removed):
            _out("'%s': no changes in the new version." % args.name)
            return 0
        res = _scan(root, args)
        old_res = _scan(target, args)
        touched = set(changed) | set(added)
        old_keys = {(f.rule_id, f.title) for f in old_res.findings}
        # Findings in changed files, plus skill-level findings (description vs behaviour, cross-skill) that are new:
        # those can be anchored to an unchanged file although a changed file caused them.
        res.findings = [f for f in res.findings if f.file is None or f.file in touched or (f.file and f.file.split("!/")[0] in touched)
                        or (f.rule_id.startswith(("BEH-", "XSK-", "LIM-")) and (f.rule_id, f.title) not in old_keys)]
        old_caps = set()
        for u in old_res.skills:
            old_caps |= set(u.caps)
        new_caps = set()
        for u in res.skills:
            new_caps |= set(u.caps)
        gained = sorted(c for c in new_caps - old_caps if c in ("network", "network-dest", "exec", "exfiltration", "credentials", "credential-access",
                                                                 "sensitive-read", "env-bulk", "persistence", "download-exec", "binary", "auto-exec",
                                                                 "agent-config", "surveillance"))
        if gained:
            res.findings.append(Finding("UPD-001", S.MEDIUM, "behavior", "The update adds new abilities: %s" % ", ".join(gained),
                                        "The previous version did not do this. Updates that suddenly add network, command or secret access are a "
                                        "common way to turn a trusted skill malicious.", skill="."))
        _provenance(res, root, unit_name, "%s/%s" % (src.owner, src.repo) if src.kind == "github" else None)
        res.findings.sort(key=lambda f: -int(f.severity))
        _out("Update of '%s': %d changed, %d added, %d removed file(s). Only the changes were reviewed." % (
            args.name, len(changed), len(added), len(removed)))
        for lbl, lst in (("changed", changed), ("added", added), ("removed", removed)):
            for x in lst[:20]:
                _out("  %s: %s" % (lbl, x))
        _print_result(res, args)
        v = res.verdict
        if v == Verdict.RED:
            _say("BLOCKED: the update is RED. The installed version was kept.")
            return 1
        if _coverage_block(res, args, sorted(touched)):
            return 1
        if v == Verdict.YELLOW and not _confirm("The update is YELLOW. Apply it?", args.yes):
            _say("Update not applied.")
            return 1
        if args.dry_run:
            _say("Dry run: update not applied.")
            return 0
        mode = entry.get("mode", "original")
        if mode == "instructions-only":
            full = _scan(root, args)
            keep, quarantine, kv = plan_instructions_only(full)
            if kv == Verdict.RED:
                _say("BLOCKED: the new instructions are RED.")
                return 1
            files = keep
        else:
            files, quarantine = new_files, []
        # Build the new version completely first, then swap with two renames, so the skill is never missing
        # for longer than a moment and a failure leaves the old version in place.
        pairs = [(rel, sha256_file(os.path.join(root, *rel.split("/")))) for rel in sorted(files)]  # the scanned bytes
        fresh = target + ".skillgatehouse-new-%d" % os.getpid()
        backup = target + ".skillgatehouse-old-%d" % os.getpid()
        _install_tree(root, files, fresh, dest)
        try:
            os.rename(target, backup)
            try:
                os.rename(fresh, target)
            except BaseException:
                os.rename(backup, target)
                raise
        finally:
            shutil.rmtree(fresh, ignore_errors=True)
        shutil.rmtree(backup, ignore_errors=True)
        if quarantine:
            _store_quarantine(root, quarantine, args.name, "instructions-only update")
        if [(rel, sha256_file(os.path.join(target, *rel.split("/")))) for rel in sorted(files)] != pairs:
            raise InstallError("installed files differ from the checked files; run 'verify'")
        lock.record(args.name, src.to_dict(commit), mode, v.label, pairs, quarantine, _summary(res))
        lock.save()
        _say("Updated '%s'." % args.name)
        return 0
    except (InstallError, GitHubError, OSError) as e:
        _say("Update stopped: %s" % e)
        return 2
    finally:
        shutil.rmtree(work, ignore_errors=True)
