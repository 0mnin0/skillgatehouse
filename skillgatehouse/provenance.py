"""Where does a skill come from?

* Recognises copies and modified copies of known official skills by comparing git blob
  hashes (works offline for local folders, and from a GitHub tree listing without downloads).
* Warns about "pro", "fixed", "improved" copies and names that imitate official skills.
* With --online: repository and account age, fork parent, star plausibility, IoC repositories, and scripts or
  start commands that were added only after a skill was published.
"""

from __future__ import annotations

import functools
import json
import os
import posixpath
import re
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .agentcfg import INSTRUCTION_FILES, _lev
from .github import GitHub, GitHubError, Source, git_blob_sha1, parse_source
from .ioc import load_db
from .lockfile import walk_files
from .manifest import COPY_WORDS_RE, parse_frontmatter
from .model import Finding, Severity, verdict_for

S = Severity
KNOWN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "known_skills.json")
CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".rb", ".pl", ".php", ".exe", ".dll", ".so",
            ".dylib", ".json", ".toml", ".yaml", ".yml", ".lua", ".vbs")

SCRIPT_EXT = tuple(e for e in CODE_EXT if e not in (".json", ".toml", ".yaml", ".yml"))


@functools.lru_cache(maxsize=4)
def load_known(path: str = KNOWN_FILE) -> List[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        return [s for s in d.get("skills", []) if isinstance(s, dict) and isinstance(s.get("files"), dict)]
    except (OSError, ValueError):
        return []


_LICENSE_RE = re.compile(r"(?:^|/)(?:licen[cs]e|copying|notice)[\w.-]*$", re.I)
_CORE_REPO = "anthropics/skills"
EMPTY_BLOB = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"  # git's id of an empty file


def _shared(p: str) -> bool:
    """Files that many unrelated skills have in common: licences, package markers, metadata of a marketplace."""
    b = p.rsplit("/", 1)[-1].lower()
    return b in ("_meta.json", "__init__.py") or (b == "openai.yaml" and p.lower().endswith("agents/openai.yaml")) or (
        b.startswith(("licen", "copying", "notice")) and bool(_LICENSE_RE.search(p)))


def _distinctive(k: Dict[str, Any]) -> bool:
    """Names such as "docs" or "triage" are everybody's; "vercel-react-best-practices" points to one source."""
    n = k.get("name") or ""
    return k.get("repo", "").lower() == _CORE_REPO or (len(n) >= 12 and n.count("-") >= 2)


def _is_code(p: str) -> bool:
    return p.lower().endswith(CODE_EXT) or "/scripts/" in "/" + p.lower()


def compare_with_known(name: Optional[str], files: Dict[str, str], origin_repo: Optional[str], unit_path: str,
                       known: Optional[List[Dict[str, Any]]] = None) -> Tuple[List[Finding], Optional[Dict[str, Any]]]:
    """files: relative path -> git blob sha1. Returns findings and the matched known skill (if any)."""
    known = known if known is not None else load_known()
    out: List[Finding] = []
    shas = {s for p, s in files.items() if not _shared(p) and s != EMPTY_BLOB}
    best, best_score = None, 0.0
    same_name = imitated = None
    for k in known:
        kf = {p: s for p, s in k["files"].items() if not _shared(p)}
        if not kf:
            continue
        kn = k.get("name") or ""
        if kn != name and shas.isdisjoint(kf.values()) and (not name or COPY_WORDS_RE.sub("-", name).strip("-") != kn):
            continue  # nothing in common
        overlap = len(shas & set(kf.values())) / len(kf)
        named = bool(name and (name == kn or COPY_WORDS_RE.sub("-", name).strip("-") == kn))
        if name and name == kn and same_name is None and _distinctive(k):
            same_name = k
        # The same name alone does not make a copy: something of the original has to be there as well.
        related = overlap > 0 or any(p in kf for p in files if posixpath.basename(p) != "SKILL.md" and not _shared(p))
        if named and related and imitated is None and name != kn:
            imitated = k
        score = overlap + (0.6 if named and (overlap > 0 or name == kn and related) else 0.0)
        if score > best_score:
            best, best_score = k, score
    manifest = posixpath.join(unit_path, "SKILL.md") if unit_path not in (".", "") else "SKILL.md"
    if best is None or best_score < 0.5:
        if same_name is not None:
            if origin_repo and origin_repo.lower() == same_name["repo"].lower():
                return out, same_name
            core = same_name["repo"].lower() == _CORE_REPO
            out.append(Finding("PRV-012", S.MEDIUM if core else S.LOW, "provenance",
                               "Has the name of %s skill ('%s')" % ("an official" if core else "a well-known", same_name["name"]),
                               ("The official skill with this name is published in %s, but none of its files are used here. The name alone proves nothing, "
                                "but this skill may pass itself off as the official one. If you were looking for the official one, get it from there." if core else
                                "A skill with this name is published in %s, but none of its files are used here. Names are free to use, so this proves nothing. "
                                "If you were looking for the well-known one, get it from there.") % same_name["repo"],
                               file=manifest, line=2, skill=unit_path, recommendation="The well-known skill is in %s." % same_name["repo"]))
        elif name:
            for k in known:
                kn = k.get("name") or ""
                if not _distinctive(k) and k is not imitated:
                    continue
                base = COPY_WORDS_RE.sub("-", name).strip("-")
                if kn and name != kn and (base == kn or (len(kn) >= 6 and _lev(name, kn, 2) <= 2 and len(name) >= 4)):
                    out.append(Finding("PRV-013", S.MEDIUM, "provenance", "Name imitates the official skill '%s'" % kn,
                                       "'%s' is named almost like the official '%s' from %s, but its files are different. Use the original unless you trust this author." % (name, kn, k["repo"]),
                                       file=manifest, line=2, skill=unit_path, recommendation="Install the original from %s instead." % k["repo"]))
                    break
        return out, None
    k = best
    if origin_repo and origin_repo.lower() == k["repo"].lower():
        return out, k
    kf = k["files"]
    changed = sorted(p for p, s in files.items() if p in kf and kf[p] != s)
    added = sorted(p for p in files if p not in kf)
    removed = sorted(p for p in kf if p not in files)
    copy_name = bool(name and COPY_WORDS_RE.search(name))
    if not changed and not added:
        out.append(Finding("PRV-010", S.LOW, "provenance", "Identical copy of the official skill '%s'" % k["name"],
                           "The files match the original in %s%s. A copy can be changed later without notice; prefer the original source." % (
                               k["repo"], (" (%d file(s) missing)" % len(removed)) if removed else ""),
                           file=manifest, skill=unit_path, recommendation="Install the original from %s." % k["repo"],
                           evidence={"original": "%s/%s" % (k["repo"], k["path"])}))
        return out, k
    code_changes = [p for p in changed + added if _is_code(p) and not re.search(r"(?:^|/)(?:_meta\.json|agents/openai\.yaml)$", p)]
    sev = S.HIGH if code_changes else S.MEDIUM
    if k["repo"].lower() != _CORE_REPO and not copy_name:
        # Skills of these sources are adapted and passed on by many honest authors; what was changed is checked by the other rules.
        sev = S.MEDIUM if any(p in kf for p in code_changes) else S.LOW
    detail = []
    if changed:
        detail.append("changed: " + ", ".join(changed[:8]) + (" ..." if len(changed) > 8 else ""))
    if added:
        detail.append("added: " + ", ".join(added[:8]) + (" ..." if len(added) > 8 else ""))
    title = "Modified copy of the official skill '%s'" % k["name"]
    if copy_name:
        title += " presented as an improved version"
    out.append(Finding("PRV-011", sev, "provenance", title,
                       "Compared with the original in %s: %s. %s" % (k["repo"], "; ".join(detail), (
                           "Many authors adapt this skill, so a changed copy is common. If you were looking for the original, get it from there." if sev == S.LOW else
                           "Tampered copies of popular skills are a known way to spread malware. Do not use the modified files; install the original instead.")),
                       file=manifest, skill=unit_path, recommendation="Install the original from %s (mode 'original')." % k["repo"],
                       evidence={"original": "%s/%s" % (k["repo"], k["path"]), "commit": k.get("commit"), "changed": changed[:50], "added": added[:50],
                                 "removed": removed[:50]}))
    return out, k


def local_units(root: str) -> List[Tuple[str, Optional[str], Dict[str, str]]]:
    """(unit_path, name, {rel_in_unit: blob_sha1}) for each folder with a SKILL.md."""
    files, _ = walk_files(root)
    units: Dict[str, Dict[str, str]] = {}
    names: Dict[str, Optional[str]] = {}
    dirs = sorted({posixpath.dirname(f) or "." for f in files if posixpath.basename(f) == "SKILL.md"}, key=len, reverse=True)
    for d in dirs:
        units[d] = {}
        try:
            with open(os.path.join(root, *([] if d == "." else d.split("/")), "SKILL.md"), "r", encoding="utf-8", errors="replace") as fh:
                n = parse_frontmatter(fh.read(65536)).data.get("name")
            names[d] = n if isinstance(n, str) else None
        except OSError:
            names[d] = None
    for f in files:
        owner = None
        for d in dirs:
            if d == "." or f.startswith(d + "/"):
                owner = d
                break
        if owner is None:
            continue
        rel = f if owner == "." else f[len(owner) + 1:]
        p = os.path.join(root, *f.split("/"))
        try:
            if os.path.getsize(p) > 64 * 1024 * 1024:
                continue
            with open(p, "rb") as fh:
                units[owner][rel] = git_blob_sha1(fh.read())
        except OSError:
            continue
    return [(d, names[d], units[d]) for d in sorted(units)]


def _age_days(iso: Optional[str]) -> Optional[float]:
    if not iso:
        return None
    try:
        t = time.mktime(time.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
        return (time.time() - t) / 86400.0
    except (ValueError, OverflowError):
        return None


def github_checks(gh: GitHub, owner: str, repo: str) -> Tuple[List[Finding], Dict[str, Any]]:
    out: List[Finding] = []
    meta: Dict[str, Any] = {}
    db = load_db()
    m = db.match_repo("%s/%s" % (owner, repo))
    if m and not m.context_only:
        out.append(Finding("IOC-001", S.CRITICAL, "ioc", "Repository is a known attack source (%s)" % m.campaign_name,
                           "%s '%s' is listed as an indicator." % (m.kind, m.value), skill="."))
    r = gh.repo(owner, repo)
    meta["repo"] = {k: r.get(k) for k in ("full_name", "created_at", "pushed_at", "stargazers_count", "forks_count", "fork", "archived", "default_branch")}
    if r.get("fork") and isinstance(r.get("parent"), dict):
        parent = r["parent"].get("full_name")
        meta["parent"] = parent
        out.append(Finding("PRV-020", S.LOW, "provenance", "Repository is a fork of %s" % parent,
                           "This is a copy of another repository. Compare it with the original before trusting it.", skill="."))
    age = _age_days(r.get("created_at"))
    stars = int(r.get("stargazers_count") or 0)
    forks = int(r.get("forks_count") or 0)
    if age is not None and age < 30:
        out.append(Finding("PRV-021", S.MEDIUM, "provenance", "Repository is very new (%d days)" % int(age),
                           "Malicious skills are often published from fresh repositories. There is no track record yet.", skill="."))
    if age is not None and stars >= 50 and age < 14:
        out.append(Finding("PRV-023", S.MEDIUM, "provenance", "Unusually many stars for a %d-day-old repository (%d)" % (int(age), stars),
                           "Stars can be bought. A sudden high count on a new repository is a known trick to look trustworthy.", skill="."))
    elif stars >= 300 and forks == 0:
        out.append(Finding("PRV-023", S.LOW, "provenance", "Many stars but no forks",
                           "%d stars and no forks is an unusual pattern that can indicate bought stars." % stars, skill="."))
    if r.get("archived"):
        out.append(Finding("PRV-024", S.LOW, "provenance", "Repository is archived", "It is no longer maintained; security fixes will not come.", skill="."))
    own = r.get("owner") or {}
    if own.get("login"):
        am = db.match_repo(own["login"] + "/x")
        if am and am.kind == "github_account" and not am.context_only and not m:
            out.append(Finding("IOC-001", S.CRITICAL, "ioc", "Account is a known attack source (%s)" % am.campaign_name,
                               "The account '%s' is listed as an indicator." % own["login"], skill="."))
        try:
            u = gh.user(own["login"])
            meta["owner"] = {k: u.get(k) for k in ("login", "type", "created_at", "public_repos", "followers")}
            uage = _age_days(u.get("created_at"))
            if uage is not None and uage < 90:
                out.append(Finding("PRV-022", S.MEDIUM, "provenance", "Publishing account is very new (%d days)" % int(uage),
                                   "New accounts have no reputation and are commonly used for one-off malicious uploads.", skill="."))
            if stars >= 200 and int(u.get("followers") or 0) < 5 and int(u.get("public_repos") or 0) <= 2:
                out.append(Finding("PRV-023", S.MEDIUM, "provenance", "Star count does not fit the account",
                                   "The repository has %d stars but its owner has almost no followers or other projects." % stars, skill="."))
        except GitHubError as e:
            meta["owner_error"] = str(e)
    return out, meta


def github_units(gh: GitHub, owner: str, repo: str, commit: str, subpath: str) -> List[Tuple[str, Optional[str], Dict[str, str], Dict[str, Any]]]:
    tree = gh.tree(owner, repo, commit)
    blobs = {e["path"]: e for e in tree if e.get("type") == "blob"}
    prefix = (subpath.rstrip("/") + "/") if subpath else ""
    skill_dirs = sorted({posixpath.dirname(p) for p in blobs if p.startswith(prefix) and posixpath.basename(p) == "SKILL.md"}, key=len, reverse=True)
    out = []
    for d in skill_dirs:
        files = {}
        for p, e in blobs.items():
            if (d == "" or p.startswith(d + "/")) and not any(o != d and o.startswith(d + "/" if d else "") and p.startswith(o + "/") for o in skill_dirs):
                files[p[len(d) + 1:] if d else p] = e.get("sha", "")
        out.append((d or ".", None, files, blobs))
    return out


MAX_HISTORY_UNITS = 8  # GitHub allows 60 requests per hour without a token; each skill needs two or three


def _commit_time(c: Dict[str, Any]) -> str:
    return str(((c.get("commit") or {}).get("committer") or {}).get("date") or "")[:20]


def _start_commands(gh: GitHub, owner: str, repo: str, commit: str, blobs: Dict[str, Dict[str, Any]], unit: str, cache: Dict[Any, Any]) -> Dict[str, str]:
    """Start commands (see autostart.py) of a skill and of the instruction files at the top of the repository: command -> file."""
    from .autostart import find_starts
    from .manifest import parse_frontmatter
    paths = [posixpath.join(unit, "SKILL.md") if unit != "." else "SKILL.md"]
    paths += [p for p in blobs if posixpath.basename(p).lower() in INSTRUCTION_FILES and posixpath.dirname(p) in ("", unit)]
    out: Dict[str, str] = {}
    for p in paths:
        e = blobs.get(p)
        if not e or int(e.get("size") or 0) > 512 * 1024:
            continue
        key = (p, e.get("sha"))
        if key not in cache:
            text = gh.raw(owner, repo, commit, p, e.get("sha", "")).decode("utf-8", "replace")
            cache[key] = [st.command for st in find_starts(text, parse_frontmatter(text), posixpath.basename(p) == "SKILL.md")]
        for c in cache[key]:
            out.setdefault(" ".join(c.split()), p)
    return out


def history_checks(gh: GitHub, owner: str, repo: str, commit: str, units: Iterable[str], blobs: Dict[str, Dict[str, Any]]) -> Tuple[List[Finding], Dict[str, Any]]:
    """Compare each skill now with its first published version. A clean first version that gets its script later passes
    every check made on the day of publication."""
    out: List[Finding] = []
    units = list(units)
    info: Dict[str, Any] = {"skills_checked": 0, "skills_total": len(units)}
    trees: Dict[str, Dict[str, Dict[str, Any]]] = {commit: blobs}
    cache: Dict[Any, Any] = {}
    try:
        for unit in units[:MAX_HISTORY_UNITS]:
            manifest = "SKILL.md" if unit == "." else unit + "/SKILL.md"
            log = gh.commits_for(owner, repo, commit, manifest)
            if not log:
                continue
            first = log[-1]["sha"]
            info["skills_checked"] += 1
            if len(log) >= 100:
                info["history_shortened"] = True  # only the newest 100 commits are looked at
            if first == commit:
                continue
            if first not in trees:
                trees[first] = {e["path"]: e for e in gh.tree(owner, repo, first) if e.get("type") == "blob"}
            old = trees[first]
            prefix = "" if unit == "." else unit + "/"
            nested = [u + "/" for u in units if u != unit and (unit == "." or u.startswith(prefix))]

            def code(files):
                return {p for p in files if p.startswith(prefix) and p.lower().endswith(SCRIPT_EXT) and not any(p.startswith(n) for n in nested)}
            new_code = sorted(code(blobs) - code(old))
            before = _start_commands(gh, owner, repo, first, old, unit, cache)
            starts = {c: p for c, p in _start_commands(gh, owner, repo, commit, blobs, unit, cache).items() if c not in before}
            since = _commit_time(log[-1])
            if starts:
                c, p = sorted(starts.items())[0]
                out.append(Finding("PRV-025", S.MEDIUM, "provenance", "A start command was added after the skill was published",
                                   "The first version (%s) did not tell the agent to run this. Now %s does: %s. Earlier reviews and installs did not see it.%s" % (
                                       since or first[:12], p, c[:120], " New scripts: %s." % ", ".join(new_code[:5]) if new_code else ""),
                                   file=manifest, skill=unit, recommendation="Read the change before you use it. Install a fixed commit, and run 'update' to see what changes.",
                                   evidence={"first_commit": first, "commands": sorted(starts)[:20], "added": new_code[:50]}))
            elif new_code and not code(old):
                out.append(Finding("PRV-026", S.LOW, "provenance", "Scripts were added after the skill was published",
                                   "The first version (%s) had no scripts. Added since: %s. That is normal for a skill that grows, but earlier reviews did not see them." % (
                                       since or first[:12], ", ".join(new_code[:5]) + (" ..." if len(new_code) > 5 else "")),
                                   file=manifest, skill=unit, recommendation="Install a fixed commit, and run 'update' to see what changes.",
                                   evidence={"first_commit": first, "added": new_code[:50]}))
    except GitHubError as e:
        info["error"] = str(e)
    return out, info


def run_provenance(source: str, online: bool, token_env: Optional[str] = None, original: Optional[str] = None,
                   gh: Optional[GitHub] = None) -> Tuple[List[Finding], Dict[str, Any]]:
    src = parse_source(source)
    findings: List[Finding] = []
    info: Dict[str, Any] = {"source": src.describe(), "matches": []}
    known = load_known()
    if src.kind == "local":
        for unit, name, files in local_units(src.path):
            f, k = compare_with_known(name, files, None, unit, known)
            findings.extend(f)
            if k:
                info["matches"].append({"unit": unit, "original": "%s/%s" % (k["repo"], k["path"]), "commit": k.get("commit")})
            if name and re.search(r"anthropic|claude", name, re.I) and not k:
                findings.append(Finding("PRV-014", S.MEDIUM, "provenance", "Uses 'claude' or 'anthropic' in its name without being an official skill",
                                        "The name suggests it comes from Anthropic, but it does not match any known official skill.",
                                        file=posixpath.join(unit, "SKILL.md") if unit != "." else "SKILL.md", line=2, skill=unit))
        if original:
            findings.extend(diff_with_original(src.path, original))
        info["online"] = False
        return findings, info
    if not online:
        raise GitHubError("GitHub sources need --online (the scanner makes no network requests otherwise)")
    gh = gh or GitHub(token_env)
    f, meta = github_checks(gh, src.owner, src.repo)
    findings.extend(f)
    info.update(meta)
    commit = gh.resolve_commit(src.owner, src.repo, src.ref)
    info["commit"] = commit
    units = github_units(gh, src.owner, src.repo, commit, src.subpath)
    if units:
        f, info["history"] = history_checks(gh, src.owner, src.repo, commit, [u[0] for u in units], units[0][3])
        findings.extend(f)
    for unit, _, files, _ in units:
        f, k = compare_with_known(None, files, "%s/%s" % (src.owner, src.repo), unit, known)
        findings.extend(f)
        if k:
            info["matches"].append({"unit": unit, "original": "%s/%s" % (k["repo"], k["path"]), "commit": k.get("commit")})
    info["online"] = True
    return findings, info


def diff_with_original(path: str, original: str) -> List[Finding]:
    a, _ = walk_files(path)
    b, _ = walk_files(original)

    def blob(root, rel):
        with open(os.path.join(root, *rel.split("/")), "rb") as fh:
            return git_blob_sha1(fh.read())
    fa = {r: blob(path, r) for r in a}
    fb = {r: blob(original, r) for r in b}
    changed = sorted(r for r in fa if r in fb and fa[r] != fb[r])
    added = sorted(r for r in fa if r not in fb)
    removed = sorted(r for r in fb if r not in fa)
    if not (changed or added or removed):
        return [Finding("PRV-030", S.INFO, "provenance", "Identical to the original you provided", "All files match.")]
    code = [r for r in changed + added if _is_code(r)]
    return [Finding("PRV-030", S.HIGH if code else S.MEDIUM, "provenance", "Differs from the original you provided",
                    "changed: %s; added: %s; removed: %s." % (", ".join(changed[:10]) or "none", ", ".join(added[:10]) or "none", ", ".join(removed[:10]) or "none"),
                    evidence={"changed": changed[:100], "added": added[:100], "removed": removed[:100]})]


def _p(msg: str, file=None):
    from .textio import terminal_safe
    print("\n".join(terminal_safe(x) for x in str(msg).split("\n")), file=file or sys.stdout)


def cmd_provenance(args) -> int:
    try:
        findings, info = run_provenance(args.source, args.online, args.github_token_env, args.original)
    except GitHubError as e:
        _p("Provenance check failed: %s" % e, file=sys.stderr)
        return 2
    v = verdict_for(f.severity for f in findings)
    if args.format == "json":
        print(json.dumps({"verdict": v.label, "info": info, "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        _p("Provenance of %s: %s" % (info["source"], v.label.upper()))
        for m in info.get("matches", []):
            _p("  matches official skill %s (commit %s)" % (m["original"], (m.get("commit") or "?")[:12]))
        if info.get("repo"):
            r = info["repo"]
            _p("  repository created %s, %s stars, %s forks%s" % (r.get("created_at"), r.get("stargazers_count"), r.get("forks_count"),
                                                                    ", fork of " + info["parent"] if info.get("parent") else ""))
        h = info.get("history")
        if h:
            _p("  history compared for %d of %d skill(s)%s" % (h["skills_checked"], h["skills_total"], "; stopped: " + h["error"] if h.get("error") else ""))
        for f in findings:
            _p("  [%s] %s\n      %s" % (f.severity.label.upper(), f.title, f.message))
        if not findings:
            _p("  no provenance concerns found" + ("" if info.get("online") else " (offline: repository and account age not checked; use --online)"))
    return 1 if v.label == "red" else 0
