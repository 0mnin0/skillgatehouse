"""Lockfile with exact versions and SHA-256 per file, plus safe tree hashing.

Format (JSON, stable key order):
{
  "lockfileVersion": 1,
  "generator": "skillgatehouse 0.1.0",
  "skills": {
    "<name>": {
      "source": {"type": "github", "owner": "...", "repo": "...", "path": "...", "commit": "<40 hex>"} | {"type": "local", "path": "..."},
      "mode": "original" | "instructions-only",
      "installed_at": "2026-12-11T09:00:00Z",
      "verdict": "green",
      "tree_sha256": "...",
      "files": {"SKILL.md": "<sha256>", ...},
      "quarantined": ["scripts/run.py", ...]
    }
  }
}
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import time
from typing import Dict, List, Optional, Tuple

from . import TOOL_NAME, __version__
from .fsutil import is_link

LOCK_VERSION = 1
# A skill name is a folder name below the install destination: never a path.
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_REL_BAD = re.compile(r"[\x00-\x1f\x7f\\:]")


def valid_name(name) -> bool:
    return isinstance(name, str) and NAME_RE.fullmatch(name) is not None


def valid_rel(rel) -> bool:
    """A relative file path inside a skill folder: no traversal, no absolute paths, no control characters."""
    if not isinstance(rel, str) or not rel or len(rel) > 1024 or rel.startswith("/") or _REL_BAD.search(rel):
        return False
    return all(part not in ("", ".", "..") for part in rel.split("/"))
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_BINARY = getattr(os, "O_BINARY", 0)


def sha256_file(path: str, max_bytes: Optional[int] = None) -> str:
    fd = os.open(path, os.O_RDONLY | O_NOFOLLOW | O_BINARY)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        h = hashlib.sha256()
        read = 0
        while True:
            b = os.read(fd, 1048576)
            if not b:
                break
            h.update(b)
            read += len(b)
            if max_bytes is not None and read > max_bytes:
                raise OSError("file too large")
        return h.hexdigest()
    finally:
        os.close(fd)


def walk_files(root: str, max_files: int = 20000, max_depth: int = 40) -> Tuple[List[str], List[str]]:
    """Regular files under root as sorted relative posix paths, without following links.
    Returns (files, problems) where problems lists links and special files that were skipped."""
    files: List[str] = []
    problems: List[str] = []

    def rec(d: str, rel: str, depth: int):
        if depth > max_depth:
            problems.append("too deep: " + rel)
            return
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as e:
            problems.append("unreadable: %s (%s)" % (rel or ".", e.strerror))
            return
        for e in entries:
            r = e.name if not rel else rel + "/" + e.name
            try:
                st = os.lstat(e.path)  # not DirEntry.stat(): see fsutil
            except OSError as err:
                problems.append("unreadable: %s (%s)" % (r, getattr(err, "strerror", None) or type(err).__name__))
                continue
            if is_link(st):  # symbolic links, and junctions on Windows
                problems.append("link: " + r)
            elif stat.S_ISDIR(st.st_mode):
                if e.name == ".git":
                    continue
                rec(e.path, r, depth + 1)
            elif stat.S_ISREG(st.st_mode):
                if len(files) >= max_files:
                    problems.append("too many files")
                    return
                files.append(r)
            else:
                problems.append("special file: " + r)

    rec(root, "", 0)
    return files, problems


def tree_digest(root: str, files: Optional[List[str]] = None) -> Tuple[str, List[Tuple[str, str]]]:
    if files is None:
        files, _ = walk_files(root)
    pairs = []
    for rel in sorted(files):
        pairs.append((rel, sha256_file(os.path.join(root, *rel.split("/")))))
    return digest_of(pairs), pairs


def digest_of(pairs: List[Tuple[str, str]]) -> str:
    h = hashlib.sha256()
    for rel, sha in sorted(pairs):
        h.update(rel.encode("utf-8", "surrogateescape") + b"\0" + sha.encode() + b"\n")
    return h.hexdigest()


class Lockfile:
    def __init__(self, path: str):
        self.path = path
        self.data: Dict = {"lockfileVersion": LOCK_VERSION, "generator": "%s %s" % (TOOL_NAME, __version__), "skills": {}}
        self.error: Optional[str] = None
        self.invalid: List[str] = []
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    d = json.load(fh)
                if isinstance(d, dict) and isinstance(d.get("skills"), dict):
                    self.data = d
                    self._validate()
                else:
                    self.error = "lockfile has an unexpected format"
            except (OSError, ValueError) as e:
                self.error = "cannot read lockfile: %s" % str(e)[:100]

    def _validate(self):
        """Drop entries whose name or file paths could point outside the install folder. A lockfile can come from a
        cloned repository, so it is treated as untrusted input."""
        self.invalid: List[str] = []
        good = {}
        for name, entry in list(self.data["skills"].items()):
            files = entry.get("files") if isinstance(entry, dict) else None
            quar = entry.get("quarantined", []) if isinstance(entry, dict) else None
            if (valid_name(name) and isinstance(files, dict) and all(valid_rel(r) and isinstance(h, str) for r, h in files.items())
                    and isinstance(quar, list) and all(valid_rel(q) for q in quar)):
                good[name] = entry
            else:
                self.invalid.append(name if isinstance(name, str) else repr(name))
        self.data["skills"] = good

    @property
    def skills(self) -> Dict[str, Dict]:
        return self.data["skills"]

    def record(self, name: str, source: Dict, mode: str, verdict: str, pairs: List[Tuple[str, str]], quarantined: List[str],
               findings_summary: Optional[Dict] = None):
        self.skills[name] = {
            "source": source,
            "mode": mode,
            "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "verdict": verdict,
            "tree_sha256": digest_of(pairs),
            "files": {rel: sha for rel, sha in sorted(pairs)},
            "quarantined": sorted(quarantined),
        }
        if findings_summary:
            self.skills[name]["findings"] = findings_summary
        self.data["generator"] = "%s %s" % (TOOL_NAME, __version__)

    def save(self):
        d = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".skillgatehouse-lock-", suffix=".tmp", dir=d)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, indent=2, sort_keys=True)
                fh.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def verify_entry(install_dir: str, entry: Dict) -> Dict[str, List[str]]:
    """Compare an installed folder with its lockfile entry."""
    expected: Dict[str, str] = {r: h for r, h in entry.get("files", {}).items() if valid_rel(r)}
    out = {"modified": [], "missing": [], "added": [], "problems": []}
    if not os.path.isdir(install_dir) or os.path.islink(install_dir):
        out["missing"] = sorted(expected)
        out["problems"].append("install folder missing or replaced by a link")
        return out
    files, problems = walk_files(install_dir)
    out["problems"].extend(problems)
    present = set(files)
    for rel, sha in expected.items():
        if rel not in present:
            out["missing"].append(rel)
            continue
        try:
            if sha256_file(os.path.join(install_dir, *rel.split("/"))) != sha:
                out["modified"].append(rel)
        except OSError as e:
            out["problems"].append("%s: %s" % (rel, e))
    out["added"] = sorted(present - set(expected))
    return out
