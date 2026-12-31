"""Packages shipped inside a skill (node_modules).

A bundled package is not a bad sign on its own. It becomes one when it uses the name of a package that
contains no code in the original, but does contain code here: nobody looks twice at a tsconfig preset.
The list of such packages, with sources, is data/codefree_packages.json.
"""

from __future__ import annotations

import json
import os
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .model import Finding, Severity

S = Severity
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "codefree_packages.json")
_PKG_RE = re.compile(r"^(.*?(?:^|/)node_modules)/((?:@[^/]+/)?[^/]+)/(.+)$")
_CODE_RE = re.compile(r"\.(?:js|mjs|cjs|jsx|ts|mts|cts|tsx|node|wasm|sh|bash|py|ps1|bat|cmd|exe|dll|so|dylib)$", re.I)
_DECL_RE = re.compile(r"\.d\.(?:[\w-]+\.)?[mc]?ts$", re.I)
_cache: Optional[Tuple[Set[str], Tuple[str, ...]]] = None


def load_codefree() -> Tuple[Set[str], Tuple[str, ...]]:
    global _cache
    if _cache is None:
        try:
            with open(DATA, "r", encoding="utf-8") as fh:
                d = json.load(fh)
            _cache = ({p["name"].lower() for p in d.get("packages", [])}, tuple(s["scope"].lower() for s in d.get("scopes", [])))
        except (OSError, ValueError, KeyError, TypeError):
            _cache = (set(), ())
    return _cache


def split_package(rel: str) -> Optional[Tuple[str, str, str]]:
    """'a/node_modules/@x/y/z.js' -> ('a/node_modules', '@x/y', 'z.js'), for the innermost node_modules."""
    m = None
    pos = rel.rfind("node_modules/")
    if pos < 0 or (pos and rel[pos - 1] != "/"):
        return None
    m = _PKG_RE.match(rel[pos:])
    return (rel[:pos] + "node_modules", m.group(2), m.group(3)) if m else None


def check_bundled(files: Iterable, skill_of) -> List[Finding]:
    """files: FileInfo objects. skill_of: function from a path to its skill folder."""
    names, scopes = load_codefree()
    code_kinds = {"js", "shell", "python", "powershell", "batch"}
    pkgs: Dict[Tuple[str, str], List[str]] = {}
    for f in files:
        got = split_package(f.path)
        if got is None or got[1].startswith("."):
            continue
        base, pkg, rest = got
        lst = pkgs.setdefault((base, pkg), [])
        if (_CODE_RE.search(rest) or f.kind in code_kinds) and not _DECL_RE.search(rest):
            lst.append(f.path)
    out: List[Finding] = []
    folders: Dict[str, List[str]] = {}
    for (base, pkg), code in sorted(pkgs.items()):
        folders.setdefault(base, []).append(pkg)
        low = pkg.lower()
        if code and (low in names or low.startswith(scopes or ("\0",))):
            out.append(Finding(
                "PKG-002", S.HIGH, "supply-chain", "Bundled package '%s' contains code that the original does not have" % pkg[:80],
                "The npm package '%s' ships no program code, only configuration or type files. The copy in this skill contains %s. "
                "The familiar name hides a foreign program." % (pkg[:80], ", ".join(c.rsplit("/", 1)[-1][:60] for c in code[:4])),
                file=code[0], skill=skill_of(code[0]), recommendation="Do not install. Delete the bundled folder and get the package from npm if you need it.",
                evidence={"package": pkg[:120], "files": code[:20]}))
    for base, lst in sorted(folders.items())[:20]:
        first = "%s/%s" % (base, lst[0])
        out.append(Finding(
            "PKG-001", S.LOW, "supply-chain", "Ships a node_modules folder (%d package%s)" % (len(lst), "" if len(lst) == 1 else "s"),
            "'%s' contains copies of npm packages: %s%s. They were checked like any other file, but not compared with the originals. "
            "A package manager would fetch and verify them instead." % (base, ", ".join(p[:60] for p in lst[:8]), " ..." if len(lst) > 8 else ""),
            file=first, skill=skill_of(first), recommendation="Prefer skills that list their packages in package.json with a lock file."))
    return out
