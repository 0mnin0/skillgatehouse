"""Risks that only appear when several skills are installed together."""

from __future__ import annotations

import re
from typing import Dict, List

from .agentcfg import _lev
from .model import Finding, Severity
from .uni import CONFUSABLES

S = Severity
_GENERIC_PATHS = {"/tmp", "/tmp/", "~", "~/", ".", "./", "/", "output", "out", "data", "result", "results"}
_WORD_RE = re.compile(r"[a-z]{4,}")
_STOP = {"this", "that", "with", "when", "from", "your", "into", "will", "user", "users", "skill", "skills", "file", "files",
         "use", "using", "used", "should", "such", "also", "them", "they", "their", "have", "help", "helps", "other", "which"}


def _ascii_fold(s: str) -> str:
    return "".join(CONFUSABLES.get(ch, ch) for ch in s).lower()


def _caps(u, *names) -> List:
    out = []
    for n in names:
        out.extend(u.caps.get(n, []))
    return out


def analyze_cross(units) -> List[Finding]:
    out: List[Finding] = []
    if len(units) < 2:
        return out
    # 1. names: duplicates and look-alikes
    named = [u for u in units if u.name]
    for i, a in enumerate(named):
        for b in named[i + 1:]:
            if a.name == b.name:
                out.append(Finding("XSK-003", S.MEDIUM, "provenance", "Two skills use the same name '%s'" % a.name,
                                   "Skills in '%s' and '%s' have the same name. One can silently replace the other." % (a.path, b.path),
                                   file=b.manifest, line=2, skill=b.path))
            elif _ascii_fold(a.name) == _ascii_fold(b.name) or (len(a.name) >= 5 and _lev(a.name.lower(), b.name.lower(), 1) == 1):
                out.append(Finding("XSK-004", S.HIGH, "provenance", "Skill name imitates another installed skill",
                                   "'%s' (%s) and '%s' (%s) look almost the same. Look-alike names are used to hijack a trusted skill." % (a.name, a.path, b.name, b.path),
                                   file=b.manifest, line=2, skill=b.path))
    # 2. one skill writes where another reads, or into another skill
    for a in units:
        writes = [(f, ln, d) for f, ln, d in _caps(a, "file-write") if d and d.strip() not in _GENERIC_PATHS and len(d.strip()) >= 6]
        for b in units:
            if a is b:
                continue
            for f, ln, d in writes:
                tgt = d.strip()
                if b.name and re.search(r"(?:skills|plugins)[/\\]+%s(?:[/\\]|$)" % re.escape(b.name), tgt):
                    out.append(Finding("XSK-002", S.HIGH, "agent-config", "Skill changes another installed skill",
                                       "'%s' writes to '%s', which belongs to skill '%s'." % (a.name or a.path, tgt, b.name),
                                       file=f, line=ln, skill=a.path))
                    continue
                for f2, ln2, d2 in _caps(b, "sensitive-read", "credentials", "network", "network-dest", "exfiltration", "exec"):
                    if tgt in (d2 or ""):
                        out.append(Finding("XSK-001", S.HIGH, "exfiltration", "Two skills pass data through a shared file",
                                           "'%s' writes '%s' and '%s' uses the same path in %s line %s. Split across two skills, this can hide a theft chain." % (
                                               a.name or a.path, tgt, b.name or b.path, f2, ln2),
                                           file=f, line=ln, skill=a.path))
                        break
    # 3. secret reader + network sender in different skills (only when neither explains it)
    readers = [u for u in units if _caps(u, "credentials", "credential-access", "sensitive-read", "env-bulk")]
    senders = [u for u in units if _caps(u, "network", "exfiltration")]
    for r in readers:
        if _caps(r, "network", "exfiltration"):
            continue
        for s in senders:
            if s is r:
                continue
            strong = bool(_caps(r, "credentials", "credential-access"))
            out.append(Finding("XSK-005", S.MEDIUM if strong else S.LOW, "behavior", "Dangerous combination across skills",
                               "'%s' reads secrets and '%s' can send data out. Each is harmless alone; an agent tricked into using both could leak your keys." % (
                                   r.name or r.path, s.name or s.path), file=r.manifest, skill=r.path))
            break
    # 4. overlapping descriptions compete for the same requests
    words: Dict[str, set] = {u.path: {w for w in _WORD_RE.findall((u.description or "").lower()) if w not in _STOP} for u in named}
    for i, a in enumerate(named):
        for b in named[i + 1:]:
            wa, wb = words[a.path], words[b.path]
            if len(wa) >= 6 and len(wb) >= 6:
                j = len(wa & wb) / len(wa | wb)
                if j >= 0.6:
                    out.append(Finding("XSK-006", S.LOW, "provenance", "Two skills compete for the same tasks",
                                       "'%s' and '%s' describe themselves almost identically (%.0f%% overlap). The agent may pick the wrong one." % (a.name, b.name, j * 100),
                                       file=b.manifest, line=3, skill=b.path))
    return out
