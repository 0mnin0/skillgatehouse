"""Reviewed baselines: accept known findings explicitly, fail on anything new.

A baseline is only ever read from a path the user passes with --baseline. It is never
picked up from the scanned folder. Accepted findings stay visible in every report.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, List, Set

from .model import Finding, Severity

SCHEMA = 2
# Coverage findings say "this part was not checked". Accepting one once would turn every later incomplete scan green.
NEVER_BASELINED_PREFIXES = ("LIM-",)
NEVER_BASELINED = {"FS-005", "BAS-001"}


def can_baseline(f: Finding) -> bool:
    return f.severity > Severity.INFO and not f.rule_id.startswith(NEVER_BASELINED_PREFIXES) and f.rule_id not in NEVER_BASELINED


def fingerprint(f: Finding) -> str:
    """Stable across line moves: rule, severity, file, title and the matched text. A finding whose severity rises
    no longer matches its accepted entry."""
    match = ""
    if isinstance(f.evidence, dict):
        match = str(f.evidence.get("match") or f.evidence.get("value") or "")
    raw = "|".join((f.rule_id, f.severity.label, f.file or "", f.title, f.snippet or "", match))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:32]


def load(path: str) -> Set[str]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("findings"), list):
        raise ValueError("not a %s baseline file (schema %d)" % ("skillgatehouse", SCHEMA))
    return {str(e.get("fingerprint")) for e in data["findings"] if isinstance(e, dict) and e.get("fingerprint")}


def apply(res, accepted: Set[str], path: str, target: str) -> None:
    keep: List[Finding] = []
    for f in res.findings:
        if can_baseline(f) and fingerprint(f) in accepted:
            res.baselined.append(f)
        else:
            keep.append(f)
    res.findings = keep
    res.baseline_path = path
    try:
        inside = os.path.commonpath([os.path.realpath(path), os.path.realpath(target)]) == os.path.realpath(target)
    except ValueError:
        inside = False
    if inside:
        res.findings.append(Finding("BAS-001", Severity.MEDIUM, "evasion", "The baseline file is inside the scanned folder",
                                    "A skill could ship its own list of 'accepted' findings. Keep baselines outside the folder you scan.",
                                    file=os.path.relpath(os.path.realpath(path), os.path.realpath(target)).replace(os.sep, "/")))


def write(res, path: str) -> int:
    entries: List[Dict[str, Any]] = []
    seen = set()
    for f in sorted(res.findings + res.baselined, key=lambda x: (x.file or "", x.rule_id, x.line or 0)):
        if not can_baseline(f):
            continue
        fp = fingerprint(f)
        if fp in seen:
            continue
        seen.add(fp)
        # no titles or snippets: the file stays inert data (look rules up with the 'rules' command)
        entries.append({"fingerprint": fp, "rule_id": f.rule_id, "severity": f.severity.label, "file": f.file, "line": f.line})
    doc = {"schema": SCHEMA, "about": "Findings reviewed and accepted by a person. Regenerate with --write-baseline and review the diff.",
           "findings": entries}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, ensure_ascii=True)
        fh.write("\n")
    return len(entries)
