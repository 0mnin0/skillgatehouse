"""Core data types: severities, findings, verdicts."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError("unknown severity: %r" % value)


def bump(sev: Severity, steps: int = 1) -> Severity:
    return Severity(max(Severity.INFO, min(Severity.CRITICAL, int(sev) + steps)))


class Verdict(enum.IntEnum):
    GREEN = 0
    YELLOW = 1
    RED = 2

    @property
    def label(self) -> str:
        return self.name.lower()


def verdict_for(severities) -> Verdict:
    worst = max((int(s) for s in severities), default=-1)
    if worst >= Severity.HIGH:
        return Verdict.RED
    if worst >= Severity.MEDIUM:
        return Verdict.YELLOW
    return Verdict.GREEN


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    category: str
    title: str
    message: str
    file: Optional[str] = None
    line: Optional[int] = None
    snippet: Optional[str] = None
    recommendation: Optional[str] = None
    skill: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)

    def key(self):
        return (self.rule_id, self.file, self.line)

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity.label,
            "category": self.category,
            "title": self.title,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "recommendation": self.recommendation,
            "skill": self.skill,
        }
        if self.evidence:
            d["evidence"] = self.evidence
        return d


@dataclass
class FileInfo:
    path: str  # posix-style path relative to the scan root
    size: int
    kind: str  # e.g. "text", "python", "pe", "elf", "symlink", "special"
    sha256: Optional[str] = None
    role: str = "other"
    analyzed: bool = False
    partial: bool = False
    skill: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "kind": self.kind,
            "sha256": self.sha256,
            "role": self.role,
            "analyzed": self.analyzed,
            "partial": self.partial,
            "skill": self.skill,
        }


@dataclass
class Limits:
    max_files: int = 20000
    max_depth: int = 40
    max_file_bytes: int = 64 * 1024 * 1024  # read/hash cap per file
    max_analyze_bytes: int = 4 * 1024 * 1024  # full text analysis cap per file
    max_total_bytes: int = 1024 * 1024 * 1024
    timeout_seconds: float = 300.0
    per_file_seconds: float = 30.0
    max_decode_depth: int = 3
    max_archive_members: int = 2000
    max_archive_member_bytes: int = 8 * 1024 * 1024
    max_archive_total_bytes: int = 64 * 1024 * 1024


CATEGORIES = {
    "execution": "Runs commands or code",
    "download-exec": "Downloads and runs code",
    "exfiltration": "Sends data out",
    "credentials": "Touches secrets or credentials",
    "persistence": "Survives restarts or changes the system",
    "privilege": "Gains more rights",
    "destructive": "Deletes or damages data",
    "evasion": "Hides from users or security tools",
    "obfuscation": "Hidden or encoded content",
    "injection": "Hidden instructions for the AI agent",
    "agent-config": "Changes how your AI agent behaves",
    "unicode": "Invisible or look-alike characters",
    "binary": "Executable programs or archives",
    "supply-chain": "Installs or loads code from elsewhere",
    "provenance": "Where the skill comes from",
    "ioc": "Known malware indicator",
    "behavior": "Does more than it says",
    "cross-skill": "Dangerous combination of skills",
    "secrets": "Contains a credential",
    "manifest": "Skill description and metadata",
    "scanner": "Scan coverage",
}
