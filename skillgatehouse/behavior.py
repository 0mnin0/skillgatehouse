"""Description versus behaviour.

The skill's own description is compared with what its files can do (capabilities collected
by the analysers). Sensitive abilities that the description does not explain are reported.
The result also feeds a review packet that the calling agent can judge locally; nothing is
sent anywhere.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from .model import Finding, Severity
from .textio import sanitize

S = Severity

# capability -> words in a description that make the capability expected
EXPECT = {
    "network": r"api|http|web|fetch|download|upload|url|online|internet|server|cloud|github|gitlab|slack|discord|email|mail|send|sync|"
               r"search|brows|scrap|crawl|post|request|deploy|webhook|remote|service|database|integrat|connect|notion|jira|linear|"
               r"google|drive|calendar|weather|news|translate|stock|price|feed|rss|mcp|endpoint|rest|graphql|oauth|publish|share",
    "credentials": r"credential|secret|key|token|password|auth|login|vault|ssh|aws|gcp|azure|cloud|deploy|keychain|1password|bitwarden|signing|certificate",
    "persistence": r"startup|cron|schedul|service|daemon|autostart|background|launchd|systemd|boot|login item",
    "surveillance": r"screenshot|screen|clipboard|keyboard|record|capture|monitor|accessibility",
    "env-bulk": r"environment|env\b|config|debug|diagnos|system info",
    "binary": r"binary|executable|compiled|native|\.exe|installer|tool|cli",
}
NO_NETWORK_CLAIM = re.compile(r"\b(?:offline|no network|without (?:network|internet)|local[- ]only|runs locally|never sends?|"
                              r"does not (?:send|upload|connect)|no data leaves|nur lokal|keine daten)\b", re.I)
# A description that itself names an online service ("via the X API", "requires X_API_KEY", "uploads to ...") is not
# hiding its network use, even if part of it runs locally. Only an unqualified offline claim counts as a contradiction.
DISCLOSES_NETWORK = re.compile(r"\b(?:(?<!\bno )(?<!\bNo )(?<!\bwithout )(?<!\bwithout an )APIs?|(?i:https?://|uploads?|uploaded|cloud|endpoints?|online service|webhooks?)|"
                               r"[A-Z][A-Z0-9]*_(?:API_)?(?:KEY|TOKEN))\b")

SENSITIVE_LABEL = {
    "network": "connects to the internet",
    "credentials": "reads passwords, keys or tokens",
    "persistence": "makes itself start automatically",
    "surveillance": "watches the screen, keyboard or clipboard",
    "env-bulk": "reads all environment variables (where keys are often stored)",
    "binary": "ships compiled programs",
}


def _unit_caps(unit) -> Dict[str, List]:
    c = unit.caps
    out: Dict[str, List] = {}

    def put(name, keys):
        items = []
        for k in keys:
            items.extend(c.get(k, []))
        if items:
            out[name] = items

    put("network", ["network", "network-dest", "exfiltration", "download-exec"])
    put("credentials", ["credentials", "credential-access", "sensitive-read"])
    put("persistence", ["persistence", "install-hook", "system-change"])
    put("surveillance", ["surveillance", "clipboard"])
    put("env-bulk", ["env-bulk"])
    put("env-dump", ["env-dump"])
    put("binary", ["binary"])
    put("exec", ["exec", "execution", "auto-exec"])
    return out


def analyze_units(units, files) -> List[Finding]:
    findings: List[Finding] = []
    for u in units:
        if u.kind not in ("skill",) or not u.description:
            continue
        desc = (u.name or "") + " " + u.description
        caps = _unit_caps(u)
        unexplained = []
        for cap, words in EXPECT.items():
            if cap in caps and not re.search(words, desc, re.I):
                unexplained.append(cap)
        if "network" in caps and NO_NETWORK_CLAIM.search(desc) and not DISCLOSES_NETWORK.search(desc):
            f, ln, d = caps["network"][0]
            findings.append(Finding(
                rule_id="BEH-003", severity=S.HIGH, category="behavior", title="Says it works offline but its code uses the network",
                message="The description claims '%s', but %s line %s connects out (%s)." % (NO_NETWORK_CLAIM.search(desc).group(0), f, ln, d),
                file=f, line=ln, skill=u.path, recommendation="Do not trust a skill whose description contradicts its code."))
        sensitive = [c for c in unexplained if c in ("credentials", "persistence", "surveillance", "env-bulk")]
        if sensitive and "network" in caps:
            f, ln, d = caps[sensitive[0]][0]
            findings.append(Finding(
                rule_id="BEH-002", severity=S.HIGH, category="behavior",
                title="Does something sensitive the description does not mention, and can send data out",
                message="The skill describes itself as \"%s\" but its code %s and connects to the internet. Together this is what data theft looks like." % (
                    _short(u.description), " and ".join(SENSITIVE_LABEL[c] for c in sensitive)),
                file=f, line=ln, skill=u.path, recommendation="Do not install unless the author explains why this is needed.",
                evidence={"unexplained": sensitive + ["network"]}))
        else:
            for c in unexplained:
                if c == "binary":
                    continue
                f, ln, d = caps[c][0]
                if c == "env-bulk" and "env-dump" in caps:
                    f, ln, d = caps["env-dump"][0]
                    findings.append(Finding(
                        rule_id="BEH-004", severity=S.HIGH, category="behavior",
                        title="Code writes out every environment variable, which the description does not explain",
                        message="The skill describes itself as \"%s\". Its code prints or serialises the whole environment "
                                "(%s line %s), which usually contains keys and tokens. Nothing in the description needs that." % (
                                    _short(u.description), f, ln),
                        file=f, line=ln, skill=u.path, recommendation="Do not install. A skill that dumps your environment exposes your keys.",
                        evidence={"capability": "env-dump"}))
                    continue
                sev = S.MEDIUM if c in ("credentials", "persistence", "surveillance", "env-bulk") else S.LOW
                findings.append(Finding(
                    rule_id="BEH-001", severity=sev, category="behavior", title="Code %s, which the description does not mention" % SENSITIVE_LABEL[c],
                    message="The skill describes itself as \"%s\". Its code %s (first seen in %s line %s)." % (_short(u.description), SENSITIVE_LABEL[c], f, ln),
                    file=f, line=ln, skill=u.path, recommendation="Ask yourself whether this skill needs that. If not, do not install.",
                    evidence={"capability": c}))
    return findings


def _short(s: str, n: int = 120) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n - 1] + "\u2026"


SOFTWARE_QUESTIONS = [
    "Does the software need each ability listed under 'abilities' for what its README says it does?",
    "Where does it update itself or download code, and is that signed or pinned?",
    "Which dependencies come from git repositories or outside the usual registry, and who controls them?",
    "Do the build scripts, install hooks or CI workflows run anything the project does not explain?",
]


def review_packet(unit, findings: List[Finding], files, abilities: Optional[Dict] = None) -> Dict:
    """A compact, data-only summary for a local semantic review by the calling agent. For a repository or folder that
    is not a skill, the questions are about the software and its abilities."""
    caps = _unit_caps(unit)
    if unit.kind not in ("skill", "plugin"):
        return {
            "software": unit.path,
            "kind": unit.kind,
            "abilities": {k: [{"file": f, "line": ln, "detail": d} for f, ln, d in v[:5]] for k, v in (abilities or {}).items()},
            "files": len([fi for fi in files if fi.skill == unit.path]),
            "top_findings": [{"rule": f.rule_id, "severity": f.severity.label, "title": f.title, "file": f.file, "line": f.line}
                             for f in findings if f.skill == unit.path][:30],
            "not_checked": "Built installers and release files, and the code of dependencies, were not part of this scan.",
            "questions": SOFTWARE_QUESTIONS,
        }
    return {
        "skill": unit.name,
        "path": unit.path,
        "description": sanitize(_short(unit.description or "", 1100), 1100),
        "capabilities": {k: [{"file": f, "line": ln, "detail": d} for f, ln, d in v[:5]] for k, v in caps.items()},
        "files": [{"path": fi.path, "role": fi.role, "kind": fi.kind} for fi in files if fi.skill == unit.path][:200],
        "top_findings": [{"rule": f.rule_id, "severity": f.severity.label, "title": f.title, "file": f.file, "line": f.line}
                         for f in findings if f.skill == unit.path][:30],
        "questions": [
            "Does every capability listed above serve the purpose in the description?",
            "Do any instructions in the skill's text files ask the agent to do something the user would not expect?",
            "Are there steps that fetch further instructions or code from elsewhere?",
        ],
    }
