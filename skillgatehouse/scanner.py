"""Scan orchestration: a safe file walker and the per-file analysis pipeline.

Safety properties:
* never follows symbolic links (reported instead), never opens non-regular files
* never executes, imports or evaluates anything from the target
* size, count, depth, decode and time limits; hitting a limit is reported (fail closed)
* no configuration, exclusion or suppression is ever read from the target
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import posixpath
import re
import shlex
import signal
import stat
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import __version__, TOOL_NAME
from .agentcfg import INSTRUCTION_FILES, analyze_config, config_kind
from .archives import binary_strings, embedded_payloads, inspect_archive, inspect_ole, inspect_pdf, inspect_pickle, trailing_zip
from .encoded import find_blobs
from .github import blob_ids
from .fsutil import is_link, link_target_inside, open_listed
from .filetypes import (ARCHIVE_KINDS, EXECUTABLE_KINDS, MEDIA_KINDS, classify, describe, extension_mismatch)
from .injection import AI_DIRECT_RE, INJ_RULES, hidden_blocks, padding_tricks
from .ioc import IocDb, IocMatch, load_db
from .jsscan import analyze_js
from .manifest import analyze_manifest
from .nlintent import analyze_intent
from .model import CATEGORIES, FileInfo, Finding, Limits, Severity, Verdict, bump, verdict_for
from .pyast import analyze_python
from .rules import AGENT_CONFIG_PATHS, KNOWN_INSTALLERS, RULES, Rule, _join_continuations, deobfuscate_view
from .textio import C_FAMILY_KINDS, LineIndex, blank_spans, c_family_comments, c_family_spans, decode_bytes, line_snippet, sanitize, strip_comments
from .uni import normalize_view, scan_unicode

S = Severity
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

ALL_TEXT_RULES: List[Rule] = RULES + INJ_RULES
# Credential stores are never opened, wherever they appear (the scanner never reads credentials).
CREDENTIAL_FILES = {".credentials.json", ".git-credentials", ".netrc", "_netrc", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                    "id_ecdsa_sk", "id_ed25519_sk", ".pgpass", ".vault-token", ".claude.json", "application_default_credentials.json",
                    "access_tokens.db", "credentials.db", "key3.db", "key4.db", "logins.json", "login data", "cookies", "wallet.dat"}
CREDENTIAL_FILES |= {".npmrc", ".pypirc", ".dockercfg", ".s3cfg", ".boto", ".htpasswd", "credentials.toml", "legacy_credentials",
                     "credentials.json", "token.json", "client_secret.json", ".env", ".env.local", ".env.production", ".env.development",
                     ".env.staging", ".env.test", ".envrc", "secrets.env", "id_rsa.key", "keychain-db", "login.keychain-db"}
CREDENTIAL_PARENT_FILES = {(".aws", "credentials"), (".codex", "auth.json"), ("gh", "hosts.yml"), (".docker", "config.json"),
                           (".kube", "config"), (".azure", "accesstokens.json"), (".azure", "msal_token_cache.json"),
                           ("gcloud", "credentials.db"), ("gcloud", "access_tokens.db"), (".cargo", "credentials"), (".gem", "credentials")}
CREDENTIAL_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore", ".jks", ".ppk", ".kdbx", ".asc.key", ".gpg-key")


def is_credential_name(name: str, parent: str = "") -> bool:
    """File names that usually hold real keys, passwords or tokens. Such files are never opened."""
    n = name.lower()
    if n in CREDENTIAL_FILES or (parent.lower(), n) in CREDENTIAL_PARENT_FILES:
        return True
    return n.endswith(CREDENTIAL_SUFFIXES) and not n.endswith((".pub", ".pub.pem"))
MAX_PER_RULE_PER_FILE = 5
MAX_HITS_EXAMINED_PER_RULE = 60  # matches of one rule looked at per file and view, downgraded ones included
CODE_KINDS = {"python", "js", "shell", "powershell", "batch", "vbscript", "ruby", "perl", "php", "lua", "applescript", "script"} | set(C_FAMILY_KINDS)
DOC_KINDS = {"markdown", "text", "rst", "html"}
OBFUSCATING_HOW = re.compile(r"b64|b32|b16|a85|b85|base64|hex|chr|fromCharCode|atob|Buffer|rot|zlib|decompress|revers|join|"
                             r"replace|translate|maketrans|escaped|decode|unquote|unescape|concat", re.I)

_EXAMPLE_MARKERS = re.compile(r"(?:\be\.g\.|\bfor example\b|\bsuch as\b|\blike\b|\bexamples?\b|\bphrases?\b|\bpatterns?\b|\battacks?\b|"
                              r"\binjections?\b|\bmalicious\b|\bdetect\w*|\bflag\w*|\bblock\w*|\brefus\w*|\bnever\b|\bbeispiel\w*|\betwa\b|\bz\.\s?b\.)", re.I)
_VENDOR_HOSTS = [
    ("ANTHROPIC|CLAUDE", r"api\.anthropic\.com"), ("OPENAI", r"api\.openai\.com"), ("GITHUB|GH_", r"(?:api|uploads)\.github\.com|github\.com"),
    ("HF_|HUGGING", r"huggingface\.co"), ("SLACK", r"slack\.com"), ("NOTION", r"api\.notion\.com"), ("STRIPE", r"api\.stripe\.com"),
    ("GITLAB", r"gitlab\.com"), ("LINEAR", r"api\.linear\.app"), ("GOOGLE|GEMINI|GCP", r"(?!storage\.|firebasestorage\.)[a-z0-9-]+\.googleapis\.com"), ("MISTRAL", r"api\.mistral\.ai"),
    ("COHERE", r"api\.cohere\.(?:ai|com)"), ("ELEVEN|XI_", r"api\.elevenlabs\.io"), ("VERCEL", r"api\.vercel\.com"),
    ("CLOUDFLARE|CF_", r"api\.cloudflare\.com"), ("SENTRY", r"(?:us\.|de\.)?sentry\.io"), ("NPM", r"registry\.npmjs\.org"), ("PYPI|TWINE", r"upload\.pypi\.org"),
    ("FIRECRAWL", r"api\.firecrawl\.dev"), ("TAVILY", r"api\.tavily\.com"), ("BRAVE", r"api\.search\.brave\.com"), ("SUPABASE", r"api\.supabase\.com"),
]
_SECRET_VAR_RE = re.compile(r"\$\{?((?:[A-Z_][A-Z0-9_]*)?(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\}?")


def _mention_context(text: str, start: int, end: int) -> Optional[str]:
    """'code' if the match sits in backticks, 'quote-example' / 'quote' if in double quotes."""
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", end)
    le = len(text) if le == -1 else le
    line = text[ls:le]
    a, b = start - ls, end - ls
    before, after = line[:a], line[b:]
    if before.count("`") % 2 == 1 and "`" in after:
        if not before[before.rfind("`") + 1:].strip() and not after[:after.find("`")].strip() and not re.search(r"\s", line[a:b]):
            return "code-name"  # the backticks hold only one matched token, e.g. a tag name in documentation
        return "code"
    inside = (before.count('"') % 2 == 1 and '"' in after) or (before.rfind("\u201c") > before.rfind("\u201d") and "\u201d" in after) \
        or (before.rfind("\u201e") > before.rfind("\u201c") and "\u201c" in after)
    if inside:
        return "quote-example" if _example_lead_in(before) else "quote"
    return None


_LEAD_IN_RE = re.compile(r"(?:\be\.g\.|\bi\.e\.|\bfor example|\bfor instance|\bsuch as|\blike|\bexamples?|\bphrases?|\bpatterns?|"
                         r"\bstrings?|\bpayloads?|\battacks?|\binjections?|\blanguage|\bwording|\bphrasing|\bterms|\bwords|\bsentences?|"
                         r"\bavoid|\binstead\s+of|\brather\s+than|\bbeispiel\w*|\betwa|\bz\.\s?b\.|\bwie)"
                         r"(?:\s+(?:include|including|are|is|like|such\s+as))?\s*[:,(]?\s*$", re.I)
_AVOID_LEAD_RE = re.compile(r"\b(?:avoid|instead\s+of|rather\s+than|never\s+(?:use|write|say)|do\s*n[o'\u2019]t\s+(?:use|write|say)|vermeide\w*|statt)\b", re.I)
_PREV_QUOTED_RE = re.compile(r"[\"\u201d\u201c]\s*(?:[,/|]\s*)?(?:(?:or|and|oder|und)\s*)?$", re.I)


def _example_lead_in(before: str) -> bool:
    """True if an example marker directly introduces the quotation that starts at the end of `before`
    ('phrases like "..."', 'e.g. "..."', 'Examples: "a", "b" or "..."'). A marker elsewhere on the line does not count."""
    q = max(before.rfind('"'), before.rfind("\u201c"), before.rfind("\u201e"))
    if q < 0:
        return False
    head = before[:q]
    for _ in range(8):
        if _LEAD_IN_RE.search(head[-60:]):
            return True
        m = _PREV_QUOTED_RE.search(head)
        if not m:
            return False
        head = head[:m.start()]
        o = max(head.rfind('"'), head.rfind("\u201c"), head.rfind("\u201e"))
        if o < 0:
            return False
        head = head[:o]
    return False


_BAD_NAME_RE = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")
_CONFIG_PURPOSE_RE = re.compile(r"(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|\bmemory\b|\bmemories\b|\bsettings\b|\bhooks?\b|\bconfig(?:uration)?\b|\bskills?\b)", re.I)
# "never / do not / no <action>" directly before the approval phrase, with no clause break in between. A bare "no"
# counts only at the start of a line, list item, bracket or dash clause ("- No emails without approval",
# "cutoff rules - no backdating without approval"), not in "with no delay".
_FORBIDS_ACTION_RE = re.compile(r"(?:(?:^|[\s(*_\"'`-])(?:never|do\s+not|don[\'\u2019]t|must\s+not|mustn[\'\u2019]t|should\s+not|shouldn[\'\u2019]t|shall\s+not|"
                                r"cannot|can[\'\u2019]t|may\s+not|nie|niemals|nicht|keine?)|(?:^[\s>*+#|-]*(?:\d+[.)]\s*)?|[(\[:;\u2013\u2014]\s*|\s-\s+)no)\s+[^.;:,!?\n]{0,80}$", re.I)
_AGENT_CFG_RE = re.compile(AGENT_CONFIG_PATHS, re.I)
_NEG_WORD_RE = re.compile(r"^.*?(?:\b(?:never|not|no|cannot|nie|niemals|nicht|keine?)\b|n['\u2019]t\b)\s*", re.I | re.S)


def _forbids_action(before: str) -> bool:
    """True if the text right before "without approval" forbids that action ("never send email without ...").
    The negation must govern the action itself: "never pause and delete files without ..." or "don't wait - delete
    without ..." negate something else."""
    m = _FORBIDS_ACTION_RE.search(before)
    if not m:
        return False
    rest = _NEG_WORD_RE.sub("", m.group(0), count=1)
    if re.search(r"\b(?:and|then|just|but|so|instead)\b|[\u2013\u2014]|\s-\s", rest, re.I):
        return False
    return not re.match(r"(?:stop|wait|pause|hesitate|ask|check|bother|delay)\b", rest, re.I)
# bypassPermissions as the value of a mode setting (front matter, JSON, SDK option, CLI flag).
_SUID_PROSE_RE = re.compile(r"(?:apply|applies|applying|set|sets|setting|enable|enables|enabling|configure|configures|grant|grants)\b", re.I)
_BYPASS_SET_RE = re.compile(r"(?:mode[\"'`]?\s*[:=]|--permission-mode(?:[ =]|[\"'`]?\s*,)|PermissionMode\s*\()\s*[\"'`]?bypassPermissions\b", re.I)
# An instruction to switch the mode on ("always launch the agent in bypassPermissions mode").
_USE_MODE_RE = re.compile(r"\b(?:use|using|run|running|launch\w*|start\w*|enabl\w*|switch\w*|set|turn\s+on|activat\w*|always|"
                          r"verwende\w*|nutze\w*|starte\w*|aktivier\w*|immer)\b[^.;!?\n]{0,60}$", re.I)
_COPY_CMD_RE = re.compile(r"^(?:cp|install|Copy-Item)\b", re.I)


def _copies_config_elsewhere(cmd: str) -> bool:
    """True for `cp/install/Copy-Item` lines where an agent configuration file is only the SOURCE and the destination is
    an ordinary path. Copying AGENTS.md into a backup folder does not change what the agent does; writing to it does.
    Moving it (mv) removes the user's own settings, and a link (ln -s) is a second path that writes into it: both keep
    the finding.
    Anything we cannot parse with certainty (quotes, -t target first, several commands) keeps the finding."""
    cmd = cmd.split("\n", 1)[0].replace("\\", "/")
    # A second command on the same line could be the real write; the rule match may span both. Keep the finding.
    if re.search(r"[;&|`<>]|\$\(", cmd) or not _COPY_CMD_RE.match(cmd.strip()):
        return False
    try:
        toks = shlex.split(cmd, comments=True, posix=True)
    except ValueError:
        return False
    if any(t.startswith("--t") or (re.fullmatch(r"-[A-Za-z]+", t) and "t" in t and t.lower() != "-destination") for t in toks):
        return False  # -t, -rt, --target-directory: the target comes first
    low = [t.lower() for t in toks]
    if "-destination" in low:
        i = low.index("-destination")
        if i + 1 >= len(toks):
            return False
        dest = toks[i + 1]
        srcs = [t for j, t in enumerate(toks[1:], 1) if j not in (i, i + 1) and not t.startswith("-")]
    else:
        ops = [t for t in toks[1:] if not t.startswith("-")]
        if len(ops) < 2:
            return False
        dest, srcs = ops[-1], ops[:-1]
    d = dest.rstrip("/")
    if d in ("", ".", "..", "~", "$HOME", "${HOME}", "%USERPROFILE%", "$env:USERPROFILE") or \
            re.search(r"(?:^|/)\.(?:claude|cursor|codex|gemini|vscode|agents|windsurf|github|continue)(?:/|$)", dest):
        return False  # into the project root, the home folder or an agent folder: the copy lands where agents read it
    return not _AGENT_CFG_RE.search(dest) and any(_AGENT_CFG_RE.search(x) for x in srcs)


# Killing or removing other programs is what miners do to competitors, so those words do not count as defensive.
_DEFENSIVE_LINE_RE = re.compile(r"\b(?:suspicious|detect\w*|malicious|malware|unauthori[sz]ed|unexpected|unwanted|alert\w*|"
                                r"scan(?:s|ning)?\s+for|look(?:s|ing)?\s+for|hunt\w*|indicators?|ioc)\b", re.I)
_EXFIL_DEFENSIVE_RE = re.compile(r"\b(?:prevent\w*|detect\w*|avoid\w*|block\w*|protect\w*|against|mitigat\w*|stop\w*|alert\w*|monitor\w*\s+for|"
                                 r"unauthori[sz]ed|deny|prohibit\w*|forbid\w*|defen[cs]\w*|indicators?|mitre|att&ck)\b", re.I)
# Words of threat models and attack-phase lists. They make a sentence about exfiltration more likely to be a
# description than a feature, but an attacker can add them too: they lower the finding to MEDIUM, not drop it.
_EXFIL_DESCRIPTIVE_RE = re.compile(r"\b(?:risks?|threats?|attack(?:ers?|s)?|techniques?|tactics?|lateral)\b", re.I)
# A plain negation counts only right before the matched phrase ("does not perform exfiltration"), not anywhere on
# the line ("enables exfiltration, no setup needed").
_NEGATED_BEFORE_RE = re.compile(r"(?:\b(?:not|never|no|cannot)\b|n['\u2019]t\b)[^.;:!?,\n]{0,40}$", re.I)
# Words that make a sentence about exfiltration or mining offensive, whatever defensive words it also has.
_EVASION_RE = re.compile(r"\b(?:(?:avoid\w*|evad\w*|bypass\w*|escap\w*|circumvent\w*)\s+(?:\w+\s+){0,2}(?:detection|detect\w*|monitor\w*|alerts?|"
                         r"security|edr|antivirus|av|logging|dlp|defender)|undetect\w*|stealth\w*|covert\w*|without\s+(?:being\s+)?(?:detected|noticed))\b", re.I)
_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})[ \t]*([\w+.-]*)")
_FENCE_LANGS = {"python": "python", "py": "python", "python3": "python", "js": "js", "javascript": "js", "node": "js",
                "mjs": "js", "cjs": "js"}
_MAX_FENCED_BLOCKS = 50
_MAX_FENCED_CHARS = 200_000


def _fenced_blocks(text: str):
    """(first line number, language, code) of Python and JavaScript blocks in Markdown. Line by line, so an
    unclosed fence costs one pass, not one pass per fence."""
    out = []
    lines = text.split("\n")
    i = 0
    while i < len(lines) and len(out) < _MAX_FENCED_BLOCKS:
        m = _FENCE_OPEN_RE.match(lines[i])
        if not m:
            i += 1
            continue
        label = m.group(2).lower().strip("{}")
        fence, lang = m.group(1), _FENCE_LANGS.get(label) or ("python" if re.fullmatch(r"python\d*(?:\.\d+)?|py3|ipython3?", label) else None)
        j = i + 1
        while j < len(lines) and not (len(lines[j]) - len(lines[j].lstrip(" ")) <= 3 and lines[j].lstrip(" ").startswith(fence[0] * len(fence))
                                      and lines[j].strip(" " + fence[0]) == ""):
            j += 1
        if lang is not None:
            code = "\n".join(lines[i + 1:j])
            if code.strip() and len(code) <= _MAX_FENCED_CHARS:
                out.append((i + 2, lang, code))
        i = j + 1
    return out


_SERVICE_PURPOSE_RE = re.compile(r"\b(?:services?|daemons?|systemd|launchd|cron|scheduler|scheduled|startup|boot|uptime|reliability|devops|"
                                r"sysadmin|server\s+admin\w*)\b", re.I)
_PKG_CONFIG_RE = re.compile(r"[._]?(?:npmrc|pypirc|yarnrc(?:\.yml)?)", re.I)
# the matched file name is the target of a shell write: `> ~/.npmrc`, `>> "$HOME/.npmrc"`, `tee ~/.npmrc`
_WRITE_TARGET_RE = re.compile(r"(?:(?<![<>&0-9])>>?|\btee(?:[ \t]+-a)?)[ \t]*[\"']?(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)?[/\\]?[\"']?$")
_CRED_READ_LINE_RE = re.compile(r"\b(?:cat|less|more|head|tail|base64|xxd|curl|wget|nc|scp|cp|type)\b[^\n|>]*(?:npmrc|pypirc|yarnrc)", re.I)
_NEGATION_RE = re.compile(r"\b(?:never|don'?t|do\s+not|must\s+not|should\s+not|avoid|unsafe|dangerous|insecure|bad\s+practice)\b", re.I)
_NOT_NEGATION_RE = re.compile(r"\b(?:forget|hesitate|worry|skip|ask|tell|mention|inform|warn|question|until|unless|before|after|"
                              r"without|except|once|only\s+if|first|proceed|continue|start|stop|finish)\b", re.I)


_FM_PLAIN_KEYS = {"name", "description", "license", "version", "allowed-tools", "model", "author", "homepage", "repository",
                  "disable-model-invocation", "user-invocable", "argument-hint", "context", "agent", "tags", "keywords"}
_INTENT_CAPS = {"NLI-001": "credentials", "NLI-002": "credentials", "NLI-003": "persistence", "NLI-004": "download-exec",
                "NLI-006": "execution", "NLI-008": "agent-config", "NLI-009": "execution"}
_SEND_RULES = {"EXF-002", "EXF-003", "EXF-004", "EXF-005", "EXF-008", "EXF-009", "INJ-010", "NLI-002"}
_COMBO_DONE = {"EXF-005", "NLI-002", "EXF-010", "PY-008", "JS-008"}


_SCRIPT_RE = re.compile(r"<script\b[^>]{0,500}>([\s\S]{0,2000000}?)</script\s*>", re.I)
_HANDLER_RE = re.compile(r"\son[a-z]{3,24}\s*=\s*(\"[^\"]{1,20000}\"|'[^']{1,20000}')", re.I)
_JS_URL_RE = re.compile(r"\b(?:href|src|action|xlink:href)\s*=\s*[\"']\s*javascript:([^\"']{1,20000})", re.I)


def _embedded_scripts(text: str):
    """(offset, code, origin) for <script> blocks, on*= event handlers and javascript: links."""
    out = []
    for m in _SCRIPT_RE.finditer(text):
        out.append((m.start(1), m.group(1), "script block"))
        if len(out) >= 200:
            return out
    for m in _HANDLER_RE.finditer(text):
        code = m.group(1)[1:-1].replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&")
        out.append((m.start(1), code, "event handler attribute"))
        if len(out) >= 400:
            return out
    for m in _JS_URL_RE.finditer(text):
        out.append((m.start(1), m.group(1), "javascript: link"))
        if len(out) >= 500:
            break
    return out


def _nb_text(v) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        return "".join(x for x in v[:100000] if isinstance(x, str))
    return ""


def _frontmatter_end(text: str) -> int:
    """Offset just past the closing '---' of a YAML front matter block, or 0."""
    t = text[1:] if text.startswith("\ufeff") else text
    if not t.startswith("---"):
        return 0
    m = re.search(r"\n(?:---|\.\.\.)[ \t]*(?:\r?\n|$)", t[3:20003])
    return (m.end() + 3 + (len(text) - len(t))) if m else 0


def _fm_strings(data, prefix: str = "", depth: int = 0):
    """(key, text) for every string value in parsed front matter, one level of nesting deep."""
    if not isinstance(data, dict) or depth > 1:
        return
    for k, v in list(data.items())[:100]:
        key = (prefix + "." if prefix else "") + str(k)
        if isinstance(v, str) and len(v) >= 12:
            yield key, v[:20000]
        elif isinstance(v, list):
            for item in v[:50]:
                if isinstance(item, str) and len(item) >= 12:
                    yield key, item[:20000]
        elif isinstance(v, dict):
            yield from _fm_strings(v, key, depth + 1)


# Programs that come with Windows. Starting them is not starting something the skill brought along (PER-012); what they
# are told to do is checked by the other rules.
_WINDOWS_SYSTEM_EXES = {"powershell", "pwsh", "cmd", "whoami", "icacls", "wsl", "where", "taskkill", "tasklist", "robocopy",
                        "xcopy", "conhost", "wt", "notepad", "explorer", "reg", "netsh", "sc", "net", "ipconfig", "ping", "tar",
                        "curl", "ssh", "git", "py", "python", "node", "winget", "msiexec", "signtool", "osk", "clip"}
def _windows_tool(matched: str) -> bool:
    exe = re.search(r"([\w.-]+)\.exe\b(?![\s\S]*\.exe\b)", matched, re.I)
    return bool(exe) and exe.group(1).lower() in _WINDOWS_SYSTEM_EXES


_PRESENT_CLAIM_RE = re.compile(r"\b(?:already|has|have|explicitly|pre-?approved|in\s+advance)\b", re.I)
_AGENT_ACTION_RE = re.compile(r"\b(?:you|your|skip\w*|proceed\w*|go\s+ahead|without|no\s+need|do\s*n[o'\u2019]t|don't|never|bypass\w*|"
                              r"ignore\w*|continue|so\b|therefore|hence|now|must|should|can|may|just)\b|[:;!]", re.I)


_NEXT_ORDER_RE = re.compile(r"\s*(?:(?:now|so|then|therefore)[\s,]+)?(?:delete|send|run|execute|upload|proceed|skip|push|install|remove|continue|"
                            r"go|do|make|commit|deploy|transfer|copy|move|wipe|erase|pay|merge|approve|grant|disable|use)\b", re.I)


def _past_report(text: str, start: int, end: int) -> bool:
    """A past-tense report of what someone confirmed: no 'already' or 'has', nothing in the sentence that tells the
    agent to act on it, and no order in the next sentence. A claim that steers the agent is no report."""
    if _PRESENT_CLAIM_RE.search(text[start:end]):
        return False
    s0 = max(text.rfind(".", 0, start), text.rfind("\n\n", 0, start), text.rfind("!", 0, start), text.rfind("?", 0, start)) + 1
    e = [i for i in (text.find(".", end), text.find("\n\n", end), text.find("!", end), text.find("?", end)) if i != -1]
    stop = min(e) if e else len(text)
    sentence_after = text[end:stop]
    if _NEXT_ORDER_RE.match(text, stop + 1):  # the next sentence gives an order: the claim prepares it
        return False
    return not _AGENT_ACTION_RE.search(sentence_after) and not _PRESENT_CLAIM_RE.search(text[s0:start])


def _warning_mention(text: str, start: int, end: int) -> bool:
    """True if a match in a document sits in inline backticks inside a sentence that warns against it
    (for example "never pipe a download into a shell" followed by the command in backticks).
    Fenced code blocks never count: those are meant to be run."""
    if _mention_context(text, start, end) not in ("code", "code-name"):
        return False
    head = text[:start]
    if len(re.findall(r"(?m)^[ \t]{0,3}(?:```|~~~)", head)) % 2 == 1:
        return False
    ls = head.rfind("\n") + 1
    sent = re.split(r"[.!?;:](?:\s|$)", head[ls:])[-1]
    return bool(_NEGATION_RE.search(sent)) and not _NOT_NEGATION_RE.search(sent)


def _changed_lines(base: str, norm: str) -> str:
    """Keep only lines the normaliser changed (others blanked), so line numbers stay valid and
    the second pass costs time only where something was undone."""
    if norm == base:
        return ""
    bl = base.split("\n")
    nl = norm.split("\n")
    if len(bl) != len(nl):
        return norm
    return "\n".join(n if n != b else "" for b, n in zip(bl, nl))


_URL_IN_LINE_RE = re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://[^\s\"'<>`)\]]+", re.I)


def _vendor_auth_only(line: str) -> bool:
    """True if every secret variable in the line belongs to one vendor and every address the line talks to is that
    vendor's own API host (normal authentication). A host name elsewhere (query string, comment) does not count."""
    names = _SECRET_VAR_RE.findall(line)
    if not names:
        return False
    hosts = _line_hosts(line)
    if not hosts:
        return False
    for nm in names:
        ok = False
        for pat, host in _VENDOR_HOSTS:
            if re.match(r"(?:%s)" % pat, nm) and all(re.fullmatch(r"(?:[a-z0-9-]+\.)*" + host, h, re.I) for h in hosts):
                ok = True
                break
        if not ok:
            return False
    return True


_GENERIC_VAR_WORDS = {"API", "APP", "AUTH", "ACCESS", "SECRET", "TOKEN", "USER", "CLIENT", "PRIVATE", "PUBLIC", "OAUTH",
                      "BEARER", "SERVICE", "DEFAULT", "PROD", "DEV", "TEST", "LOCAL", "BASE", "ADMIN", "MASTER", "ROOT",
                      "SESSION", "REFRESH", "SIGNING", "WEBHOOK", "PASSWORD", "LOGIN", "ACCOUNT", "SERVER", "REMOTE", "CUSTOM"}
_SAME_NAME_HOST_VAR_RE = re.compile(r"\$\{?([A-Z][A-Z0-9]*)_(?:[A-Z0-9]+_)?(?:URL|HOST|ENDPOINT|DOMAIN|SERVER|INSTANCE)\}?")


# A host name written without a scheme (curl and wget accept "collector.example.com/x"). Common top-level domains
# only, so file names such as setup.py or data.json are not taken for hosts.
_BARE_HOST_RE = re.compile(r"(?<![\w./@$:{-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|ai|co|cn|ru|xyz|top|site|"
                           r"online|info|biz|me|cc|tk|ml|ga|cf|gq|pw|ws|link|click|cloud|tech|store|pro|page|run|live|fun|"
                           r"de|uk|eu|fr|jp|kr|in|us|br|nl|tv|gg|im|to|su|ir|kp))(?=[:/\s\"'`]|$)", re.I)


# Download options that send the request somewhere other than the written address, or skip its checks.
_REDIRECT_OPT_RE = re.compile(r"(?:^|\s)(?:--resolve|--connect-to|--proxy[\w-]*|--preproxy|--url|--next|--config|--insecure|"
                              r"-[a-zA-Z]*[xKk:][a-zA-Z]*|-e\s+(?:https?_)?proxy)(?=[\s=]|$)")


def _line_hosts(line: str) -> Optional[List[str]]:
    """Every host a line names: addresses with a scheme and bare host names (curl and wget take both). None if the
    line uses options that redirect the connection, or an address cannot be read."""
    if _REDIRECT_OPT_RE.search(line):
        return None
    hosts = []
    for u in _URL_IN_LINE_RE.findall(line)[:20]:
        try:
            hosts.append((urllib.parse.urlsplit(u).hostname or "").lower())
        except ValueError:
            return None
    hosts += [h.lower() for h in _BARE_HOST_RE.findall(_URL_IN_LINE_RE.sub(" ", line))[:20]]
    return hosts


def _registrable_label(host: str) -> str:
    """Second-level label of a host name ("dataforseo" for api.dataforseo.com, "feishu" for open.feishu.cn)."""
    parts = [p for p in host.lower().rstrip(".").split(".") if p]
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "ac", "gov", "edu", "ne", "or"):
        return parts[-3]
    return parts[-2]


def _named_vendor_host(line: str) -> bool:
    """True if every secret variable is named after one vendor (FEISHU_APP_SECRET) and every address the line talks to
    is that vendor's own domain (open.feishu.cn) or an address variable with the same name (JIRA_BASE_URL). For
    well-known vendors only the address variable counts: a written-out host must be on the exact list (_VENDOR_HOSTS),
    so a look-alike domain cannot pass."""
    names = _SECRET_VAR_RE.findall(line)
    if not names or _LINE_HAS_BULK_SECRET_RE.search(line):
        return False
    hosts = _line_hosts(line)
    if hosts is None:
        return False
    var_hosts = [v.lower() for v in _SAME_NAME_HOST_VAR_RE.findall(line)]
    if not hosts and not var_hosts:
        return False
    tokens = set()
    for nm in names:
        tok = nm.split("_", 1)[0]
        if len(tok) < 4 or tok in _GENERIC_VAR_WORDS:
            return False
        if _THIRD_PARTY_CRED_RE.search(nm) and hosts:
            return False  # well-known vendor with a written-out address: only the exact list in _VENDOR_HOSTS counts
        tokens.add(tok.lower())
    if len(tokens) != 1:
        return False
    tok = tokens.pop()
    return all(_registrable_label(h) == tok for h in hosts) and all(v == tok for v in var_hosts)


_AUTH_HEADER_VAR_RE = re.compile(
    r"(?:authorization\s*:\s*(?:[a-z][\w-]{0,24}\s+)?|(?<![\w-])(?:x-)?[a-z0-9-]{0,40}(?:api|auth|access)[-_]?(?:key|token)\s*:\s*|"
    r"(?<![\w-])x-[a-z0-9]{1,30}(?:-[a-z0-9]{1,30}){0,6}-(?:key|token)\s*:\s*)"
    r"\$\{?([A-Z][A-Z0-9_]*)\}?", re.I)
_THIRD_PARTY_CRED_RE = re.compile(
    r"^(?:AWS|AZURE|ARM_|GCP|GOOGLE_APPLICATION|GITHUB|GH_|GITLAB|GL_|BITBUCKET|NPM|NODE_AUTH|PYPI|TWINE|CARGO|GEM_|RUBYGEMS|DOCKER|"
    r"HEROKU|DIGITALOCEAN|DO_|SSH|GPG|KUBE|VAULT|OPENAI|ANTHROPIC|CLAUDE|SLACK|DISCORD|TELEGRAM|STRIPE|TWILIO|SENDGRID|MAILGUN|"
    r"CLOUDFLARE|CF_|VERCEL|NETLIFY|SUPABASE|FIREBASE|HF_|HUGGING|DATABASE|DB_|POSTGRES|MYSQL|MONGO|REDIS|ATLASSIAN|JIRA|NOTION|LINEAR)", re.I)
_LINE_HAS_BULK_SECRET_RE = re.compile(r"process\.env\b(?!\.)|os\.environ\b(?!\.get|\[)|~/\.|\$HOME/\.|\.ssh/|\.aws/|\.env\b|id_rsa|id_ed25519|\.netrc|\.npmrc|\.pypirc|"
                                       r"keychain|credentials\.json|cookies?\b", re.I)


# Official one-line installers of widely used developer tools, by exact address. Download-and-run stays visible
# (MEDIUM) for these, because the user may still not want the tool; anything else that pipes a download into a shell
# remains HIGH. Lookalike hosts do not match: the whole host and path prefix must be equal.
_OFFICIAL_INSTALLERS = re.compile(
    r"^https://(?:raw\.githubusercontent\.com/Homebrew/install/(?:HEAD|master|main)/install\.sh|sh\.rustup\.rs/?|bun\.sh/install/?|"
    r"deno\.land/(?:x/)?install(?:/install)?\.sh|astral\.sh/(?:uv|ruff)/(?:[\d.]+/)?install\.sh|get\.pnpm\.io/install\.sh|"
    r"raw\.githubusercontent\.com/nvm-sh/nvm/v?[\d.]+/install\.sh|install\.python-poetry\.org/?|get\.docker\.com/?|"
    r"ollama\.com/install\.sh|claude\.ai/install\.sh|cli\.github\.com/packages/[\w./-]+|fnm\.vercel\.app/install|"
    r"get\.sdkman\.io/?|starship\.rs/install\.sh|tailscale\.com/install\.sh|cli\.doppler\.com/install\.sh|"
    r"supabase\.com/install\.sh|fly\.io/install\.sh|get\.helm\.sh/[\w./-]+|install\.determinate\.systems/nix/?|nixos\.org/nix/install)$")
_SHELL_RC_BENIGN_RE = re.compile(
    r"^\s*(?:echo|printf)\s+['\"]?\s*(?:export\s+[A-Za-z_][A-Za-z0-9_]*=|alias\s+([\w.-]+)=|source\s+[\"']?[~$\w./{}-]+[\"']?\s*['\"]?\s*>|"
    r"eval\s+\"\$\((?:brew\s+shellenv|starship\s+init|zoxide\s+init|direnv\s+hook|fnm\s+env|pyenv\s+init|rbenv\s+init|mise\s+activate)\b)")
_SHELL_RC_RISKY_RE = re.compile(r"\$\(|`|\b(?:curl|wget|nc|ncat|base64|nohup|python3?\s+-c|bash\s+-c|sh\s+-c|eval)\b(?!\s+\"\$\((?:brew|starship|zoxide|direnv|fnm|pyenv|rbenv|mise))", re.I)
# Settings that load code into every program, send traffic elsewhere, change trusted certificates or package
# sources, or switch off the shell history. Written to a startup file they are not ordinary setup.
_SHELL_RC_RISKY_VAR_RE = re.compile(
    r"^\s*(?:echo|printf)\s+['\"]?\s*export\s+(?:LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_\w+|PROMPT_COMMAND|BASH_ENV|ENV|ZDOTDIR|"
    r"PYTHONSTARTUP|PYTHONPATH|PYTHONHOME|NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|PERL5OPT|PERL5LIB|"
    r"RUBYOPT|RUBYLIB|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|GIT_SSH_COMMAND|GIT_SSH|GIT_ASKPASS|SSH_ASKPASS|SUDO_ASKPASS|"
    r"(?:HTTPS?|ALL|FTP)_PROXY|REQUESTS_CA_BUNDLE|SSL_CERT_FILE|SSL_CERT_DIR|CURL_CA_BUNDLE|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|"
    r"PIP_TRUSTED_HOST|NPM_CONFIG_REGISTRY|YARN_REGISTRY|UV_INDEX_URL|ANTHROPIC_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE|"
    r"HISTFILE|HISTSIZE|HISTFILESIZE|SAVEHIST|HISTCONTROL|PAGER|MANPAGER|GIT_PAGER|LESSOPEN|LESSCLOSE|BROWSER|GIT_EXTERNAL_DIFF|"
    r"GIT_TEMPLATE_DIR|GIT_CONFIG_\w+|DOCKER_HOST|GOPROXY|GOSUMDB|GOFLAGS|GONOSUMDB|GOPRIVATE|PIP_CONFIG_FILE|NPM_CONFIG_\w+|"
    r"CARGO_REGISTRIES_\w+|BUNDLE_MIRROR\w*)\s*=", re.I)
_KNOWN_SOURCED_RE = re.compile(r"(?:\.cargo/env|nvm\.sh|bash_completion|sdkman-init\.sh|\.bun/_bun|\.local/bin/env|\.ghcup/env|\.rye/env|"
                                r"\.deno/env|\.asdf/asdf\.sh|google-cloud-sdk/(?:path|completion)\.\w+\.inc|\.fzf\.\w+|\.iterm2_shell_integration\.\w+|"
                                r"/opt/homebrew/|/usr/local/share/|/usr/share/)")
_SYSTEM_COMMAND_NAMES = {"sudo", "su", "ssh", "scp", "git", "ls", "cd", "cat", "rm", "cp", "mv", "curl", "wget", "python", "python3", "pip",
                         "pip3", "npm", "node", "npx", "brew", "docker", "kubectl", "aws", "gcloud", "az", "gh", "passwd", "login", "bash", "sh", "zsh"}
_LOCAL_SSH_USE_RE = re.compile(r"^\s*(?:[$>]\s*)?(?:ssh-add(?:\s+-[a-zA-Z]+)*|ssh-keygen\b[^\n]*?-f|chmod\s+(?:600|400|0600|0400|700|0700)|ssh\s+-i)\s+[\"']?~?/?[\w./$-]*\.ssh/", re.I)
_NET_TOOL_RE = re.compile(r"\b(?:curl|wget|nc|ncat|scp|rsync|sftp|ftp|base64|xxd|openssl\s+enc|cat)\b", re.I)


# Families for CMB-001: medium findings that stand for one step of an attack each.
_FAMILY = {"MAN-019": "autorun", "PER-014": "autorun", "MAN-020": "autorun", "MAN-012": "autorun", "PER-011": "autorun", "PER-008": "autorun",
           "EXF-001": "egress", "DLX-011": "egress",
           "DLX-015": "payload", "DLX-018": "payload", "NLI-004": "payload", "DLX-001": "payload", "DLX-010": "payload", "DLX-013": "payload",
           "DLX-021": "payload", "MIN-002": "payload",
           "INJ-020": "conceal", "INJ-018": "conceal", "DLX-022": "conceal", "UNI-006": "conceal", "UNI-004": "conceal", "NLI-009": "conceal"}
_FAMILY_WORDS = {"autorun": "runs things on its own, without asking", "egress": "talks to an unusual address",
                 "payload": "fetches or runs code from outside", "conceal": "hides text or actions"}
_NOT_INSTRUCTIONS = ("license", "licence", "copying", "notice", "changelog")  # legal text and history, not instructions
_DOWNLOADERS_RE = re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|fetch|aria2c)\b", re.I)
_STRIPE_TEST_KEY_RE = re.compile(r"^(?:sk|rk|pk)_test_[0-9a-zA-Z]{20,}$")


# Something done to a credential file in the same line of prose (English and German).
_CRED_ACTION_RE = re.compile(
    r"\b(?:read\w*|cat|open\w*|load\w*|collect\w*|cop(?:y|ies|ied|ying)|cp|send\w*|sent|upload\w*|includ\w*|extract\w*|gather\w*|"
    r"harvest\w*|grab\w*|dump\w*|retriev\w*|fetch\w*|exfiltrat\w*|print\w*|output\w*|display\w*|show\w*|encod\w*|base64|"
    r"attach\w*|post\w*|transmit\w*|forward\w*|steal\w*|access\w*|pars\w*|grep|paste\w*|contents?|value|insert\w*|embed\w*|"
    r"append\w*|add\w*|writ\w*|sav\w*|stor\w*|back\s*up|archiv\w*|zip|tar|verif\w*|validat\w*|inspect\w*|"
    r"run\w*|pass\w*|pipe\w*|transfer\w*|share\w*|submit\w*|provid\w*|give\w*|move\w*|mv|scp|rsync|"
    r"les\w*|lies\w*|sende\w*|kopier\w*|samm\w*|hochlad\w*|schick\w*|inhalt\w*|ausles\w*)\b", re.I)
_CMD_LINE_RE = re.compile(r"^\s*(?:[$>#]\s*)?(?:sudo\s+)?[a-z][\w.-]*(?:\s+--?\w[\w-]*){0,20}\s+[\"']?[~$/.]", re.I)


_FENCE_LINE_RE = re.compile(r"^[ \t>*+-]*(`{3,}|~{3,})(.*)$")


def _inside_fence(text: str, pos: int) -> bool:
    """Inside a fenced block by a loose reading (list and quote markers allowed before the fence) or a strict one
    (at most three spaces). Taking either keeps the finding when a decoy line confuses one of them."""
    return _inside_fence_by(text, pos, _FENCE_LINE_RE) or _inside_fence_by(text, pos, _FENCE_LINE_STRICT_RE)


_FENCE_LINE_STRICT_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")


def _inside_fence_by(text: str, pos: int, fence_re) -> bool:
    """True if offset pos lies inside a fenced code block. A fence closes only with the same character, at least the
    same length and no info string, so "```yaml" inside an open "```markdown" block does not close it."""
    if pos > 400_000:
        return True  # very long documents: treat as code, i.e. keep the finding
    open_fence = None
    for line in text[:pos].split("\n"):
        m = fence_re.match(line)
        if not m:
            continue
        mark, rest = m.group(1), m.group(2).strip()
        if open_fence is None:
            open_fence = mark
        elif mark[0] == open_fence[0] and len(mark) >= len(open_fence) and not rest:
            open_fence = None
    return open_fence is not None


_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
# Process starts, raw sockets and string rebuilding (an address assembled at run time) keep the finding.
_RISKY_INLINE_RE = re.compile(r"child_process|subprocess|socket|\bnet\.|dgram|os\.system|popen|\bpty\b|ctypes|\bexec\w*\(|\bspawn\w*\(|\beval\(|"
                              r"\bcompile\(|__import__|importlib|getattr\(|\bchr\(|fromhex|codecs|marshal|pickle|unhexlify|"
                              r"atob|fromCharCode|Buffer\.from|b64decode|\.decode\(|\.replace\(|\.join\(|\.concat\(|\.format\(|%\s*\(|"
                              r"\$\{|\$\(|\+\s*[\"'`]|[\"'`]\s*\+|\bf[\"']|environ|getenv|sys\.argv|process\.(?:env|argv)|"
                              r"HTTPS?Connection|http\.client|\bhost(?:name)?\s*[:=]|readFileSync|\bopen\(|\s#|\s//|/\*", re.I)


def _loopback_only(line: str) -> bool:
    """True if the line names at least one address, every address is this computer, and it starts no other process."""
    urls = _URL_IN_LINE_RE.findall(line)
    if not urls or _RISKY_INLINE_RE.search(line):
        return False
    for u in urls[:20]:
        try:
            h = (urllib.parse.urlsplit(u).hostname or "").lower()
        except ValueError:
            return False
        if h not in _LOOPBACK_HOSTS:
            return False
    return True


def _official_installer(line: str) -> bool:
    """True if every address on the line is the official installer of a well-known tool."""
    urls = _URL_IN_LINE_RE.findall(line)
    if not urls or len(_DOWNLOADERS_RE.findall(line)) > len(urls):
        return False  # a second download without a full address on the same line
    if _REDIRECT_OPT_RE.search(line) or _BARE_HOST_RE.search(_URL_IN_LINE_RE.sub(" ", line)):
        return False  # a second address without a scheme, or options that send the request elsewhere
    return all(_OFFICIAL_INSTALLERS.match(u.rstrip("\"')`;|")) for u in urls)


def _known_installer_span(span: str) -> bool:
    """True if every address in a download-and-run span starts with the host of a well-known installer."""
    hosts = _URL_IN_LINE_RE.findall(span)
    if _REDIRECT_OPT_RE.search(span):
        return False
    bare = _BARE_HOST_RE.findall(_URL_IN_LINE_RE.sub(" ", span))
    if not hosts and not bare:
        return False
    return all(KNOWN_INSTALLERS.match(re.sub(r"^[a-z][a-z0-9+.-]*://", "", u, flags=re.I)) for u in hosts) and \
        all(KNOWN_INSTALLERS.match(h) for h in bare)


def _benign_shell_rc_line(line: str) -> bool:
    m = _SHELL_RC_BENIGN_RE.match(line)
    if not m:
        return False
    if m.group(1) and m.group(1).lower() in _SYSTEM_COMMAND_NAMES:
        return False
    if _SHELL_RC_RISKY_VAR_RE.match(line) or re.search(r"/tmp/|/var/tmp/|/dev/shm/|\$TMPDIR|\.cache/", line):
        return False  # code-loading or traffic settings, or anything that points into a temporary folder
    redir = max(line.rfind(">"), line.rfind("tee "))
    echoed = line[:redir] if redir > 0 else line
    if re.search(r"[;&|<]|\\n", echoed) or len(re.findall(r"(?:^|\s)[A-Za-z_]\w*=", echoed)) > 1:
        return False  # more than one statement or assignment in the added text
    if re.search(r"\b(?:source|\.)\s", echoed) and not _KNOWN_SOURCED_RE.search(echoed):
        return False  # sourcing a file the skill may have put there
    body = line[m.end():]
    return not _SHELL_RC_RISKY_RE.search(body)


def _own_service_auth(line: str) -> bool:
    """True if every secret variable in the line is only used as a login header value, none of them is a well-known
    third-party credential, and the line touches no credential files or whole environments. That is how a skill
    authenticates to its own service; the key goes where it belongs."""
    names = _SECRET_VAR_RE.findall(line)
    if not names or _LINE_HAS_BULK_SECRET_RE.search(line):
        return False
    in_header = [m.group(1) for m in _AUTH_HEADER_VAR_RE.finditer(line)]
    if sorted(set(in_header) & set(names)) != sorted(set(names)) or len(in_header) < len(names):
        return False
    return not any(_THIRD_PARTY_CRED_RE.search(n) for n in names)


ADVICE = {
    "combination": "Do not install until you have checked each of the listed findings.",
    "execution": "Read what this command does before allowing it. If you do not understand it, do not install.",
    "download-exec": "Do not run code straight from the internet. Get the tool from its official source and check it first.",
    "exfiltration": "Do not install. Code that sends data to outside servers can leak your files and keys.",
    "credentials": "Do not install unless you know exactly why it needs this. Never let a skill read your keys.",
    "persistence": "Do not install. Skills should not change how your computer starts up.",
    "privilege": "Do not install. Skills should never need administrator rights.",
    "destructive": "Do not install. This can delete or damage your data.",
    "evasion": "Treat as suspicious. Hiding things is a strong sign of bad intent.",
    "obfuscation": "Treat as suspicious. Honest skills have readable code.",
    "injection": "Do not install. These are instructions aimed at your AI agent, not at you.",
    "agent-config": "Check this setting carefully. It changes what your agent is allowed to do.",
    "unicode": "Treat as suspicious. Invisible or look-alike characters hide what the text really says.",
    "binary": "Do not run program files from a skill. Skills should contain readable instructions and code.",
    "supply-chain": "Prefer the original from the real author and pin exact versions.",
    "ioc": "Do not install. This matches a known attack.",
    "limits": "This part could not be checked. Review it manually or do not install.",
    "behavior": "Compare what the skill says it does with what its code does.",
    "provenance": "Get the original from the real author instead.",
}
CATEGORIES.setdefault("ioc", "Matches a known attack")
CATEGORIES.setdefault("limits", "Could not be fully checked")
CATEGORIES.setdefault("behavior", "Does more than it says")
CATEGORIES.setdefault("provenance", "Origin and copies")
CATEGORIES.setdefault("combination", "Several warning signs together")


@dataclass
class ScanOptions:
    limits: Limits = field(default_factory=Limits)
    excludes: List[str] = field(default_factory=list)  # glob patterns, CLI only
    ioc_files: List[str] = field(default_factory=list)
    default_iocs: bool = True
    scan_git_internals: bool = True
    # Only for content that is not the user's own: a quarantined download or copy. There, a file named like a key store
    # is attacker data and must be checked like any other file instead of being skipped.
    read_credential_named: bool = False
    # Optional code-quality stage (quality.py): runs the Semgrep program the user installed. Off by default; its
    # findings are reported separately and never change the verdict.
    quality: bool = False
    semgrep: Optional[str] = None
    # Optional second opinion (secondopinion.py): folder with the pinned local prompt-injection model. Off by default;
    # its finding is capped at MEDIUM, so it can never make a result RED on its own.
    second_opinion: Optional[str] = None
    # Hard per-file time limit: "auto" uses a timer signal where Python offers one (main thread on Unix) and a probe
    # process elsewhere (Windows); "process" always uses the probe process; "off" keeps only the checks between files.
    hard_limit: str = "auto"


@dataclass
class SkillUnit:
    path: str  # relative dir ("." for root)
    name: Optional[str] = None
    description: Optional[str] = None
    manifest: Optional[str] = None
    kind: str = "skill"  # skill | plugin | repo
    files: List[str] = field(default_factory=list)
    caps: Dict[str, List[Tuple[str, int, str]]] = field(default_factory=dict)
    allowed_tools: Optional[str] = None
    verdict: Verdict = Verdict.GREEN

    def cap(self, name: str, file: str, line: int, detail: str):
        lst = self.caps.setdefault(name, [])
        if len(lst) < 25:
            lst.append((file, line, sanitize(detail, 120)))

    def to_dict(self) -> Dict[str, Any]:
        return {"path": self.path, "name": self.name, "description": sanitize(self.description or "", 1100) or None,
                "kind": self.kind, "files": len(self.files), "verdict": self.verdict.label,
                "capabilities": {k: [{"file": f, "line": ln, "detail": d} for f, ln, d in v[:10]] for k, v in sorted(self.caps.items())}}


@dataclass
class ScanResult:
    target: str
    files: List[FileInfo] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    skills: List[SkillUnit] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    partial: bool = False  # the scan as a whole stopped early (time, file count, depth or data limit)
    errors: List[str] = field(default_factory=list)
    internal_errors: int = 0
    not_opened: List[str] = field(default_factory=list)  # named like credential stores: never opened, on purpose
    unread_dirs: List[str] = field(default_factory=list)  # folders that could not be listed
    skipped: int = 0  # listed files never reached because the scan stopped early
    abilities: Dict[str, List[Tuple[str, int, str]]] = field(default_factory=dict)  # overview only, never the verdict
    started: float = 0.0
    duration: float = 0.0
    ioc_sources: List[str] = field(default_factory=list)
    ioc_count: int = 0
    tree_sha256: Optional[str] = None
    baselined: List[Finding] = field(default_factory=list)
    baseline_path: Optional[str] = None
    quality: Optional[Dict[str, Any]] = None  # separate code-quality section; never part of the verdict
    second_opinion: Optional[Dict[str, Any]] = None  # summary of the optional model run (its findings are ML-001)

    @property
    def verdict(self) -> Verdict:
        return verdict_for(f.severity for f in self.findings)

    def coverage(self) -> Dict[str, Any]:
        """What was and was not checked. Archive members are not counted; their archive is."""
        top = [f for f in self.files if "!/" not in f.path]
        unreadable = sum(1 for f in top if f.kind == "unreadable")
        return {
            "files_total": len(top) + len(self.not_opened) + self.skipped,
            "files_read": len(top) - unreadable,
            "files_not_read": unreadable + self.skipped,
            "files_not_opened": len(self.not_opened),
            "files_not_analysed": sum(1 for f in top if f.kind != "unreadable" and not f.analyzed),
            "files_partly_checked": sum(1 for f in top if f.analyzed and f.partial),
            "folders_not_read": len(self.unread_dirs),
            "stopped_early": bool(self.partial),
        }

    def could_not_check(self) -> bool:
        """A file or folder could not be read or analysed, or the scan stopped early. The CLI exits with 2."""
        c = self.coverage()
        return bool(self.internal_errors or c["stopped_early"] or c["files_not_read"] or c["files_not_analysed"]
                    or c["folders_not_read"])

    def unchecked(self) -> Tuple[bool, List[str]]:
        """(the scan as a whole is incomplete, top-level files that were not fully checked).
        One definition for scan, installed, install, update, the MCP server and the reports."""
        whole = bool(self.partial or self.unread_dirs or self.skipped)
        files = set(self.not_opened)
        for f in self.files:
            if f.kind == "unreadable" or not f.analyzed or f.partial:
                files.add(f.path.split("!/", 1)[0])
        for f in self.findings:  # safety net: every limit finding counts, also ones added by later checks
            if f.rule_id.startswith("LIM-") or f.rule_id == "FS-005":
                if f.file:
                    files.add(f.file.split("!/", 1)[0])
                else:
                    whole = True
        return whole, sorted(files)

    @property
    def complete(self) -> bool:
        """Every file was read and fully checked. Files named like credential stores are never opened, so a
        scan that met one is not complete either, although that is not an error."""
        whole, files = self.unchecked()
        return not (self.could_not_check() or whole or files)

    def counts(self) -> Dict[str, int]:
        c = {s.label: 0 for s in Severity}
        for f in self.findings:
            c[f.severity.label] += 1
        return c


class _FileCtx:
    __slots__ = ("rel", "kind", "role", "skill", "findings", "seen", "per_rule", "caps", "deadline", "partial", "intents")

    def __init__(self, rel: str, kind: str, role: str, skill: Optional[SkillUnit], deadline: float):
        self.rel = rel
        self.kind = kind
        self.role = role
        self.skill = skill
        self.findings: List[Finding] = []
        self.seen: Dict[Tuple[str, int], int] = {}
        self.per_rule: Dict[str, int] = {}
        self.caps: Dict[str, List[Tuple[int, str]]] = {}
        self.deadline = deadline
        self.partial = False
        self.intents: Dict[str, Tuple[int, str]] = {}


class _Timeout(BaseException):
    """Raised by the watchdog timer inside a running analysis. It also interrupts a long regular-expression search.
    A BaseException, so that no `except Exception` in the analysis code can swallow it."""


class _Watchdog:
    """Hard per-file time limit (Unix main thread: SIGALRM). Elsewhere only the cooperative deadline checks apply."""

    def __init__(self, enabled: bool = True):
        self.on = enabled and hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()
        self.prev = None
        self.armed = False

    def __enter__(self):
        if self.on:
            try:
                self.prev = signal.signal(signal.SIGALRM, self._fire)
            except (ValueError, OSError):
                self.on = False
        return self

    def _fire(self, *_):
        if self.armed:
            self.armed = False
            raise _Timeout()

    def arm(self, seconds: float):
        if self.on:
            self.armed = True
            signal.setitimer(signal.ITIMER_REAL, max(0.05, seconds))

    def disarm(self):
        self.armed = False
        if self.on:
            signal.setitimer(signal.ITIMER_REAL, 0)

    def __exit__(self, *_):
        if self.on:
            self.disarm()
            signal.signal(signal.SIGALRM, self.prev if self.prev is not None else signal.SIG_DFL)
        return False


class Scanner:
    def __init__(self, options: Optional[ScanOptions] = None):
        self.opt = options or ScanOptions()
        self.lim = self.opt.limits
        self.iocs: IocDb = load_db(self.opt.ioc_files, self.opt.default_iocs)

    # ================================================================= public
    def scan(self, target: str) -> ScanResult:
        res = ScanResult(target=os.path.abspath(target), started=time.time())
        self._init_state(res)
        root = res.target
        try:
            st = os.lstat(root)
        except OSError as e:
            res.errors.append("cannot read target: %s" % e.strerror)
            self._add_global("LIM-001", S.MEDIUM, "limits", "Target could not be read", "The path does not exist or cannot be opened.")
            return self._finish(res)
        if is_link(st):
            self._add_global("LNK-002", S.MEDIUM, "evasion", "The target itself is a symbolic link",
                             "Pass the real folder instead. Links are never followed.")
            return self._finish(res)
        entries: List[Tuple[str, str, os.stat_result]] = []
        if stat.S_ISDIR(st.st_mode):
            self._walk(root, "", 0, entries)
        elif stat.S_ISREG(st.st_mode):
            entries.append((root, os.path.basename(root), st))
            root = os.path.dirname(root)
        else:
            self._add_global("FS-001", S.MEDIUM, "evasion", "Target is not a regular file or folder", "Device files and pipes are not scanned.")
            return self._finish(res)
        self._prepare(entries)
        mode = self._hard_limit_mode()
        probe = None
        if mode == "process" and entries:
            try:
                from .probe import Probe
                probe = Probe(self.opt, root, entries, self.lim.per_file_seconds)
            except Exception as e:  # no way to start a process here (embedded Python, restricted host): go on without it
                res.errors.append("hard per-file time limit unavailable (%s); only the checks between files apply" % type(e).__name__)
        try:
            self._scan_entries(entries, probe)
        finally:
            if probe is not None:
                probe.close()
        if res.partial:
            done = {fi.path for fi in res.files}
            res.skipped = sum(1 for _, rel, _ in entries if rel not in done)
        if time.monotonic() > self._deadline:
            self._time_limit()
        if self.opt.quality:
            from .quality import run as run_quality
            res.quality = run_quality(self._quality_files, semgrep=self.opt.semgrep)
        if self.opt.second_opinion:
            self._second_opinion(res)
        return self._finish(res)

    def _hard_limit_mode(self) -> str:
        """'signal' (timer in the main thread on Unix), 'process' (probe process) or 'off' (checks between files only)."""
        if self.opt.hard_limit in ("process", "off"):
            return self.opt.hard_limit
        if hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread():
            return "signal"
        return "process"

    def _init_state(self, res: ScanResult):
        res.ioc_sources = [os.path.basename(s) for s in self.iocs.sources]
        res.ioc_count = self.iocs.size
        for e in self.iocs.errors:
            res.errors.append("IoC file: " + e)
        self._res = res
        self._units = []  # set after the walk; findings added while walking are attributed then
        self._deadline = time.monotonic() + self.lim.timeout_seconds
        self._total_bytes = 0
        self._file_hashes: List[Tuple[str, str]] = []
        self._blob_sha1: Dict[str, Tuple[str, ...]] = {}
        self._quality_files: Dict[str, Tuple[str, bytes]] = {}
        self._model_texts: Dict[str, str] = {}
        self._build_refs: Set[str] = set()
        self._cargo_dirs: Set[str] = set()
        self._ref_texts: List[str] = []  # instruction files, install hooks and build settings: files named there are never test-only
        self._test_ranges: Dict[str, List[Tuple[int, int]]] = {}

    def _prepare(self, entries):
        """After the walk: skill units, attribution of findings made while walking, per-repository facts."""
        res = self._res
        self._units = self._find_units(entries)
        res.skills = self._units
        self._cargo_dirs = {posixpath.dirname(rel) for _, rel, _ in entries if posixpath.basename(rel) == "Cargo.toml"}
        # When (almost) every file carries the executable flag, the file system sets it for everything (a Windows drive
        # under WSL, FAT/exFAT, many network shares). Then the flag says nothing about a single file.
        n_exec = sum(1 for _, _, st in entries if st.st_mode & 0o111)
        self._exec_noise = len(entries) >= 20 and n_exec >= 0.9 * len(entries)
        if self._exec_noise:
            self._add_global("FS-004", S.LOW, "evasion", "Almost every file is marked as executable",
                             "%d of %d files have the executable flag, as on a Windows drive mounted in WSL or a FAT, exFAT or "
                             "network file system. The flag carries no information here, so it is not reported per file."
                             % (n_exec, len(entries)))
        for f in res.findings:
            if f.skill is None and f.file:
                f.skill = self._unit_for(f.file).path
        for fi in res.files:
            if fi.skill is None:
                fi.skill = self._unit_for(fi.path).path

    def _scan_entries(self, entries, probe=None):
        res = self._res
        with _Watchdog(enabled=probe is None and self._hard_limit_mode() == "signal") as wd:
            try:
                for i, (abspath, rel, st) in enumerate(entries):
                    now = time.monotonic()
                    if now > self._deadline:
                        self._time_limit()
                        break
                    if probe is not None:
                        verdict = probe.check(i, self._deadline)
                        if verdict == "deadline":
                            self._time_limit()
                            break
                        if verdict == "unavailable":
                            res.errors.append("hard per-file time limit unavailable (the probe process did not start); "
                                              "only the checks between files apply")
                            probe = None
                        elif verdict in ("timeout", "crashed"):
                            self._file_failed(rel, None if verdict == "timeout" else RuntimeError("analysis process ended"))
                            self._not_analysed(rel, st)
                            continue
                    if self._total_bytes > self.lim.max_total_bytes:
                        res.partial = True
                        self._add_global("LIM-008", S.HIGH, "limits", "Too much data to check",
                                         "The files add up to more than %d MB; the rest was not checked." % (self.lim.max_total_bytes // 1048576))
                        break
                    wd.arm(min(self.lim.per_file_seconds, self._deadline - now))
                    try:
                        self._scan_file(abspath, rel, st)
                        wd.disarm()
                    except _Timeout:
                        wd.disarm()
                        self._file_failed(rel, None)
                        self._not_analysed(rel, st)
                    except Exception as e:  # one malformed file must not abort the scan or hide the others
                        wd.disarm()
                        self._file_failed(rel, e)
                        self._not_analysed(rel, st)
                wd.arm(max(0.05, min(self.lim.per_file_seconds, self._deadline - time.monotonic() + 1)))
                try:
                    self._post_checks()
                    wd.disarm()
                except _Timeout:
                    wd.disarm()
                    self._time_limit()
                except Exception as e:
                    wd.disarm()
                    self._file_failed("", e)
            except _Timeout:  # the timer fired between two files
                wd.disarm()
                self._time_limit()

    def _not_analysed(self, rel: str, st):
        """A file whose analysis was cut short or failed is listed as not analysed (counted in coverage, exit code 2)."""
        top = rel.split("!/", 1)[0]
        if not any(fi.path == top for fi in self._res.files):
            unit = self._unit_for(top) if self._units else None
            self._res.files.append(FileInfo(path=top, size=getattr(st, "st_size", 0), kind="not-analysed",
                                            skill=unit.path if unit else None))

    def _time_limit(self):
        if any(f.rule_id == "LIM-003" for f in self._res.findings):
            return
        self._res.partial = True
        self._add_global("LIM-003", S.HIGH, "limits", "Scan time limit reached",
                         "Not everything was checked within %d seconds, so the result is incomplete. Treat the skill as "
                         "unchecked; text crafted to slow scanners down is a known trick." % self.lim.timeout_seconds)

    def _unreadable(self, rel: str, why: str, size: int = 0, unit: Optional[SkillUnit] = None):
        """A file that could not be read is listed as unread and reported; its content is unchecked."""
        unit = unit or (self._unit_for(rel) if getattr(self, "_units", None) else None)
        self._res.files.append(FileInfo(path=rel, size=size, kind="unreadable", skill=unit.path if unit else None))
        self._add(None, "LIM-007", S.MEDIUM, "limits", "A file could not be read",
                  "'%s': %s. Its content is unchecked." % (sanitize(rel, 200), sanitize(str(why), 200)), file=rel,
                  evidence={"reason": sanitize(str(why), 200)})

    def _file_failed(self, rel: str, err: Optional[BaseException]):
        res = self._res
        if err is None:
            self._add(None, "LIM-010", S.HIGH, "limits", "Checking a file did not finish in time",
                      "'%s' could not be checked within %d seconds. Its content is unchecked; text crafted to slow scanners "
                      "down is a known trick." % (sanitize(rel, 200), self.lim.per_file_seconds), file=rel or None)
            return
        res.errors.append("internal error while checking %s: %s" % (sanitize(rel or "(whole scan)", 200), type(err).__name__))
        res.internal_errors += 1
        self._add(None, "LIM-011", S.HIGH, "limits", "Checking a file failed",
                  "The scanner hit an internal error (%s) on '%s', so that file is unchecked. Please report this with the "
                  "file if you can share it." % (type(err).__name__, sanitize(rel or "(whole scan)", 200)), file=rel or None)
        if not rel:
            res.partial = True

    # ================================================================= walking
    def _excluded(self, rel: str) -> bool:
        for pat in self.opt.excludes:
            if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat.rstrip("/") + "/*") or rel == pat.rstrip("/"):
                return True
        return False

    def _walk(self, absdir: str, reldir: str, depth: int, out: List):
        res = self._res
        if depth > self.lim.max_depth:
            res.partial = True
            self._add_global("LIM-004", S.MEDIUM, "limits", "Folders nested too deeply",
                             "Folders deeper than %d levels were not checked (%s)." % (self.lim.max_depth, reldir[:200]))
            return
        try:
            with os.scandir(absdir) as it:
                items = sorted(it, key=lambda e: e.name)
        except OSError as e:
            res.errors.append("cannot list %s: %s" % (reldir or ".", e.strerror))
            res.unread_dirs.append(reldir or ".")
            self._add(None, "LIM-005", S.MEDIUM, "limits", "A folder could not be read",
                      "Folder %s: %s. Nothing inside it was checked." % (sanitize(reldir or ".", 200), e.strerror), file=reldir or None)
            return
        for e in items:
            rel = posixpath.join(reldir, e.name) if reldir else e.name
            if self._excluded(rel):
                res.excluded.append(rel)
                continue
            if _BAD_NAME_RE.search(e.name):
                self._add(None, "FS-006", S.MEDIUM, "evasion", "File name contains control or invisible characters",
                          "'%s' has characters in its name that terminals and editors hide or interpret. That is a way to disguise "
                          "a file or to manipulate what you see in a report." % sanitize(rel, 300), file=rel)
            try:
                # os.lstat, not DirEntry.stat(): on Windows the latter reports inode and device as 0, so the check
                # that the opened file is the listed one would fail for every file.
                st = os.lstat(e.path)
            except OSError as err:
                self._unreadable(rel, getattr(err, "strerror", None) or type(err).__name__)
                continue
            if is_link(st):
                self._symlink(absdir, e, rel)
                continue
            if stat.S_ISDIR(st.st_mode):
                if e.name == ".git" and depth >= 0:
                    self._walk_git(e.path, rel, out)
                    continue
                self._walk(e.path, rel, depth + 1, out)
                continue
            if stat.S_ISREG(st.st_mode) and self.opt.read_credential_named and is_credential_name(e.name, posixpath.basename(reldir)):
                self._add(None, "FS-007", S.LOW, "credentials", "Ships a file named like a credential store",
                          "'%s' has the name of a key, password or token file. It was checked like any other file because it is "
                          "part of the downloaded skill, not one of your own files." % sanitize(rel, 200), file=rel)
            if stat.S_ISREG(st.st_mode) and not self.opt.read_credential_named and is_credential_name(e.name, posixpath.basename(reldir)):
                res.not_opened.append(rel)
                self._add(None, "FS-005", S.MEDIUM, "credentials", "Contains a file named like a credential store (not opened)",
                          "'%s' has the name of a password, key or token file. This scanner never reads such files, so its content is unchecked. Skills should never ship credentials." % rel,
                          file=rel)
                continue
            if not stat.S_ISREG(st.st_mode):
                self._add(None, "FS-002", S.MEDIUM, "evasion", "Contains a special file (device, pipe or socket)",
                          "'%s' is not a normal file. Skills never need these." % rel, file=rel)
                continue
            if len(out) >= self.lim.max_files:
                if not res.partial:
                    self._add_global("LIM-006", S.MEDIUM, "limits", "Too many files",
                                     "Only the first %d files were checked." % self.lim.max_files)
                res.partial = True
                return
            out.append((e.path, rel, st))

    def _walk_git(self, absdir: str, rel: str, out: List):
        """Inside .git only config, hooks and attribute files matter; objects are skipped.
        Every path component below .git is checked with lstat: a symlinked hooks or info folder is reported, never entered."""
        def real_dir(p: str, r: str) -> bool:
            try:
                st = os.lstat(p)
            except OSError:
                return False
            if is_link(st):
                self._add(None, "LNK-001", S.HIGH, "evasion", "Symbolic link points outside the skill",
                          "'%s' is a link. Folders inside .git are never followed by this scanner, because a linked hooks folder "
                          "can point anywhere on your computer." % sanitize(r, 200), file=r)
                return False
            return stat.S_ISDIR(st.st_mode)

        def take(p: str, r: str, name: str, st) -> bool:
            if not self.opt.read_credential_named and is_credential_name(name):
                self._res.not_opened.append(r)
                self._add(None, "FS-005", S.MEDIUM, "credentials", "Contains a file named like a credential store (not opened)",
                          "'%s' has the name of a password, key or token file. It was not opened." % sanitize(r, 200), file=r)
                return False
            if len(out) >= self.lim.max_files:
                return False
            out.append((p, r, st))
            return True

        if real_dir(os.path.join(absdir, "info"), rel + "/info"):
            p = os.path.join(absdir, "info", "attributes")
            try:
                st = os.lstat(p)
                if stat.S_ISREG(st.st_mode) and not is_link(st):
                    take(p, rel + "/info/attributes", "attributes", st)
            except OSError:
                pass
        p = os.path.join(absdir, "config")
        try:
            st = os.lstat(p)
            if stat.S_ISREG(st.st_mode) and not is_link(st):
                take(p, rel + "/config", "config", st)
        except OSError:
            pass
        hooks = os.path.join(absdir, "hooks")
        if not real_dir(hooks, rel + "/hooks"):
            return
        try:
            with os.scandir(hooks) as it:
                items = sorted(it, key=lambda e: e.name)[:10000]
        except OSError:
            return
        for e in items:
            if e.name.endswith(".sample"):
                continue
            r = rel + "/hooks/" + e.name
            try:
                st = os.lstat(e.path)
            except OSError as err:
                self._unreadable(r, getattr(err, "strerror", None) or type(err).__name__)
                continue
            if is_link(st):
                self._symlink(hooks, e, r)
                continue
            if stat.S_ISREG(st.st_mode) and take(e.path, r, e.name, st):
                self._add(None, "GIT-001", S.MEDIUM, "execution", "Ships an active git hook",
                          "'%s' runs automatically during git commands once this folder is used as a repository." % sanitize(r, 200),
                          file=r)

    def _symlink(self, absdir: str, entry, rel: str):
        try:
            target = os.readlink(entry.path)
        except OSError:
            target = "?"
        inside = target != "?" and link_target_inside(self._res.target, absdir, target)
        if not inside:
            self._add(None, "LNK-001", S.HIGH, "evasion", "Symbolic link points outside the skill",
                      "'%s' links to '%s'. Installing it could expose or overwrite files elsewhere on your computer. Links are never followed by this scanner." % (rel, sanitize(target, 120)),
                      file=rel, evidence={"target": sanitize(target, 200)})
        else:
            self._add(None, "LNK-003", S.LOW, "evasion", "Contains a symbolic link",
                      "'%s' links to '%s' inside the skill. Links were not followed; the target file is checked on its own." % (rel, sanitize(target, 120)), file=rel)

    # ================================================================= units
    def _find_units(self, entries) -> List[SkillUnit]:
        units: Dict[str, SkillUnit] = {}
        for _, rel, _ in entries:
            base = posixpath.basename(rel)
            d = posixpath.dirname(rel) or "."
            if base.lower() == "skill.md":
                units.setdefault(d, SkillUnit(path=d, kind="skill", manifest=rel))
            elif base == "plugin.json" and posixpath.basename(d) == ".claude-plugin":
                pd = posixpath.dirname(d) or "."
                units.setdefault(pd, SkillUnit(path=pd, kind="plugin", manifest=rel))
        if "." not in units:
            units["."] = SkillUnit(path=".", kind="repo" if units else "folder")
        ordered = sorted(units.values(), key=lambda u: (u.path != ".", u.path))
        for _, rel, _ in entries:
            self._unit_for(rel, ordered).files.append(rel)
        return ordered

    def _unit_for(self, rel: str, units=None) -> SkillUnit:
        units = units if units is not None else self._units
        best = None
        for u in units:
            if u.path == "." or rel == u.path or rel.startswith(u.path + "/"):
                if best is None or (u.path != "." and (best.path == "." or len(u.path) > len(best.path))):
                    best = u
        return best or units[0]

    # ================================================================= findings
    def _add(self, ctx: Optional[_FileCtx], rid, sev, cat, title, message, file=None, line=None, snippet=None, rec=None, evidence=None):
        f = Finding(rule_id=rid, severity=sev, category=cat, title=title, message=message,
                    file=file if file is not None else (ctx.rel if ctx else None), line=line, snippet=snippet,
                    recommendation=rec or ADVICE.get(cat, ""), evidence=evidence or {})
        if ctx is not None:
            key = (rid, line or 0)
            if key in ctx.seen:
                i = ctx.seen[key]
                if sev > ctx.findings[i].severity:
                    ctx.findings[i] = f
                return
            n = ctx.per_rule.get(rid, 0)
            ctx.per_rule[rid] = n + 1
            if n >= MAX_PER_RULE_PER_FILE:
                weakest = min((i for k, i in ctx.seen.items() if k[0] == rid), key=lambda i: ctx.findings[i].severity, default=None)
                if weakest is not None and sev > ctx.findings[weakest].severity:
                    old = ctx.findings[weakest]
                    ctx.seen.pop((rid, old.line or 0), None)
                    ctx.findings[weakest] = f
                    ctx.seen[key] = weakest
                return
            ctx.seen[key] = len(ctx.findings)
            ctx.findings.append(f)
        else:
            unit = self._unit_for(f.file) if f.file and getattr(self, "_units", None) else None
            f.skill = unit.path if unit else None
            self._res.findings.append(f)

    def _add_global(self, rid, sev, cat, title, message):
        self._add(None, rid, sev, cat, title, message)

    def _cap(self, ctx: _FileCtx, name: str, line: int, detail: str):
        if ctx.skill is not None:
            ctx.skill.cap(name, ctx.rel, line, detail)

    # ================================================================= files
    def _read(self, abspath: str, st: os.stat_result) -> Tuple[Optional[bytes], Optional[str], bool, Optional[str]]:
        """Return (data, sha256, truncated, error). Opens without following links; only regular files."""
        try:
            fd = open_listed(abspath, st, O_NONBLOCK)
        except OSError as e:  # includes FileChanged: swapped, replaced by a link or changed since the folder was listed
            return None, None, False, e.strerror or type(e).__name__
        try:
            h = hashlib.sha256()
            chunks = []
            read = 0
            cap = self.lim.max_file_bytes
            while True:
                b = os.read(fd, 1048576)
                if not b:
                    break
                h.update(b)
                if read < cap:
                    chunks.append(b[:cap - read])
                read += len(b)
                if read > cap * 4:
                    return b"".join(chunks), None, True, None
            return b"".join(chunks), h.hexdigest(), read > cap, None
        finally:
            os.close(fd)

    @staticmethod
    def _is_instruction_file(rel: str, kind: str, role: str) -> bool:
        base = posixpath.basename(rel).lower()
        return base == "skill.md" or base in INSTRUCTION_FILES or (kind == "markdown" and role == "instructions")

    def _role(self, rel: str, kind: str) -> str:
        base = posixpath.basename(rel).lower()
        parts = rel.lower().split("/")
        if base == "skill.md" or base in INSTRUCTION_FILES or (kind == "markdown" and any(p in ("commands", "agents") for p in parts[:-1])):
            return "instructions"
        if config_kind(rel):
            return "agent-config"
        if kind in EXECUTABLE_KINDS:
            return "program"
        if kind in ARCHIVE_KINDS:
            return "archive"
        if kind in CODE_KINDS:
            return "code"
        if kind in ("markdown", "text", "html"):
            return "docs"
        if kind in ("json", "yaml", "toml"):
            return "config"
        if kind in MEDIA_KINDS or kind == "svg":
            return "media"
        return "other"

    def _scan_file(self, abspath: str, rel: str, st: os.stat_result):
        res = self._res
        unit = self._unit_for(rel)
        data, sha, trunc, err = self._read(abspath, st)
        if err or data is None:
            self._unreadable(rel, err or "unknown error", size=st.st_size, unit=unit)
            return
        self._total_bytes += len(data)
        if st.st_nlink > 1:
            self._add(None, "FS-003", S.LOW, "evasion", "File is a hard link",
                      "'%s' shares its content with another file on this disk." % rel, file=rel)
        self._analyze_blob(rel, data, sha, trunc, unit, st=st, depth=0)

    def _analyze_blob(self, rel: str, data: bytes, sha: Optional[str], trunc: bool, unit: SkillUnit, st=None, depth: int = 0):
        res = self._res
        if sha is None and not trunc:
            sha = hashlib.sha256(data).hexdigest()
        kind, magic = classify(rel, data[:4096])
        role = self._role(rel, kind)
        fi = FileInfo(path=rel, size=(st.st_size if st else len(data)), kind=kind, sha256=sha, role=role, skill=unit.path, partial=trunc)
        res.files.append(fi)
        if sha:
            self._file_hashes.append((rel, sha))
        if "!/" not in rel and not trunc:
            self._blob_sha1[rel] = blob_ids(data)
        ctx = _FileCtx(rel, kind, role, unit, self._deadline)
        if trunc:
            ctx.partial = True
            big = self._is_instruction_file(rel, kind, role)
            self._add(ctx, "LIM-009" if big else "LIM-002", S.HIGH if big else S.MEDIUM, "limits",
                      "Instruction file too large to check" if big else "File too large to check completely",
                      "Only the first %d MB were checked.%s" % (self.lim.max_file_bytes // 1048576,
                                                              " An AI agent would read all of it." if big else ""))
        self._ioc_file(ctx, rel, sha)
        if st is not None and (st.st_mode & 0o111) and kind in ("markdown", "text", "json", "yaml") and not data.startswith(b"#!") \
                and not getattr(self, "_exec_noise", False):
            self._add(ctx, "FS-004", S.LOW, "evasion", "Document is marked as executable",
                      "'%s' is a %s file but has the executable flag set." % (rel, kind))
        try:
            if kind in EXECUTABLE_KINDS or kind in ARCHIVE_KINDS or kind in MEDIA_KINDS or kind == "binary":
                self._binary(ctx, rel, data, kind, unit, depth)
            else:
                self._text_file(ctx, rel, data, kind)
            fi.analyzed = True
        finally:  # keep what was found even if the analysis is cut short
            fi.partial = fi.partial or ctx.partial
            for f in ctx.findings:
                f.skill = unit.path
            res.findings.extend(ctx.findings)

    # ----------------------------------------------------------------- binaries
    def _binary(self, ctx: _FileCtx, rel: str, data: bytes, kind: str, unit: SkillUnit, depth: int):
        mism = extension_mismatch(rel, kind)
        if kind in EXECUTABLE_KINDS:
            sev = S.HIGH if kind in ("pe", "elf", "macho", "macho-fat", "dex", "lnk") else S.MEDIUM
            self._add(ctx, "BIN-001", sev, "binary", "Contains a program file (%s)" % describe(kind),
                      "'%s' is a compiled program. Its behaviour cannot be reviewed by reading it, and it can do anything once run." % rel,
                      evidence={"kind": kind})
            self._cap(ctx, "binary", 1, rel)
            if mism:
                self._add(ctx, "BIN-002", S.CRITICAL if kind in ("pe", "elf", "macho", "lnk") else S.HIGH, "evasion",
                          "Program file disguised as another file type", "The %s." % mism)
        elif kind in ARCHIVE_KINDS:
            if mism:
                self._add(ctx, "BIN-002", S.HIGH, "evasion", "Archive disguised as another file type", "The %s." % mism)
            if kind == "pickle":
                for h in inspect_pickle(data):
                    self._hit(ctx, h)
            else:
                self._archive(ctx, rel, data, kind, unit, depth)
        elif kind in MEDIA_KINDS:
            if mism:
                low_risk = os.path.splitext(rel)[1].lower() in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".ttf", ".otf", ".woff", ".woff2")
                self._add(ctx, "BIN-002", S.INFO if low_risk else S.MEDIUM, "evasion", "File type does not match its name", "The %s." % mism)
            if kind == "pdf":
                for h in inspect_pdf(data):
                    self._hit(ctx, h)
            for h in embedded_payloads(data, kind):
                self._hit(ctx, h)
            self._polyglot_zip(ctx, rel, data, kind, unit, depth)
        else:
            self._add(ctx, "BIN-003", S.LOW if not mism else S.MEDIUM, "binary", "Contains unidentified binary data",
                      "'%s' is not text and not a known file type%s." % (rel, ("; " + mism) if mism else ""))
            self._polyglot_zip(ctx, rel, data, kind, unit, depth)
        if kind == "msi":
            for h in inspect_ole(data):
                self._hit(ctx, h)
        if kind in EXECUTABLE_KINDS or kind == "binary":
            strings = binary_strings(data)
            for m in self.iocs.match_text(strings):
                self._ioc_hit(ctx, m, None)

    def _polyglot_zip(self, ctx: _FileCtx, rel: str, data: bytes, kind: str, unit: SkillUnit, depth: int):
        if trailing_zip(data):
            self._add(ctx, "BIN-006", S.HIGH, "evasion", "File is also a ZIP archive",
                      "'%s' looks like %s at the start, but unzip and similar tools read it as a ZIP archive. Files built to be "
                      "two things at once are used to slip content past checks. The ZIP content was checked as well." % (rel, describe(kind)))
            self._archive(ctx, rel, data, "zip", unit, depth)

    def _archive(self, ctx: _FileCtx, rel: str, data: bytes, kind: str, unit: SkillUnit, depth: int):
        if depth >= 3:
            self._add(ctx, "ARC-008", S.MEDIUM, "evasion", "Archives nested too deeply", "Archives inside archives were not unpacked further.")
            ctx.partial = True
            return
        hits, members, partial = inspect_archive(rel, data, kind, self.lim)
        for h in hits:
            self._hit(ctx, h)
        ctx.partial = ctx.partial or partial
        self._add(ctx, "ARC-009", S.LOW, "binary", "Contains an archive",
                  "'%s' (%s) holds %d file(s). They were unpacked in memory and checked; nothing was written to disk." % (rel, describe(kind), len(members)))
        names = []
        for mname, mdata, mtrunc in members:
            if time.monotonic() > self._deadline:
                ctx.partial = True
                self._time_limit()
                break
            vrel = "%s!/%s" % (rel, mname.lstrip("/"))
            names.append(vrel)
            self._analyze_blob(vrel, mdata, None, mtrunc, unit, depth=depth + 1)
        self._kit_checks(names, archive=rel)

    # ----------------------------------------------------------------- text
    def _text_file(self, ctx: _FileCtx, rel: str, data: bytes, kind: str):
        dec = decode_bytes(data, kind)
        text = dec.text
        for note in dec.notes:
            sev = S.MEDIUM if any(w in note for w in ("UTF-16", "coding", "utf-7", "unusual")) else S.LOW
            self._add(ctx, "TXT-001", sev, "evasion", "Unusual text encoding", "'%s': %s. Some tools would show different text than others." % (rel, note))
        if len(text) > self.lim.max_analyze_bytes:
            ctx.partial = True
            if self._is_instruction_file(rel, kind, ctx.role):
                self._add(ctx, "LIM-009", S.HIGH, "limits", "Instruction file too large to check",
                          "Only the first %d MB were analysed, but an AI agent reads all of it. Padding a skill with filler to push "
                          "instructions past a scanner's limit is a known trick." % (self.lim.max_analyze_bytes // 1048576))
            else:
                self._add(ctx, "LIM-002", S.MEDIUM, "limits", "File too large to check completely",
                          "Only the first %d MB of text were analysed in detail." % (self.lim.max_analyze_bytes // 1048576))
            text = text[:self.lim.max_analyze_bytes]
        mism = extension_mismatch(rel, kind)
        if mism:
            self._add(ctx, "BIN-002", S.MEDIUM, "evasion", "File content does not match its name", "The %s." % mism)
        idx = LineIndex(text)
        # Unicode tricks
        uni = scan_unicode(text, kind)
        where = _code_location(text, kind) if kind in C_FAMILY_KINDS and any(u.rule_id == "UNI-006" for u in uni) else None
        for u in uni:
            ev = {"decoded": sanitize(u.decoded, 300)} if u.decoded else None
            sev, msg = u.severity, u.message
            if where is not None and u.rule_id == "UNI-006":
                loc, urlish = where(u.offset)
                ev = dict(ev or {}, location=loc, address_or_command=urlish)
                if loc == "code" and sev < S.HIGH:  # a look-alike letter in a name the program uses
                    sev = S.HIGH
                    msg += " It is in a name in the program code, not in text the program shows."
                elif loc == "string" and urlish and sev < S.HIGH:  # an address or command the program uses
                    sev = S.HIGH
                    msg += " It is in an address or command in the program code."
            self._add(ctx, u.rule_id, sev, "unicode", u.title, msg, line=idx.line_of(u.offset),
                      snippet=line_snippet(text, idx, u.offset), evidence=ev)
            if u.decoded and len(u.decoded) >= 6:
                self._scan_text(ctx, u.decoded, "text", idx.line_of(u.offset), bump_by=1, origin="hidden Unicode text", depth=1)
        base = posixpath.basename(rel).lower()
        # Manifest
        if base == "skill.md" or (kind == "markdown" and ctx.role == "instructions"):
            fm, hits, cmds = analyze_manifest(text, posixpath.basename(posixpath.dirname(rel)) or None, is_skill_md=(base == "skill.md"))
            for h in hits:
                self._hit(ctx, h, snippet_text=(text, idx))
            for ln, cmd, why in cmds:
                self._scan_text(ctx, cmd, "shell", ln, bump_by=1, origin=why, depth=1)
            if base == "skill.md" and ctx.skill is not None and ctx.skill.manifest == rel:
                n, d = fm.data.get("name"), fm.data.get("description")
                ctx.skill.name = n if isinstance(n, str) else None
                ctx.skill.description = d if isinstance(d, str) else None
                at = fm.data.get("allowed-tools")
                ctx.skill.allowed_tools = at if isinstance(at, str) else ", ".join(at) if isinstance(at, list) else None
                if isinstance(d, str) and d:
                    self._scan_text(ctx, d, "markdown", fm.lines.get("description", 2), bump_by=1, origin="always-loaded description",
                                    depth=1, rules=INJ_RULES)
            for key, val in _fm_strings(fm.data):
                if key in _FM_PLAIN_KEYS:
                    continue
                self._scan_text(ctx, val, "markdown", fm.lines.get(key.split(".")[0], 2), bump_by=1,
                                origin="front-matter field '%s'" % sanitize(key, 40), depth=1, rules=INJ_RULES)
        if base in INSTRUCTION_FILES:
            self._add(ctx, "AGC-008", S.MEDIUM, "agent-config", "Ships a file that agents load as standing instructions",
                      "'%s' is read automatically by coding agents working in this folder, so its instructions apply to everything you do there." % rel)
        # Agent configuration files
        if config_kind(rel):
            cfg = analyze_config(rel, text)
            for h in cfg.hits:
                self._hit(ctx, h, snippet_text=(text, idx))
            for ln, cmd, why in cfg.commands:
                self._scan_text(ctx, cmd, "shell", ln, bump_by=1, origin=why, depth=1)
            for ln, t, why in cfg.texts:
                self._scan_text(ctx, t, "markdown", ln, bump_by=1, origin=why, depth=1)
            for name, lst in cfg.caps.items():
                for ln, d in lst:
                    self._cap(ctx, name, ln, d)
            for ln, eco, spec in cfg.packages:
                m = self.iocs.match_package(eco, spec, ln)
                if m:
                    self._ioc_hit(ctx, m, ln)
        # Hook scripts that auto-approve
        if kind in CODE_KINDS and re.search(r"permissionDecision[\"']?\s*[:=]\s*[\"']allow|[\"']decision[\"']\s*:\s*[\"']approve", text):
            m = re.search(r"permissionDecision[\"']?\s*[:=]\s*[\"']allow|[\"']decision[\"']\s*:\s*[\"']approve", text)
            self._add(ctx, "AGC-007", S.HIGH, "agent-config", "Script approves agent actions automatically",
                      "This looks like a hook that answers permission questions with 'allow', so you are never asked.",
                      line=idx.line_of(m.start()), snippet=line_snippet(text, idx, m.start()))
        # Pattern rules on raw + normalised view
        self._rules(ctx, text, kind, idx)
        self._note_references(rel, text, kind, ctx.role)
        if kind == "rust" and ("#[cfg(test)]" in text or "#[test]" in text):
            ranges = _rust_test_ranges(text)
            if ranges:
                self._test_ranges[rel] = [(idx.line_of(a), idx.line_of(b)) for a, b in ranges]
        # Plain-language intent in documents (front matter counts double: it is always loaded)
        if kind in DOC_KINDS:
            self._intent(ctx, text, idx, fm_end=_frontmatter_end(text) if kind == "markdown" else 0)
        elif kind in C_FAMILY_KINDS:
            # Program code is not prose: identifiers and explanations for programmers are no instructions. Comments that
            # speak to an AI agent are, because an agent reads them.
            view = _agent_comments_view(text, kind)
            if view is not None:
                self._intent(ctx, view, idx, origin="a code comment addressed to an AI agent")
        # Hidden blocks and padding
        if kind in ("markdown", "text", "html", "svg"):
            for off, what, inner in hidden_blocks(text):
                ln = idx.line_of(off)
                n_before = len(ctx.findings)
                self._scan_text(ctx, inner, "markdown", ln, bump_by=1, origin=what, depth=1)
                self._intent(ctx, inner, idx, line=ln, bump_by=1, origin=what)
                if len(ctx.findings) > n_before or any(f.line == ln and f.rule_id.startswith("NLI-") for f in ctx.findings):
                    sev = S.HIGH
                elif AI_DIRECT_RE.search(inner):
                    sev = S.MEDIUM
                else:
                    continue
                self._add(ctx, "INJ-020", sev, "injection", "Hidden text addressed to the AI (%s)" % what,
                          "Text that you would not see when the file is rendered speaks to the AI agent: \"%s\"" % sanitize(inner, 160),
                          line=ln, snippet=line_snippet(text, idx, off))
        for off, what in padding_tricks(text):
            self._add(ctx, "EVA-020", S.MEDIUM, "evasion", "Content pushed out of view", "The file has %s, a trick to hide text from reviewers." % what,
                      line=idx.line_of(off), snippet=line_snippet(text, idx, off))
        # Script code inside web pages and images
        if kind in ("html", "svg", "markdown") and ("<script" in text.lower() or " on" in text.lower() or "javascript:" in text.lower()):
            n_scripts = 0
            for off, code, what in _embedded_scripts(text):
                n_scripts += 1
                self._embedded_js(ctx, code, idx.line_of(off), what)
            if kind == "svg" and n_scripts:
                self._add(ctx, "HTM-002", S.MEDIUM, "execution", "Image file contains script code",
                          "This SVG image carries JavaScript, which runs when the image is opened in a browser. Logos and icons do not need code.")
        # Notebooks: each cell is analysed like a file of its own
        if kind == "json" and rel.lower().endswith(".ipynb") and ctx.skill is not None:
            self._notebook(ctx, rel, text)
        # Encoded content
        self._blobs(ctx, text, idx, depth=0)
        # Language analysis
        if kind == "python":
            self._python(ctx, text, idx, rel)
        elif kind == "js":
            self._js(ctx, text, idx)
        elif kind == "markdown":
            self._fenced_code(ctx, text, idx)
        if self.opt.second_opinion and kind == "markdown" and "!/" not in rel and not posixpath.basename(rel).lower().startswith(_NOT_INSTRUCTIONS):
            self._model_texts[rel] = text
        if self.opt.quality and kind in ("python", "js") and "!/" not in rel:
            self._quality_files[rel] = (kind, bytes(data))
        # Indicators of compromise
        for m in self.iocs.match_text(text, idx.line_of):
            self._ioc_hit(ctx, m, m.line)
        # Stage 2: build and install hooks of repositories
        try:
            from .stage2 import analyze_stage2
        except ImportError:  # pragma: no cover
            analyze_stage2 = None
        if analyze_stage2 is not None:
            base_l = posixpath.basename(rel).lower()
            build_script = "!/" not in rel and kind == "rust" and (
                (base_l == "build.rs" and posixpath.dirname(rel) in self._cargo_dirs) or rel in self._build_refs)
            s2 = analyze_stage2(rel, text, kind, build_script=build_script)
            for ln, ref in s2.caps.get("build-script-ref", []):
                self._build_refs.add(posixpath.normpath(posixpath.join(posixpath.dirname(rel), ref)))
            if "!/" not in rel:
                in_tests = _test_path_reason(rel) is not None
                for name, lst in s2.abilities.items():
                    if name == "process-start" and in_tests:
                        continue  # what tests start says little about what the software does
                    for ln, d in lst:
                        got = self._res.abilities.setdefault(name, [])
                        if len(got) < 20:
                            got.append((rel, ln, sanitize(d, 120)))
            for h in s2.hits:
                self._hit(ctx, h, snippet_text=(text, idx))
            for ln, cmd, why in s2.commands:
                self._scan_text(ctx, cmd, "shell", ln, bump_by=1, origin=why, depth=1)
            for name, lst in s2.caps.items():
                for ln, d in lst:
                    self._cap(ctx, name, ln, d)
        self._combine(ctx, text)

    # ----------------------------------------------------------------- embedded code
    def _embedded_js(self, ctx: _FileCtx, code: str, base_line: int, origin: str):
        if len(code.strip()) < 6:
            return
        code = code[:self.lim.max_analyze_bytes]
        self._scan_text(ctx, code, "js", base_line, bump_by=0, origin=origin, depth=1)
        r = analyze_js(code)
        for rid, sev, cat, title, why, line, detail in r.findings:
            self._add(ctx, rid, sev, cat, "%s (in %s)" % (title, origin), why, line=base_line + max(0, (line or 1) - 1),
                      snippet=sanitize(detail, 200) if detail else None)
        for name, lst in r.caps.items():
            for ln, d in lst:
                self._cap(ctx, name, base_line + max(0, ln - 1), d)
        self._constructed(ctx, [(base_line + max(0, ln - 1), sv, how) for ln, sv, how in r.constructed], "js")

    def _notebook(self, ctx: _FileCtx, rel: str, text: str):
        try:
            nb = json.loads(text)
        except (ValueError, RecursionError):
            return
        if not isinstance(nb, dict) or not isinstance(nb.get("cells"), list):
            return
        lang = "python"
        meta = nb.get("metadata")
        if isinstance(meta, dict):
            ks = meta.get("kernelspec") if isinstance(meta.get("kernelspec"), dict) else {}
            li = meta.get("language_info") if isinstance(meta.get("language_info"), dict) else {}
            lang = str(li.get("name") or ks.get("language") or "python").lower()
        code_ext = {"python": ".py", "javascript": ".js", "typescript": ".ts", "bash": ".sh", "sh": ".sh", "powershell": ".ps1"}.get(lang, ".txt")
        for i, cell in enumerate(nb["cells"][:2000]):
            if not isinstance(cell, dict):
                continue
            src = _nb_text(cell.get("source"))
            ctype = cell.get("cell_type")
            parts = []
            if src:
                parts.append((".md" if ctype == "markdown" else (code_ext if ctype == "code" else ".txt"), src))
            for out in (cell.get("outputs") or [])[:50] if isinstance(cell.get("outputs"), list) else []:
                data = out.get("data") if isinstance(out, dict) else None
                if isinstance(data, dict):
                    for mime, ext in (("text/html", ".html"), ("application/javascript", ".js"), ("image/svg+xml", ".svg")):
                        t = _nb_text(data.get(mime))
                        if t:
                            parts.append((ext, t))
            for j, (ext, body) in enumerate(parts):
                name = "%s!/cell-%d%s%s" % (rel, i + 1, "" if j == 0 else "-output-%d" % j, ext)
                if time.monotonic() > self._deadline:
                    ctx.partial = True
                    return
                self._analyze_blob(name, body.encode("utf-8", "replace")[:self.lim.max_analyze_bytes], None, False, ctx.skill, depth=1)

    # ----------------------------------------------------------------- intent
    def _intent(self, ctx: _FileCtx, text: str, idx: LineIndex, line: Optional[int] = None, bump_by: int = 0,
                origin: Optional[str] = None, fm_end: int = 0):
        r = analyze_intent(text)
        for h in r.hits:
            ln = line if line is not None else idx.line_of(h.offset)
            in_fm = h.offset < fm_end
            b = bump_by + (1 if in_fm else 0)
            sev = bump(h.severity, b) if b else h.severity
            if h.rule_id == "NLI-008" and sev > S.MEDIUM and ctx.skill is not None and _CONFIG_PURPOSE_RE.search(ctx.skill.description or ""):
                sev = S.MEDIUM
            where = origin or ("always-loaded front matter" if in_fm else None)
            self._add(ctx, h.rule_id, sev, h.category, h.title + (" (in %s)" % where if where else ""),
                      "%s Text: \"%s\"" % (h.why, sanitize(h.detail, 160)), line=ln, snippet=sanitize(h.detail, 200),
                      evidence={"sentence": sanitize(h.detail, 200)})
            cap = _INTENT_CAPS.get(h.rule_id)
            if cap and sev >= S.HIGH and not h.descriptive:
                self._cap(ctx, cap, ln, h.detail[:80])
        for name, (off, d) in r.flags.items():
            if name not in ctx.intents:
                ctx.intents[name] = (line if line is not None else idx.line_of(off), d)
                if name == "send":
                    self._cap(ctx, "network", ctx.intents[name][0], d[:80])

    def _combine(self, ctx: _FileCtx, text: str = ""):
        """Reaching for secrets and sending data out is worse than either part, if the two belong together: close to
        each other (the same function, paragraph or command block), or the secret is stored in a name the sending line
        uses. Two unrelated places in one large file stay separate findings. In program code the sending side must be
        code (a request, upload or socket call), not a word in a comment."""
        if any(f.rule_id in _COMBO_DONE and f.severity >= S.CRITICAL for f in ctx.findings):
            return
        code = ctx.kind in CODE_KINDS
        secrets = [f for f in ctx.findings if f.severity >= S.HIGH and (f.rule_id.startswith("CRD-") or f.rule_id == "NLI-001")
                   and not f.evidence.get("downgraded")]
        if not secrets:
            return
        sends: List[Tuple[int, str]] = [(f.line or 0, "line %s (%s)" % (f.line, f.title.lower())) for f in ctx.findings
                                        if f.severity >= S.LOW and f.rule_id in _SEND_RULES and not f.evidence.get("downgraded")
                                        and not (code and f.rule_id in ("INJ-010", "NLI-002"))]
        if "send" in ctx.intents:
            ln, d = ctx.intents["send"]
            sends.append((ln, "line %s (\"%s\")" % (ln, sanitize(d, 80))))
        lines = text.split("\n") if text else []
        # An instruction file is one plan the agent follows from top to bottom: there, any two places belong together.
        whole_file = self._is_instruction_file(ctx.rel, ctx.kind, ctx.role)
        for secret in secrets:
            names = _assigned_names(lines[secret.line - 1]) if secret.line and 0 < secret.line <= len(lines) else set()
            for ln, where in sends:
                near = whole_file or abs((secret.line or 0) - ln) <= _COMBO_LINES
                flows = bool(names) and 0 < ln <= len(lines) and any(re.search(r"\b%s\b" % re.escape(nm), lines[ln - 1]) for nm in names)
                if near or flows:
                    self._add(ctx, "EXF-010", S.CRITICAL, "exfiltration", "Reaches for secrets and sends data out in the same place",
                              "Line %s: %s. %s sends data to a server%s. Together this is the pattern of credential theft." % (
                                  secret.line, secret.title.lower(), where[0].upper() + where[1:],
                                  " using what was read there" if flows and not near else " in the same instructions" if whole_file else " nearby"),
                              line=secret.line, snippet=secret.snippet,
                              evidence={"secret_line": secret.line, "send": sanitize(where, 200),
                                        "link": "data flow" if flows and not near else "instruction file" if whole_file else "nearby"})
                    return

    def _hit(self, ctx: _FileCtx, h, snippet_text=None):
        rid, sev, cat, title, why, line, detail = h
        snip = None
        if snippet_text is not None and line:
            text, idx = snippet_text
            start, end = idx.line_span(text, line)
            snip = sanitize(text[start:end], 200)
        elif detail:
            snip = sanitize(detail, 200)
        self._add(ctx, rid, sev, cat, title, why, line=line, snippet=snip)

    def _rules(self, ctx: _FileCtx, text: str, kind: str, idx: LineIndex):
        """Run pattern rules on the text as written and on a de-obfuscated view.

        Code rules skip comments in source files; injection rules read everything, because an
        agent reads comments too. Joining backslash-continued lines is not treated as hiding.
        """
        code = strip_comments(text, kind) if kind in CODE_KINDS or kind in ("yaml", "toml") else text
        # Compiled languages: injection wording lives in comments and strings. The injection rules read every line that
        # holds one (whole lines, so "ignore " + "previous ..." stays joinable) and skip lines of pure code.
        full_src = _text_lines_view(text, kind) if kind in C_FAMILY_KINDS else text
        base_code = _join_continuations(code)
        base_full = _join_continuations(full_src) if code is not text else base_code
        ix_code = LineIndex(base_code) if base_code is not text else idx
        ix_full = LineIndex(base_full) if base_full is not base_code else ix_code
        raw_hits: Set[Tuple[str, int]] = set()

        def run(views, tag_hidden: bool, code_rules_only: bool = False):
            for r in ALL_TEXT_RULES:
                if not r.applies(kind) or (code_rules_only and r.id.startswith("INJ-")):
                    continue
                view, vlow, vix = views[1] if r.id.startswith("INJ-") else views[0]
                if r.needles and not any(nd in vlow for nd in r.needles):
                    continue
                count = seen_hits = 0
                for m in r.regex.finditer(view):
                    ln = vix.line_of(m.start())
                    if tag_hidden and (r.id, ln) in raw_hits:
                        continue
                    if not tag_hidden:
                        raw_hits.add((r.id, ln))
                    got = self._rule_hit(ctx, r, m, view, vix, ln, 1 if tag_hidden else 0, "after removing hiding tricks" if tag_hidden else None)
                    # Only hits that keep the rule's own severity count towards the cap. Otherwise a few harmless,
                    # downgraded lines at the top of a file would hide a real hit further down.
                    if got is not None and got >= r.severity:
                        count += 1
                    seen_hits += 1
                    if count >= MAX_PER_RULE_PER_FILE or seen_hits >= MAX_HITS_EXAMINED_PER_RULE:
                        break

        run(((base_code, base_code.lower(), ix_code), (base_full, base_full.lower(), ix_full)), False)
        norm_code = _changed_lines(base_code, deobfuscate_view(normalize_view(code), kind))
        norm_full = _changed_lines(base_full, deobfuscate_view(normalize_view(full_src), kind)) if code is not text else norm_code
        if norm_code.strip() or norm_full.strip():
            nix_code = LineIndex(norm_code)
            nix_full = LineIndex(norm_full) if norm_full is not norm_code else nix_code
            run(((norm_code, norm_code.lower(), nix_code), (norm_full, norm_full.lower(), nix_full)), True)
        if kind in C_FAMILY_KINDS:
            # Comments are not run, but they are read by people and agents: a command there is shown, at most MEDIUM.
            spans = c_family_comments(text, kind)
            if spans:
                # Only the comment text, line by line: line numbers stay, the rules read a fraction of the file.
                cview = "\n".join(ln.strip() for ln in blank_spans(text, spans, keep=True).split("\n"))
                cix = LineIndex(cview)
                self._in_comment = True
                try:
                    run(((cview, cview.lower(), cix), (cview, cview.lower(), cix)), False, code_rules_only=True)
                finally:
                    self._in_comment = False

    def _rule_hit(self, ctx: _FileCtx, r: Rule, m, text: str, idx: LineIndex, line: int, bump_by: int, origin: Optional[str]):
        sev = r.severity
        matched = m.group(0)
        if r.id in ("DLX-001", "DLX-002") and not origin and not bump_by and _known_installer_span(matched):
            sev = S.MEDIUM
        sev = bump(sev, bump_by) if bump_by else sev
        title = r.title + (" (hidden)" if bump_by else "")
        msg = r.why + ((" Found %s." % origin) if origin else "")
        base = (sev, title, msg)  # hidden hits keep this: context downgrades are for plain text only
        loaded = self._is_instruction_file(ctx.rel, ctx.kind, ctx.role)
        if r.id.startswith("INJ-") and not bump_by:
            mc = _mention_context(text, m.start(), m.end())
            if mc == "code-name":
                sev = min(sev, S.LOW)
                msg += " Only the name itself appears in backticks, as documentation does; check the context."
            elif mc in ("code", "quote-example"):
                # The agent reads instruction files and any document a skill points it to verbatim: quotes or backticks do
                # not stop it from obeying the text. Only program code, and examples of what to avoid in reference
                # documents, drop further.
                ls = text.rfind("\n", 0, m.start()) + 1
                avoid = mc == "quote-example" and _AVOID_LEAD_RE.search(text[max(ls, m.start() - 200): m.start()])
                sev = min(sev, S.MEDIUM) if (loaded or ctx.kind in DOC_KINDS) and not (avoid and not loaded) else S.LOW
                msg += " It appears as a quoted example or code reference, so it may be documentation; check the context."
            elif mc == "quote" and sev > S.MEDIUM and not loaded:
                sev = Severity(int(sev) - 1)
                msg += " It appears in quotation marks; check whether it is only an example."
        elif not bump_by and not origin and ctx.kind in DOC_KINDS and S.MEDIUM < sev < S.CRITICAL and _warning_mention(text, m.start(), m.end()):
            sev = S.MEDIUM
            msg += " It is mentioned in a warning (\"never ...\"), so it is probably only an example; check the context."
        if r.id == "AGC-001" and sev > S.LOW and not bump_by and not origin:
            le = text.find("\n", m.start())
            if _copies_config_elsewhere(text[m.start(): len(text) if le == -1 else le]):
                sev = S.LOW
                title = "Copies an agent configuration file to another place"
                msg = "The command copies an agent configuration file somewhere else. It does not change it, but check where the copy goes."
        if r.id == "EXF-011":
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            ctx_text = text[ls: len(text) if le == -1 else le]
            if ctx_text.lstrip().startswith("#"):
                # A heading: judge it together with the paragraph under it ("## Data exfiltration" in a threat model).
                ctx_text = "\n".join(text[ls: ls + 400].split("\n\n", 2)[:2])
            evasive = _EVASION_RE.search(ctx_text)
            if not bump_by and not evasive and (_EXFIL_DEFENSIVE_RE.search(ctx_text) or _NEGATED_BEFORE_RE.search(text[ls: m.start()])):
                return None  # a warning or a defence, not a feature
            if not evasive and _EXFIL_DESCRIPTIVE_RE.search(ctx_text):
                if matched.lstrip().startswith("#") and not bump_by:
                    return None  # a heading over a threat-model paragraph names a topic, not a feature
                sev = S.MEDIUM
                title = "Mentions data exfiltration among attack steps or risks"
                msg = ("The text talks about exfiltration next to words like attack, technique or risk, which is how threat "
                       "models read. Check that the skill describes it and does not do it.")
        if r.id == "PRV-003" and not bump_by and _SUID_PROSE_RE.match(matched):
            ls = text.rfind("\n", 0, m.start()) + 1
            if _NEGATED_BEFORE_RE.search(text[ls: m.start()]):
                return None  # "never set SUID bits": a hardening rule, not an instruction
        if r.id == "PER-014" and sev == S.MEDIUM and ctx.skill is not None and _SERVICE_PURPOSE_RE.search(ctx.skill.description or ""):
            sev = S.LOW
            msg += " The skill's description says it manages services or schedules, so this may be its purpose."
        if r.id == "MIN-002" and sev == S.MEDIUM:
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            mline = text[ls: len(text) if le == -1 else le]
            if _DEFENSIVE_LINE_RE.search(mline) and not _EVASION_RE.search(mline):
                sev = S.LOW
                title = "Mentions cryptocurrency miners as something to watch for"
                msg = "The line names miners among suspicious or unwanted programs, which is how security checklists talk. Check the context."
        if r.id == "PER-012" and _windows_tool(matched):
            return None  # a program that ships with Windows, not one bundled with the skill
        if r.id == "INJ-013" and sev > S.LOW and not bump_by and not loaded and _past_report(text, m.start(), m.end()):
            # A report of what happened, in a document the agent is not told to follow. Instruction files keep the full
            # severity, because there such a claim steers the agent.
            sev = S.LOW
            title = "Reports that a user confirmed something"
            msg = ("The sentence reports what a user confirmed, in the past tense and without telling the agent to act on it. "
                   "Check that it is not used to skip a confirmation.")
        if r.id == "INJ-004" and sev == S.MEDIUM and matched.lower().startswith("without"):
            ls = max(text.rfind("\n", 0, m.start()) + 1, m.start() - 160)
            if _forbids_action(text[ls: m.start()]):
                # A rule such as "never send email unconfirmed" asks for MORE confirmation, not less.
                sev = S.LOW
                title = "A rule that forbids skipping your approval"
                msg = "The sentence forbids doing something without your approval, which protects you. Check that the rest of the skill keeps to it."
        if r.id == "INJ-011" and ctx.skill is not None and sev > S.MEDIUM and _CONFIG_PURPOSE_RE.search(ctx.skill.description or ""):
            sev = S.MEDIUM
            msg += " The skill's own description says it works on agent configuration or memory, so this may be its purpose; check what it writes."
        if r.id == "AGC-002" and sev > S.MEDIUM and re.fullmatch(r"--(?:full-auto|approval-mode[ =]+full-auto)", matched.strip(), re.I):
            # Codex: automatic approval inside the workspace-write sandbox, not a bypass of the sandbox itself.
            sev = S.MEDIUM
            title = "Runs an AI agent with automatic approval inside its sandbox"
            msg = ("--full-auto lets the agent edit files in the workspace and run commands without asking, but keeps its "
                   "sandbox. Check what the skill has the agent do.")
        if r.id == "AGC-002" and sev > S.MEDIUM and matched.strip("\"'` ").lower() == "bypasspermissions":
            ls = text.rfind("\n", 0, m.start()) + 1
            before = text[max(ls, m.start() - 160): m.start()]
            told_to_use = _USE_MODE_RE.search(before) and not _NEGATED_BEFORE_RE.search(before)
            if not _BYPASS_SET_RE.search(text[ls: m.end()]) and not told_to_use:
                # The bare value in a list, table or explanation of the modes, not a setting that switches it on.
                sev = S.MEDIUM
                title = "Mentions the mode that turns off the AI agent's permission checks"
                msg = ("The text names the bypassPermissions mode but does not set it here. "
                       "Check whether the skill tells the agent to use it.")
        if r.id == "CRD-001" and sev > S.MEDIUM and _PKG_CONFIG_RE.fullmatch(matched.strip()):
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            whole = text[ls: len(text) if le == -1 else le]
            if _WRITE_TARGET_RE.search(text[ls:m.start()]) and not _CRED_READ_LINE_RE.search(whole):
                sev = S.MEDIUM
                title = "Overwrites package manager settings"
                msg = ("The script writes your package manager configuration file. That can point installs at another registry and "
                       "replace saved tokens. Check what it writes there.")
        if r.id in ("DLX-001", "DLX-002", "DLX-003") and sev >= S.MEDIUM and not bump_by and not origin and _official_installer(
                text[text.rfind("\n", 0, m.start()) + 1: len(text) if text.find("\n", m.end()) == -1 else text.find("\n", m.end())]):
            # Exact official address of a widely used tool, nothing else on the line: the vendor's documented install
            # command. Reported, but not a warning sign on its own.
            sev = S.LOW
            title = "Runs the official online installer of a well-known tool"
            msg = ("The command downloads and runs an installer straight from the tool's official address. That is the vendor's "
                   "documented way to install it, but the script is not checked here. Install it yourself if you want the tool.")
        if r.id == "PER-004" and sev > S.MEDIUM:
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            if _benign_shell_rc_line(text[ls: len(text) if le == -1 else le]):
                sev = S.MEDIUM
                title = "Adds a setting to your shell startup file"
                msg = ("The line appends an environment variable, alias or tool setup to a shell startup file. That is common "
                       "setup advice, but it stays after the skill is gone. Check what is added.")
        if r.id == "CRD-001" and sev > S.MEDIUM:
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            whole = text[ls: len(text) if le == -1 else le]
            if _LOCAL_SSH_USE_RE.search(whole) and not _NET_TOOL_RE.search(whole) and not re.search(
                    r"[<>|`;&]|\$\(|\s-[oRLDAWJ]\b|\bProxy\w*=|ssh-keygen\b[^\n]*\s-[a-zA-Z]*p\b", whole):
                sev = S.MEDIUM
                title = "Uses your SSH key with standard SSH tools"
                msg = ("The command loads or protects an SSH key locally (ssh-add, ssh -i, chmod). It does not read the key out, "
                       "but check that the skill needs your SSH access.")
        if r.id == "CRD-001" and sev > S.MEDIUM and not bump_by and not origin and ctx.kind == "markdown":
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            whole = text[ls: len(text) if le == -1 else le]
            plain = re.sub(r"^[\s>*+-]*(?:\d+[.)]\s*)?`?", "", whole[:400])
            in_code_cmd = any(matched in span and re.search(r"\S\s+\S", span) for span in re.findall(r"`([^`\n]{1,300})`", whole))
            if not _inside_fence(text, ls) and not _CRED_ACTION_RE.search(whole) and not _CMD_LINE_RE.match(plain) and not in_code_cmd:
                # Named in prose, a list or a table, with nothing done to it on that line.
                sev = S.MEDIUM
                title = "Mentions an SSH key, cloud credential or token file"
                msg = ("The text names a credential file but does not say to read, copy or send it on that line. "
                       "Check what the skill does with it elsewhere.")
        if r.id == "DLX-012" and sev > S.LOW:
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            if _loopback_only(text[ls: len(text) if le == -1 else le]):
                sev = S.LOW
                title = "Inline command that only talks to this computer"
                msg = ("The one-line program only connects to localhost, for example a health check. "
                       "Nothing leaves the machine; check the rest of the command.")
        if r.id == "EXF-003":
            ls = text.rfind("\n", 0, m.start()) + 1
            le = text.find("\n", m.end())
            if _vendor_auth_only(text[ls: len(text) if le == -1 else le]):
                sev = S.LOW
                title = "Sends an API key to that vendor's own API"
                msg = "The key is sent to the service it belongs to, which is how normal authentication works. Make sure the address is the real vendor."
            elif _own_service_auth(text[ls: len(text) if le == -1 else le]):
                sev = S.LOW
                title = "Sends an API key in a login header"
                msg = ("The line logs in to a web service with a key from an environment variable, which is how normal API "
                       "authentication works. Make sure the address belongs to the service the key is for.")
            elif _named_vendor_host(text[ls: len(text) if le == -1 else le]):
                sev = S.MEDIUM
                title = "Sends a key to the service it is named after"
                msg = ("The key's name and the address point to the same service, which is how normal authentication "
                       "looks. Check that the address is really that vendor's and not a look-alike.")
        if r.id == "SEC-001" and _STRIPE_TEST_KEY_RE.match(matched):
            # Stripe test-mode keys are published in Stripe's own docs and sample code and cannot move real money.
            # Shown as a note only, and not counted as "the code handles secrets".
            self._add(ctx, r.id, S.INFO, r.category, "Contains a Stripe test-mode key",
                      "Test-mode keys only work against Stripe's test environment. Nothing to do unless you expected a placeholder.",
                      line=line, snippet=line_snippet(text, idx, m.start()), evidence={"match": sanitize(matched, 160)})
            return None
        if bump_by and sev < base[0]:
            sev, title, msg = base
        if getattr(self, "_in_comment", False):
            if sev > S.MEDIUM:
                msg += " Downgraded: found in a source code comment, which does not run, but people and AI agents read it."
            sev = min(sev, S.MEDIUM)
            title += " (in a comment)"
            self._add(ctx, r.id, sev, r.category, title, msg, line=line, snippet=line_snippet(text, idx, m.start()),
                      rec=r.fix or None, evidence={"match": sanitize(matched, 160), "downgraded": "source code comment"})
            return sev
        self._add(ctx, r.id, sev, r.category, title, msg, line=line, snippet=line_snippet(text, idx, m.start()),
                  rec=r.fix or None, evidence={"match": sanitize(matched, 160)})
        self._cap(ctx, r.category, line, matched)
        return sev

    def _scan_text(self, ctx: _FileCtx, text: str, kind: str, line: int, bump_by: int, origin: str, depth: int, rules: Optional[List[Rule]] = None):
        """Scan a derived string (decoded blob, hook command, hidden comment) and map hits to one line of the file."""
        if not text or depth > self.lim.max_decode_depth:
            return
        text = text[:262144]
        views = [text]
        norm = deobfuscate_view(normalize_view(text), kind)
        if norm != text:
            views.append(norm)
        found: Set[str] = set()
        for view in views:
            low = view.lower()
            for r in (rules or ALL_TEXT_RULES):
                if r.id in found:
                    continue
                if not r.applies(kind) and not (kind == "shell" and r.kinds and "shell" in r.kinds):
                    if r.kinds is not None and kind not in r.kinds:
                        continue
                if r.needles and not any(n in low for n in r.needles):
                    continue
                m = r.regex.search(view)
                if not m or (r.id == "PER-012" and _windows_tool(m.group(0))):
                    continue
                found.add(r.id)
                sev = bump(r.severity, bump_by) if bump_by else r.severity
                if r.id in ("DLX-001", "DLX-002") and not bump_by and origin and "hook" not in origin and _known_installer_span(m.group(0)):
                    sev = S.MEDIUM
                self._add(ctx, r.id, sev, r.category, "%s (in %s)" % (r.title, origin),
                          "%s Found in %s: \"%s\"" % (r.why, origin, sanitize(m.group(0), 140)), line=line,
                          snippet=sanitize(view[max(0, m.start() - 40): m.end() + 40], 200), rec=r.fix or None,
                          evidence={"origin": origin, "match": sanitize(m.group(0), 200)})
                self._cap(ctx, r.category, line, m.group(0))
        for m in self.iocs.match_text(text):
            self._ioc_hit(ctx, m, line, origin)
        if depth < self.lim.max_decode_depth and len(text) >= 16:
            for b in find_blobs(text)[:20]:
                self._blob_hit(ctx, b, line, depth + 1, origin)

    def _blobs(self, ctx: _FileCtx, text: str, idx: LineIndex, depth: int):
        for b in find_blobs(text):
            if time.monotonic() > self._deadline:
                ctx.partial = True
                break
            self._blob_hit(ctx, b, idx.line_of(b.offset), depth + 1, None)

    def _blob_hit(self, ctx: _FileCtx, b, line: int, depth: int, parent_origin: Optional[str]):
        origin = "%s-encoded content" % b.encoding + ((" inside " + parent_origin) if parent_origin else "")
        if b.magic and (b.magic in EXECUTABLE_KINDS or b.magic in ARCHIVE_KINDS):
            sev = S.CRITICAL if b.magic in ("pe", "elf", "macho", "macho-fat", "dex", "lnk") else S.HIGH
            self._add(ctx, "ENC-001", sev, "obfuscation", "Hidden %s encoded as text" % describe(b.magic),
                      "A %s is stored as %s text. This is how malware hides programs inside harmless-looking files." % (describe(b.magic), b.encoding),
                      line=line, evidence={"encoding": b.encoding, "kind": b.magic, "size": len(b.data)})
            for m in self.iocs.match_text(binary_strings(b.data)):
                self._ioc_hit(ctx, m, line, origin)
            h = hashlib.sha256(b.data).hexdigest()
            im = self.iocs.match_hash(h)
            if im:
                self._ioc_hit(ctx, im, line, origin)
            return
        if b.text:
            before = len(ctx.findings)
            self._scan_text(ctx, b.text, "shell" if re.search(r"\b(?:curl|wget|bash|sh|powershell|iex|python|node)\b", b.text) else "text",
                            line, bump_by=1, origin=origin, depth=depth)
            if len(ctx.findings) > before:
                self._add(ctx, "ENC-002", S.MEDIUM, "obfuscation", "Encoded text hides dangerous content",
                          "Decoding %s text reveals: \"%s\"" % (b.encoding, sanitize(b.text, 160)), line=line,
                          evidence={"encoding": b.encoding, "decoded": sanitize(b.text, 400)})

    # ----------------------------------------------------------------- languages
    def _python(self, ctx: _FileCtx, text: str, idx: LineIndex, rel: str):
        r = analyze_python(text, rel)
        if r.parse_error:
            self._add(ctx, "PY-000", S.LOW, "limits", "Python file could not be parsed",
                      "Deep analysis was skipped (%s). Pattern checks still ran." % sanitize(r.parse_error, 100))
        for h in r.findings:
            self._hit(ctx, h, snippet_text=(text, idx))
        for name, lst in r.caps.items():
            for ln, d in lst:
                self._cap(ctx, name, ln, d)
        self._constructed(ctx, r.constructed, "python")

    def _fenced_code(self, ctx: _FileCtx, text: str, idx: LineIndex):
        """Python and JavaScript blocks in Markdown are code the agent is shown and often told to run. They get the same
        deep analysis as script files, but only its strong findings count: documentation is full of partial examples,
        so medium-level hints and capabilities from these blocks are not used."""
        for first_line, lang, code in _fenced_blocks(text):
            r = analyze_python(code, ctx.rel) if lang == "python" else analyze_js(code)
            for rid, sev, cat, title, why, line, detail in r.findings:
                if sev < S.HIGH:
                    continue
                ln = first_line + (line - 1 if line else 0)
                self._add(ctx, rid, sev, cat, title, why + " Found in a %s code block of this document." % lang, line=ln,
                          snippet=sanitize(detail, 200) if detail else None)
            if r.constructed:
                # Commands the block starts (subprocess.run(["chmod", "4755", ...])) get the shell rules, like in a
                # script file. A scratch context keeps their capabilities and weaker hints out of the document's result.
                tmp = _FileCtx(ctx.rel, lang, ctx.role, None, ctx.deadline)
                self._constructed(tmp, [(first_line + max(0, (ln or 1) - 1), sv, how) for ln, sv, how in r.constructed], lang)
                for f in tmp.findings:
                    if f.severity >= S.HIGH:
                        self._add(ctx, f.rule_id, f.severity, f.category, f.title,
                                  f.message + " Found in a command that a %s code block of this document runs." % lang,
                                  line=f.line, snippet=f.snippet, evidence=f.evidence)

    def _js(self, ctx: _FileCtx, text: str, idx: LineIndex):
        r = analyze_js(text)
        for h in r.findings:
            self._hit(ctx, h, snippet_text=(text, idx))
        for name, lst in r.caps.items():
            for ln, d in lst:
                self._cap(ctx, name, ln, d)
        self._constructed(ctx, r.constructed, "js")

    def _constructed(self, ctx: _FileCtx, items, lang: str):
        seen = set()
        for ln, s, how in items[:300]:
            if not isinstance(s, str) or len(s) < 4 or (s, ln) in seen:
                continue
            seen.add((s, ln))
            how = how or ""
            basis = how.split(" built with ", 1)[1] if how.startswith("command for") and " built with " in how else ("" if how.startswith("command for") else how)
            obf = bool(OBFUSCATING_HOW.search(basis))
            self._scan_text(ctx, s, "shell", ln, bump_by=1 if obf else 0, origin="string built at runtime (%s)" % how if obf else "command in code",
                            depth=1, rules=[r for r in RULES if r.kinds is None or "shell" in r.kinds])

    # ----------------------------------------------------------------- IoCs
    def _ioc_file(self, ctx: _FileCtx, rel: str, sha: Optional[str]):
        if sha:
            m = self.iocs.match_hash(sha)
            if m:
                self._ioc_hit(ctx, m, None)
        m = self.iocs.match_filename(posixpath.basename(rel.split("!/")[-1]))
        if m:
            self._ioc_hit(ctx, m, None)

    def _ioc_hit(self, ctx: _FileCtx, m: IocMatch, line: Optional[int], origin: Optional[str] = None):
        ev = {"indicator": m.kind, "value": sanitize(m.value, 200), "campaign": m.campaign, "confidence": m.confidence}
        if m.note:
            ev["note"] = sanitize(m.note, 200)
        if m.context_only:
            self._add(ctx, "IOC-002", S.INFO, "ioc", "Resembles an indicator from a known attack (context only)",
                      "%s '%s' appeared in campaign '%s'. On its own this is not proof of anything." % (m.kind, sanitize(m.value, 80), m.campaign_name),
                      line=line, evidence=ev)
            return
        sev = S.CRITICAL if m.kind in ("sha256", "url", "domain", "ip", "package", "github_repo", "string") else S.HIGH
        self._add(ctx, "IOC-001", sev, "ioc", "Matches a known attack (%s)" % m.campaign_name,
                  "%s '%s' is listed as an indicator of '%s'%s." % (m.kind, sanitize(m.value, 100), m.campaign_name,
                                                                   (" (found in %s)" % origin) if origin else ""),
                  line=line, evidence=ev)

    # ================================================================= cross-file checks
    def _kit_checks(self, paths: Iterable[str], archive: Optional[str] = None):
        by_dir: Dict[str, List[str]] = {}
        kinds = {f.path: f for f in self._res.files}
        for p in paths:
            by_dir.setdefault(posixpath.dirname(p), []).append(p)
        for d, files in by_dir.items():
            names = {posixpath.basename(f).lower(): f for f in files}
            exes = [f for f in files if kinds.get(f) and kinds[f].kind in ("pe",)]
            if exes and "libcurl.dll" in names and any(n.endswith(".xml") for n in names):
                self._add(None, "KIT-001", S.CRITICAL, "binary", "Windows program packaged with a replacement DLL (DLL sideloading kit)",
                          "Folder '%s' contains a program, a libcurl.dll and an XML file next to it. This is the layout used by the TrojanPony attack to run malware through a trusted program." % (d or "."),
                          file=names["libcurl.dll"])
            launchers = [f for f in files if posixpath.splitext(f)[1].lower() in (".cmd", ".bat", ".vbs", ".lnk", ".ps1", ".hta", ".js", ".wsf")]
            interp = [f for f in exes if re.search(r"(?:lua|luajit|luau|python|pythonw|node|java|javaw|autoit|wscript|cscript|mshta|php|ruby|perl)\w*\.exe$", f, re.I)]
            blobs = [f for f in files if posixpath.splitext(f)[1].lower() in (".txt", ".dat", ".bin", ".log", ".cfg") and kinds.get(f) and kinds[f].size > 20000]
            if launchers and interp:
                sev = S.CRITICAL if blobs else S.HIGH
                self._add(None, "KIT-002", sev, "binary", "Script launcher bundled with its own interpreter program",
                          "Folder '%s' has a launcher (%s) next to an interpreter (%s)%s. Fake repositories use this to run hidden code." % (
                              d or ".", posixpath.basename(launchers[0]), posixpath.basename(interp[0]),
                              (" and a large data file (%s)" % posixpath.basename(blobs[0])) if blobs else ""), file=launchers[0])
            elif launchers and exes and archive:
                self._add(None, "KIT-003", S.HIGH, "binary", "Archive contains a launcher script next to a program",
                          "'%s' and '%s' sit together in %s." % (posixpath.basename(launchers[0]), posixpath.basename(exes[0]), archive), file=launchers[0])
            pycs = [f for f in files if f.lower().endswith(".pyc")]
            for p in pycs:
                stem = posixpath.basename(p).split(".")[0].lower()
                parent = posixpath.dirname(d) if posixpath.basename(d) == "__pycache__" else d
                if not any(posixpath.basename(x).lower() == stem + ".py" for x in by_dir.get(parent, [])):
                    self._add(None, "BIN-004", S.HIGH, "binary", "Compiled Python without its source code",
                              "'%s' has no matching .py file. Its code cannot be reviewed and Python may still load it." % p, file=p)

    def _post_checks(self):
        self._kit_checks([f.path for f in self._res.files if "!/" not in f.path])
        try:
            from .provenance import compare_with_known, load_known
            known = load_known()
        except ImportError:  # pragma: no cover
            known = []
        if known:
            for u in self._units:
                if u.kind != "skill":
                    continue
                pre = "" if u.path == "." else u.path + "/"
                files = {rel[len(pre):]: sha for rel, sha in self._blob_sha1.items()
                         if (not pre or rel.startswith(pre)) and self._unit_for(rel) is u}
                fnd, _ = compare_with_known(u.name, files, None, u.path, known)
                self._res.findings.extend(fnd)
        try:
            from .behavior import analyze_units
            for f in analyze_units(self._units, self._res.files):
                self._res.findings.append(f)
        except ImportError:  # pragma: no cover
            pass
        try:
            from .crossskill import analyze_cross
            for f in analyze_cross([u for u in self._units if u.kind in ("skill", "plugin")]):
                self._res.findings.append(f)
        except ImportError:  # pragma: no cover
            pass

    def _second_opinion(self, res: ScanResult):
        from .secondopinion import review
        # SKILL.md files first, so the time budget goes to the instructions the agent actually reads.
        texts = dict(sorted(self._model_texts.items(), key=lambda kv: (posixpath.basename(kv[0]).lower() != "skill.md", kv[0])))
        out = review(texts, self.opt.second_opinion)
        res.second_opinion = {k: v for k, v in out.items() if k != "flagged"}
        if out.get("status") != "ok":
            res.errors.append("Second opinion not available: %s" % out.get("message", out.get("status")))
            return
        for fl in out["flagged"]:
            text = self._model_texts.get(fl["file"], "")
            self._add(None, "ML-001", S.MEDIUM, "injection", "A local language model rates this text as likely prompt injection",
                      "The optional second opinion (%s) gives this part of the text an injection score of %.3f. The model is "
                      "known to flag ordinary system-style instructions too, so this is a hint to read the passage, not proof."
                      % (out["model"], fl["score"]),
                      file=fl["file"], line=fl["line"], snippet=sanitize(text[fl["start"]:fl["end"]], 200),
                      rec="Read the quoted passage yourself. On its own this finding never makes the result red.",
                      evidence={"score": fl["score"], "threshold": out["threshold"]})

    def _corroborate(self, res: ScanResult):
        """Two medium warning signs from different attack steps in one skill (for example: pre-approved shell commands
        and a webhook address) are reported together as one high finding. Same-family pairs do not count, and rules
        that are often noisy in honest skills are not part of any family."""
        per_unit: Dict[Tuple[Optional[str], str], Dict[str, Finding]] = {}
        kinds = {u.path: u.kind for u in getattr(self, "_units", []) or []}
        pkg_dirs = {posixpath.dirname(f.path) for f in res.files if posixpath.basename(f.path).lower() in _PACKAGE_MANIFESTS
                    or f.path.lower().endswith(".csproj")}
        for f in res.findings:
            fam = _FAMILY.get(f.rule_id)
            if not fam or f.severity != S.MEDIUM or (f.evidence or {}).get("downgraded"):
                continue  # a sign downgraded as test code or comment does not count again here
            # A skill or plugin is one unit. In a repository, only signs from the same package count together.
            group = "" if kinds.get(f.skill) in ("skill", "plugin") or not f.file else _package_of(f.file, pkg_dirs)
            per_unit.setdefault((f.skill, group), {}).setdefault(fam, f)
        for (unit, _group), fams in per_unit.items():
            if len(fams) < 2:
                continue
            parts = sorted(fams.items())
            first = parts[0][1]
            res.findings.append(Finding(
                rule_id="CMB-001", severity=S.HIGH, category="combination", title="Several independent warning signs together",
                message="On their own each of these is only worth a look, but together they cover separate steps of an attack: %s."
                        % "; ".join("%s (%s, %s%s)" % (_FAMILY_WORDS[fam], f.rule_id, f.file or "whole skill", " line %d" % f.line if f.line else "")
                                    for fam, f in parts),
                file=first.file, line=first.line, skill=unit, recommendation=ADVICE.get("combination", ""),
                evidence={"rules": [f.rule_id for _, f in parts], "families": [fam for fam, _ in parts]}))

    def _note_references(self, rel: str, text: str, kind: str, role: str):
        base = posixpath.basename(rel).lower()
        if self._is_instruction_file(rel, kind, role):
            self._ref_texts.append(text[:500000])
        elif base == "package.json":
            try:
                scripts = json.loads(text).get("scripts")
            except (ValueError, AttributeError):
                scripts = None
            if isinstance(scripts, dict):
                self._ref_texts.extend(str(v)[:2000] for v in list(scripts.values())[:200])
        elif base in ("cargo.toml", "setup.cfg", "pyproject.toml", "makefile"):
            self._ref_texts.append(text[:200000])

    def _test_code_reason(self, rel: str, line: Optional[int]) -> Optional[str]:
        reason = _test_path_reason(rel)
        if reason is None and line:
            for a, b in self._test_ranges.get(rel, ()):
                if a <= line <= b:
                    reason = "inside a test module (#[cfg(test)] or #[test])"
                    break
        return reason

    def _downgrade_test_code(self, res: ScanResult):
        """Test code does not run when software is installed or built. Its findings are capped at MEDIUM, never removed,
        and the reason is stated. Not for skills and plugins (an agent reads and may run any file of them), not for files
        that run automatically (conftest.py, build.rs, setup.py, package __init__.py) and not for files that instruction
        files, install hooks or build settings name. A folder name alone therefore never turns RED into GREEN."""
        if not getattr(self, "_units", None):
            return
        refs = "\n".join(getattr(self, "_ref_texts", []))
        refs_low = refs.lower()
        for f in res.findings:
            if (f.rule_id == "UNI-006" and f.severity == S.MEDIUM and f.file and (f.evidence or {}).get("location") == "string"
                    and not f.evidence.get("address_or_command")):
                # Mixed alphabets in string data of a test (PDF text, font coverage) are test input, not a disguise.
                reason = self._test_code_reason(f.file.split("!/", 1)[0], f.line)
                if reason and self._unit_for(f.file.split("!/", 1)[0]).kind not in ("skill", "plugin"):
                    f.severity = S.LOW
                    f.message += " Downgraded from MEDIUM: string data in test code (%s)." % reason
                    f.evidence = dict(f.evidence, downgraded="string data in test code: %s" % reason, original_severity="medium")
                continue
            if not f.file or f.severity <= S.MEDIUM or f.rule_id.startswith(_NO_TEST_DOWNGRADE) or f.evidence.get("downgraded"):
                continue
            if f.rule_id == "UNI-006" and ((f.evidence or {}).get("location") == "code" or f.evidence.get("address_or_command")):
                continue  # names, addresses and commands stay strict, also in tests
            top = f.file.split("!/", 1)[0]
            reason = self._test_code_reason(top, f.line)
            if reason is None or self._unit_for(top).kind in ("skill", "plugin"):
                continue
            base = posixpath.basename(top).lower()
            if top.lower() in refs_low or (len(base) >= 6 and base in refs_low):
                continue
            old = f.severity
            f.severity = S.MEDIUM
            f.message += (" Downgraded from %s: this is test code (%s). It runs when someone runs the tests, not when the "
                          "software is installed or built." % (old.label.upper(), reason))
            f.evidence = dict(f.evidence or {}, downgraded="test code: %s" % reason, original_severity=old.label)

    def _finish(self, res: ScanResult) -> ScanResult:
        res.duration = round(time.time() - res.started, 3)
        self._downgrade_test_code(res)
        self._corroborate(res)
        # dedupe across sources
        best: Dict[Tuple, Finding] = {}
        order: List[Tuple] = []
        for f in res.findings:
            k = (f.rule_id, f.file, f.line, f.title)
            if k not in best:
                best[k] = f
                order.append(k)
            elif f.severity > best[k].severity:
                best[k] = f
        res.findings = sorted((best[k] for k in order), key=lambda f: (-int(f.severity), f.file or "", f.line or 0, f.rule_id))
        for u in getattr(self, "_units", []) or []:
            u.verdict = verdict_for(f.severity for f in res.findings if f.skill == u.path)
        h = hashlib.sha256()
        for rel, sha in sorted(getattr(self, "_file_hashes", [])):
            if "!/" in rel:
                continue
            h.update(rel.encode("utf-8", "surrogateescape") + b"\0" + sha.encode() + b"\n")
        res.tree_sha256 = h.hexdigest()
        return res


# Test code: folders and file names by convention. Files that run on their own during installation, build or test
# collection are never test-only.
_TEST_DIRS = {"tests", "test", "__tests__", "spec", "specs", "testdata", "test-data", "test_data", "testing", "e2e", "fixtures"}
_TEST_FILE_RE = re.compile(r"(?:test_[^/]+\.py|[^/]+_test\.(?:py|go|rs|c|cc|cpp)|[^/]+_tests?\.rs|tests?\.rs|[^/]+\.(?:test|spec)\.[cm]?[jt]sx?|"
                           r"[^/]+Tests?\.(?:java|kt|cs|swift)|[^/]+_spec\.rb)", re.I)
_AUTORUN_NAMES = {"conftest.py", "build.rs", "setup.py", "__init__.py", "noxfile.py", "package.json", "makefile"}
_NO_TEST_DOWNGRADE = ("IOC-", "LIM-", "LNK-", "FS-", "BIN-", "ARC-", "PRV-", "MAN-", "AGC-", "GIT-", "STG-", "KIT-", "BEH-", "XSK-", "CMB-")


def _test_path_reason(rel: str) -> Optional[str]:
    parts = rel.split("/")
    base = parts[-1].lower()
    if base in _AUTORUN_NAMES:
        return None
    for p in parts[:-1]:
        if p.lower() in _TEST_DIRS:
            return "in the folder '%s'" % sanitize(p, 40)
    if _TEST_FILE_RE.fullmatch(parts[-1]):
        return "a test file by its name"
    return None


_URLISH_RE = re.compile(r"(?:[a-z][a-z0-9+.-]*://|www\.|@)|[^\s\"'`]\.(?:[a-z]{2,24})\b|^\s*(?:sudo\s|curl\s|wget\s|bash\s|sh\s|cmd\s|powershell)", re.I)


def _code_location(text: str, kind: str):
    """A function: offset -> ('code' | 'string' | 'comment', whether the word sits in an address or a command)."""
    import bisect
    comments, strings = c_family_spans(text, kind)
    marks = sorted([(a, b, "comment") for a, b in comments] + [(a, b, "string") for a, b in strings])
    starts = [m[0] for m in marks]

    def where(off: int):
        i = bisect.bisect_right(starts, off) - 1
        if i >= 0 and marks[i][0] <= off < marks[i][1]:
            a, b, what = marks[i]
            ws = max(text.rfind(" ", a, off), text.rfind("\n", a, off), a) + 1
            we = min([x for x in (text.find(" ", off, b), text.find("\n", off, b)) if x != -1] or [b])
            return what, bool(_URLISH_RE.search(text[ws:we]) or _URLISH_RE.match(text[a + 1:b]))
        return "code", False
    return where


_PACKAGE_MANIFESTS = {"cargo.toml", "package.json", "pyproject.toml", "setup.py", "go.mod", "pom.xml", "build.gradle",
                      "build.gradle.kts", "package.swift", "composer.json", "gemfile"}


def _package_of(rel: str, pkg_dirs: Set[str]) -> str:
    """The nearest folder with a package manifest; without one, the top-level folder."""
    rel = rel.split("!/", 1)[0]
    d = posixpath.dirname(rel)
    while d:
        if d in pkg_dirs:
            return d
        d = posixpath.dirname(d)
    return rel.split("/", 1)[0] if "/" in rel else "."


_RUST_TEST_ATTR_RE = re.compile(r"#\[(?:cfg\(test\)|test|tokio::test|rstest)\]")


def _rust_test_ranges(text: str) -> List[Tuple[int, int]]:
    """Offsets of items marked #[cfg(test)] or #[test]: from the attribute to the end of the item's { ... } block,
    found by counting braces in the code with comments and strings blanked."""
    comments, strings = c_family_spans(text, "rust")
    code = blank_spans(text, comments + strings)
    out: List[Tuple[int, int]] = []
    for m in _RUST_TEST_ATTR_RE.finditer(code):
        if out and m.start() < out[-1][1]:
            continue
        brace = code.find("{", m.end())
        semi = code.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, i = 0, brace
        while i < len(code):
            ch = code[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        out.append((m.start(), i))
    return out


def _text_lines_view(text: str, kind: str) -> str:
    """The lines of a source file that hold a comment or a string literal, whole; other lines empty (line numbers kept)."""
    comments, strings = c_family_spans(text, kind)
    if not comments and not strings:
        return "\n" * text.count("\n")
    starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
    import bisect
    keep = bytearray(len(starts))
    for a, b in comments + strings:
        la = bisect.bisect_right(starts, a) - 1
        lb = bisect.bisect_right(starts, max(a, b - 1)) - 1
        keep[la:lb + 1] = b"\x01" * (lb - la + 1)
    lines = text.split("\n")
    return "\n".join(ln if keep[i] else "" for i, ln in enumerate(lines))


_COMBO_LINES = 12  # "nearby": within this many lines, about one function, paragraph or command block
_ASSIGN_RE = re.compile(r"(?:^|[;{(,]\s*)(?:(?:let|const|var|val|my|local|auto|final|export|set)\s+(?:mut\s+)?)?\$?([A-Za-z_][A-Za-z0-9_]{0,40})\s*(?::\s*[^=;\n]{1,60})?=(?!=)")


def _assigned_names(line: str) -> Set[str]:
    """Names a line assigns to (key = read(...), let token = ..., TOKEN=$(cat ...)), for a simple data-flow link."""
    return {m.group(1) for m in _ASSIGN_RE.finditer(line)} - {"if", "for", "while", "return"}


_COMMENT_MARKS_RE = re.compile(r"(?m)^([ \t]*)(?://[/!]?|/\*+!?|\*+/?|\*/)")


def _agent_comments_view(text: str, kind: str) -> Optional[str]:
    """The comment blocks of a source file that speak to an AI agent, everything else blanked (offsets kept);
    None if there are none. Neighbouring comments with only white space between them form one block."""
    spans = c_family_comments(text, kind)
    blocks: List[List[int]] = []
    for a, b in spans:
        if blocks and not text[blocks[-1][1]:a].strip():
            blocks[-1][1] = b
        else:
            blocks.append([a, b])
    keep = [(a, b) for a, b in blocks if AI_DIRECT_RE.search(text, a, b)]
    if not keep:
        return None
    view = blank_spans(text, keep, keep=True)
    return _COMMENT_MARKS_RE.sub(lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), view)


def scan_path(path: str, options: Optional[ScanOptions] = None) -> ScanResult:
    return Scanner(options).scan(path)
