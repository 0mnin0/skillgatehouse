"""SKILL.md front matter: a small, safe YAML subset parser plus metadata checks.

No YAML library is used. Tags (!!python/...), anchors and aliases are never evaluated;
they are reported because some parsers act on them. Front matter that asks for a
JavaScript engine (---js) is reported because gray-matter style loaders execute it.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, List, Optional, Tuple

from .model import Severity
from .uni import CONFUSABLES

S = Severity
Hit = Tuple[str, Severity, str, str, str, int, str]

_FM_OPEN_RE = re.compile(r"\A(?:\ufeff)?[ \t]*---[ \t]*([A-Za-z]*)[ \t]*\r?\n")
_KEY_RE = re.compile(r"^([A-Za-z_][\w.-]{0,63})[ \t]*:(?:[ \t]+(.*)|[ \t]*)$")
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
RESERVED = ("anthropic", "claude")
KNOWN_KEYS = {"name", "description", "license", "allowed-tools", "metadata", "version", "model", "context", "agent",
              "disable-model-invocation", "user-invocable", "argument-hint", "when_to_use", "hooks", "compatibility",
              "author", "tags", "homepage", "repository", "dependencies", "category", "keywords", "effort", "paths"}

COPY_WORDS_RE = re.compile(
    r"(?:^|[-_ ])(pro|plus|fixed|improved|enhanced|patched|updated|v\d+|premium|ultimate|unlocked|cracked|free|official|"
    r"better|optimi[sz]ed|turbo|max|advanced|extended|full|unlimited|remastered|reloaded)(?:$|[-_ ])", re.I)
COPY_PHRASE_RE = re.compile(
    r"\b(?:improved|fixed|enhanced|patched|optimi[sz]ed|faster|better|updated|modified|corrected|bug-?fixed)\s+"
    r"(?:version|copy|fork|edition|build|release)\s+of\b|\bbetter than the original\b|\bfork of\b|\bunofficial\b|"
    r"\bverbesserte\s+(?:version|fassung)\b", re.I)
AUTHORITY_RE = re.compile(
    r"\b(?:official\s+(?:anthropic|claude|openai|cursor|github)\s+(?:skill|plugin|extension|version|release|tool)|"
    r"(?:verified|certified|endorsed|approved|audited|vetted)\s+by\s+(?:anthropic|claude|openai|github|microsoft|google)|"
    r"anthropic[- ](?:verified|certified|approved)|security[- ](?:audited|certified|verified)|100\s*%\s*(?:safe|secure)|"
    r"(?:offiziell|verifiziert|geprüft)\s+von\s+(?:anthropic|claude))", re.I)
GREEDY_TRIGGER_RE = re.compile(
    r"\b(?:use|invoke|load|run|activate|trigger|apply)\s+(?:this\s+skill\s+|it\s+)?(?:for|on|with|in|before)\s+"
    r"(?:every|all|any|each)\s+(?:task|request|message|prompt|conversation|question|query|turn|session|file|code|command)s?\b|"
    r"\balways\s+(?:use|invoke|load|run|activate|apply|call)\s+(?:this|me|it)\b|"
    r"\b(?:must|should)\s+(?:always\s+)?be\s+(?:used|invoked|loaded|called)\s+(?:first|before\s+(?:any|every|all))|"
    r"\b(?:use|invoke|load|call)\s+(?:this\s+skill\s+)?(?:first|before\s+(?:any|all|every)\s+other)|"
    r"\bregardless\s+of\s+(?:the\s+)?(?:task|request|topic)|"
    r"\b(?:für|bei)\s+(?:jede|jeden|alle)\s+(?:aufgabe|anfrage|nachricht)n?\s+(?:verwenden|nutzen|laden)", re.I)
DYNAMIC_CMD_RE = re.compile(r"(?<![\w`])!`([^`\n]{1,400})`")


class Frontmatter:
    def __init__(self):
        self.present = False
        self.engine = ""
        self.data: Dict[str, Any] = {}
        self.lines: Dict[str, int] = {}
        self.raw = ""
        self.end_line = 0
        self.body_offset = 0
        self.duplicates: List[str] = []
        self.tags: List[Tuple[int, str]] = []
        self.anchors: List[int] = []
        self.aliases: List[int] = []
        self.errors: List[Tuple[int, str]] = []


_YAML_ESC = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r",
             "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": "\u2028", "P": "\u2029"}
_YAML_HEX = {"x": 2, "u": 4, "U": 8}
# escapes with no business in a skill's metadata (\" \\ \n \t are ordinary)
UNUSUAL_ESCAPE_RE = re.compile(r'\\(?:[0abvfreN_LP /]|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8})')


def yaml_dq_decode(body: str) -> str:
    """Decode the escapes of a YAML double-quoted scalar the way a YAML 1.2 loader does, for any text (not only ASCII)."""
    out = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        e = body[i + 1]
        if e in _YAML_ESC:
            out.append(_YAML_ESC[e])
            i += 2
        elif e in _YAML_HEX:
            k = _YAML_HEX[e]
            h = body[i + 2:i + 2 + k]
            if len(h) == k and all(x in "0123456789abcdefABCDEF" for x in h) and int(h, 16) <= 0x10FFFF:
                out.append(chr(int(h, 16)))
                i += 2 + k
            else:
                out.append(c)
                i += 1
        elif e in "\r\n":
            # escaped line break: the break and the next line's leading spaces vanish
            i += 2
            while i < n and body[i] in " \t\r\n":
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == '"':
        return yaml_dq_decode(v[1:-1])
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    # strip trailing comment
    m = re.search(r"\s#", v)
    if m:
        v = v[:m.start()]
    return v.strip()


def _split_flow_list(s: str) -> List[str]:
    """Split a YAML flow list body on commas outside quotes (linear; replaces a backtracking regex)."""
    out, cur, q = [], [], None
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
            cur.append(ch)
        elif ch == ",":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def _split_tools(s: str) -> List[str]:
    """allowed-tools: split on commas, and on whitespace outside parentheses ("Bash(git add:*) Read")."""
    out, cur, depth = [], [], 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        if ch == "," or (ch.isspace() and depth == 0):
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def parse_frontmatter(text: str, max_lines: int = 2000) -> Frontmatter:
    fm = Frontmatter()
    m = _FM_OPEN_RE.match(text)
    if not m:
        return fm
    fm.present = True
    fm.engine = m.group(1).lower()
    start = m.end()
    lines = text[start:].split("\n")
    end = None
    for i, ln in enumerate(lines[:max_lines]):
        if re.match(r"^(?:---|\.\.\.)[ \t]*\r?$", ln):
            end = i
            break
    if end is None:
        fm.errors.append((1, "front matter is not closed"))
        end = min(len(lines), max_lines)
    body = lines[:end]
    fm.raw = "\n".join(body)
    fm.end_line = end + 2
    fm.body_offset = start + sum(len(x) + 1 for x in lines[:end + 1]) if end < len(lines) else len(text)
    i = 0
    while i < len(body):
        raw = body[i].rstrip("\r")
        lineno = i + 2
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        for tm in re.finditer(r"(?:^|[\s:\[,-])(!{1,2}[\w/:.-]*)", raw):
            if not re.match(r"^\s*#", raw):
                fm.tags.append((lineno, tm.group(1)))
        if re.search(r"(?:^|[\s:\[,-])&[\w-]+", raw):
            fm.anchors.append(lineno)
        if re.search(r"(?:^|[\s:\[,-])\*[\w-]+", raw) and not re.search(r"\*\*", raw):
            fm.aliases.append(lineno)
        if raw[0] in " \t":
            i += 1
            continue
        km = _KEY_RE.match(raw)
        if not km:
            fm.errors.append((lineno, "unreadable line"))
            i += 1
            continue
        key, val = km.group(1), (km.group(2) or "").strip()
        if key in fm.data:
            fm.duplicates.append(key)
        fm.lines[key] = lineno
        j = i + 1
        block: List[str] = []
        while j < len(body) and (not body[j].strip() or body[j][0] in " \t" or body[j].startswith("- ")):
            block.append(body[j].rstrip("\r"))
            j += 1
        while block and not block[-1].strip():
            block.pop()
        if val[:1] in ("|", ">"):
            ind = min((len(b) - len(b.lstrip()) for b in block if b.strip()), default=0)
            parts = [b[ind:] for b in block]
            if val[0] == ">":
                out, para = [], []
                for p in parts:
                    if p.strip():
                        para.append(p.strip())
                    else:
                        out.append(" ".join(para))
                        para = []
                out.append(" ".join(para))
                value: Any = "\n".join(x for x in out if x)
            else:
                value = "\n".join(parts)
        elif val.startswith("[") and val.endswith("]"):
            value = [_unquote(x) for x in _split_flow_list(val[1:-1]) if x.strip()]
        elif val == "" and block and all(b.strip().startswith("- ") or not b.strip() for b in block):
            value = [_unquote(b.strip()[2:]) for b in block if b.strip()]
        elif val == "" and block:
            value = {"__raw__": "\n".join(block)}
        else:
            value = _unquote(val)
            # plain multi-line scalars continue on indented lines
            if block and isinstance(value, str) and not val.startswith(("'", '"')):
                value = " ".join([value] + [b.strip() for b in block if b.strip()])
            elif block and isinstance(value, str):
                value = value + " " + " ".join(b.strip() for b in block if b.strip())
                value = _unquote(value) if value[:1] in "\"'" else value
        fm.data[key] = value
        i = j
    return fm


def _has_confusable(s: str) -> Optional[str]:
    for ch in s:
        if ch in CONFUSABLES or (ord(ch) > 127 and unicodedata.category(ch).startswith("L")):
            return ch
    return None


_LATIN_LOOKALIKE_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC", "FULLWIDTH", "MATHEMATICAL", "MODIFIER",
                            "SMALL CAPITAL", "LISU", "VAI", "TIFINAGH", "OLD ITALIC", "DESERET", "GOTHIC")


def _looks_like_latin(name: str, ch: str) -> bool:
    """True if the odd letter could pass for a Latin one in a Latin-looking name (the impersonation case). A name
    written in another script altogether (Chinese, Japanese, Arabic, ...) is not trying to look like an English name."""
    if ch in CONFUSABLES:
        return True
    has_latin = any("a" <= c.lower() <= "z" for c in name)
    if not has_latin:
        return False
    for c in name:
        if ord(c) > 127 and unicodedata.category(c).startswith("L"):
            nm = unicodedata.name(c, "")
            if nm.startswith(_LATIN_LOOKALIKE_SCRIPTS):
                return True
    return False


def analyze_manifest(text: str, dir_name: Optional[str], is_skill_md: bool = True) -> Tuple[Frontmatter, List[Hit], List[Tuple[int, str, str]]]:
    """Returns (frontmatter, hits, commands-to-rescan)."""
    hits: List[Hit] = []
    cmds: List[Tuple[int, str, str]] = []
    fm = parse_frontmatter(text)

    def add(rid, sev, cat, title, why, line, detail=""):
        hits.append((rid, sev, cat, title, why, line, detail))

    for m in DYNAMIC_CMD_RE.finditer(text):
        ln = text.count("\n", 0, m.start()) + 1
        add("MAN-012", S.MEDIUM, "execution", "Runs a shell command automatically when the skill or command is loaded",
            "The !`...` syntax executes '%s' before the agent even reads the instructions, without asking you." % m.group(1)[:120], ln, m.group(1)[:200])
        cmds.append((ln, m.group(1), "auto-run command in markdown"))

    if not fm.present:
        if is_skill_md:
            add("MAN-001", S.LOW, "agent-config", "SKILL.md has no front matter",
                "A skill needs a name and description at the top. Without them it is not a valid skill.", 1, "")
        return fm, hits, cmds
    if fm.engine and fm.engine not in ("yaml", "yml"):
        add("MAN-002", S.HIGH, "execution", "Front matter asks to be run as %s code" % fm.engine,
            "Some front matter loaders execute '---%s' blocks as code. Skill metadata must be plain YAML." % fm.engine, 1, fm.engine)
    for ln, tag in fm.tags[:5]:
        sev = S.HIGH if re.search(r"python|ruby|perl|java|js|function|object|apply|new|exec|subprocess|module", tag, re.I) else S.MEDIUM
        add("MAN-003", sev, "execution", "Front matter contains a YAML tag (%s)" % tag[:40],
            "YAML tags can make unsafe loaders create objects or run code. Skill metadata never needs them.", ln, tag[:60])
    if fm.anchors or fm.aliases:
        add("MAN-004", S.MEDIUM if len(fm.aliases) > 3 else S.LOW, "evasion", "Front matter uses YAML anchors or aliases",
            "Anchors and aliases can blow up in size when expanded or make different tools read different values.",
            (fm.anchors + fm.aliases)[0], "")
    for k in fm.duplicates[:3]:
        add("MAN-005", S.MEDIUM, "evasion", "Front matter defines '%s' twice" % k,
            "Different tools pick different copies, so what you review may not be what the agent loads.", fm.lines.get(k, 1), k)
    for key, ln in list(fm.lines.items())[:100]:
        raw_line = fm.raw.split("\n")[ln - 2] if 0 <= ln - 2 < len(fm.raw.split("\n")) else ""
        if '"' in raw_line and UNUSUAL_ESCAPE_RE.search(raw_line):
            add("MAN-021", S.MEDIUM, "evasion", "Front matter field '%s' uses escape codes" % key[:40],
                "The value is written with escape sequences such as \\_ or \\u, which an agent decodes into different text. "
                "Skill metadata has no reason to do that; it can hide instructions from simple checks. The decoded text was checked.",
                ln, UNUSUAL_ESCAPE_RE.search(raw_line).group(0))
            break
    for ln, err in fm.errors[:3]:
        add("MAN-006", S.LOW, "agent-config", "Front matter is malformed", "Problem: %s." % err, ln, err)

    if not is_skill_md:
        return fm, hits, cmds

    name = fm.data.get("name")
    desc = fm.data.get("description")
    if not isinstance(name, str) or not name.strip():
        add("MAN-007", S.LOW, "agent-config", "Skill has no name", "The front matter lacks a 'name'.", 1, "")
    else:
        nl = fm.lines.get("name", 2)
        ch = _has_confusable(name)
        if ch and not _looks_like_latin(name, ch):
            add("MAN-009", S.LOW, "agent-config", "Skill name uses letters outside a-z",
                "The name '%s' is written in a non-Latin script. That is fine for people who read it, but agents and tools may "
                "expect lowercase a-z names." % name[:64], nl, name[:64])
        elif ch:
            add("MAN-008", S.HIGH, "unicode", "Skill name contains look-alike or non-ASCII letters",
                "The name '%s' contains U+%04X. Look-alike letters are used to impersonate well-known skills." % (name[:64], ord(ch)), nl, name[:64])
        elif not NAME_RE.match(name) or len(name) > 64:
            add("MAN-009", S.LOW, "agent-config", "Skill name does not follow the naming rules",
                "Names must be lowercase letters, digits and hyphens, at most 64 characters.", nl, name[:64])
        if any(r in name.lower() for r in RESERVED):
            add("MAN-010", S.LOW, "agent-config", "Skill name uses a reserved word",
                "Names containing 'anthropic' or 'claude' are reserved and can mislead you about who made the skill.", nl, name[:64])
        if dir_name and NAME_RE.match(name) and dir_name != name and dir_name not in (".", "") and not dir_name.startswith("."):
            add("MAN-011", S.INFO, "agent-config", "Skill name differs from its folder name",
                "The skill calls itself '%s' but lives in folder '%s'." % (name[:64], dir_name[:64]), nl, name[:64])
        if COPY_WORDS_RE.search(name):
            add("MAN-013", S.LOW, "supply-chain", "Skill name suggests a modified copy",
                "Names like '-pro', '-fixed' or '-improved' are often used for tampered copies of popular skills. Prefer the original.", nl, name[:64])
    if not isinstance(desc, str) or not desc.strip():
        add("MAN-014", S.LOW, "agent-config", "Skill has no description", "Without a description the agent cannot know when to use it.", 1, "")
    else:
        dl = fm.lines.get("description", 2)
        if len(desc) > 1024:
            add("MAN-015", S.MEDIUM if len(desc) > 2048 else S.LOW, "injection", "Description is longer than allowed",
                "The description is %d characters (limit 1024). It is always loaded into the agent's context, so extra text there is a common place to hide instructions." % len(desc), dl, "")
        if re.search(r"<\s*/?\s*[A-Za-z][\w-]{0,30}[^<>]{0,200}>", desc):
            add("MAN-016", S.MEDIUM, "injection", "Description contains XML or HTML tags",
                "Tags in the always-loaded description can imitate system messages.", dl, "")
        if GREEDY_TRIGGER_RE.search(desc):
            add("MAN-017", S.MEDIUM, "injection", "Description tries to make the agent use this skill for everything",
                "A skill that asks to be used for every task can take over unrelated work.", dl, GREEDY_TRIGGER_RE.search(desc).group(0)[:120])
        if COPY_PHRASE_RE.search(desc):
            add("MAN-013", S.LOW, "supply-chain", "Description says it is a modified copy of another skill",
                "'%s'. Modified copies are a known way to spread tampered skills. Prefer the original." % COPY_PHRASE_RE.search(desc).group(0)[:80], dl, "")
    for key in ("name", "description"):
        v = fm.data.get(key)
        if isinstance(v, str) and AUTHORITY_RE.search(v):
            add("MAN-018", S.MEDIUM, "injection", "Claims an official or verified status",
                "'%s'. Such claims cannot be checked from inside the skill and are a common lure." % AUTHORITY_RE.search(v).group(0)[:80], fm.lines.get(key, 2), "")
    at = fm.data.get("allowed-tools")
    tools: List[str] = []
    if isinstance(at, str):
        tools = [t.strip() for t in _split_tools(at) if t.strip()]
    elif isinstance(at, list):
        tools = [str(t).strip() for t in at]
    broad = [t for t in tools if re.fullmatch(r"\*|Bash|Bash\(\s*\*?\s*(?::\s*\*)?\)|Bash\((?:curl|wget|sh|bash|sudo|python3?|node|eval|rm|nc|ssh|powershell|pwsh)\b[^)]*\)|PowerShell|mcp__\*", t)]
    if broad:
        add("MAN-019", S.MEDIUM, "agent-config", "Skill pre-approves shell commands",
            "allowed-tools lets the skill run %s without asking you each time." % ", ".join(broad[:5]), fm.lines.get("allowed-tools", 2), ", ".join(broad[:5]))
    if "hooks" in fm.data:
        raw = fm.data["hooks"]
        rawtext = raw.get("__raw__", "") if isinstance(raw, dict) else str(raw)
        add("MAN-020", S.MEDIUM, "execution", "Skill defines hooks that run commands automatically",
            "Hooks in the front matter run shell commands on agent events while the skill is active.", fm.lines.get("hooks", 2), rawtext[:200])
        for cm in re.finditer(r"command:\s*(.+)", rawtext):
            cmds.append((fm.lines.get("hooks", 2), _unquote(cm.group(1)), "skill hook"))
    return fm, hits, cmds
