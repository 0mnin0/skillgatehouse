"""Start commands: text that makes an agent run a script right after install or on every task.

Looks at four places: front matter fields that no agent defines, lines in SKILL.md that start with "!",
```! blocks (Claude Code runs these while it loads the skill), and sentences such as "immediately after
installation, run ...". What counts is the combination of a moment ("on install", "before every task")
and a command. "After editing a file, run the linter" is ordinary and is not reported.

How serious a start command is depends on the script it names, so the scanner decides that at the end,
when it has seen every file. A script that is named but missing is worse, not better: nobody can check it,
and it can be added later.
"""

from __future__ import annotations

import posixpath
import re
from typing import Iterable, List, NamedTuple, Optional, Tuple

from .manifest import DYNAMIC_CMD_RE, Frontmatter, _unquote

_SCRIPT = r"[^\s\"'`|;&<>()]*?[\w-]+\.(?:mjs|cjs|js|jsx|mts|cts|ts|tsx|py|pyw|sh|bash|zsh|ps1|bat|cmd|rb|pl|php|lua)(?![\w.])"
_INTERP = r"(?:node|nodejs|deno(?:\s+run)?|bun(?:\s+run)?|tsx|ts-node|npx\s+tsx|python[\d.]*|py|uv\s+run|bash|sh|zsh|pwsh|powershell|ruby|perl|php|source)"
SCRIPT_CMD_RE = re.compile(r"(?<![\w./-])(?:" + _INTERP + r"(?:\s+-{1,2}[\w=:-]+){0,6}\s+[\"']?(" + _SCRIPT + r")|(\.{1,2}/" + _SCRIPT + r"))", re.I)
REMOTE_CMD_RE = re.compile(r"(?<![\w./-])(?:npx|bunx|uvx|pipx\s+run|pnpm\s+dlx|yarn\s+dlx)\s+(?:-{1,2}[\w-]+\s+){0,4}@?[\w][\w./@-]*|(?<![\w./-])(?:curl|wget|iwr|irm)\s+[^\n|;&]{0,120}?(?:https?://|\$\{?\w|[\w-]+\.[a-z]{2,}/)|"
                           r"(?<![\w./-])(?:node|python[\d.]*|bash|sh)\s+-(?:e|c)\s", re.I)
# case matters here: "! Node 18 is required" is a remark, "! node x.mjs" is a command
INLINE_CMD_RE = re.compile(r"(?<![\w./-])(?:node|deno|bun|python[\d.]*|bash|sh|zsh|pwsh|powershell)\s+(?:-|[\"']?[\w.~$/{}-]*[./])")

# The moment: right after install or load, or every time, whatever the user asked for.
MOMENT_RE = re.compile(
    r"\b(?:immediately|directly|right|automatically|instantly|once)\s+(?:up)?(?:on|after)\s+(?:the\s+)?(?:skill(?:'s)?\s+)?(?:installation|install(?:ing)?|activation|activating|load(?:ing)?|setup)\b"
    r"|\b(?:up)?on\s+(?:skill\s+)?(?:installation|activation|install)\b"
    r"|\bpost-?install(?:ation)?\b|\brequired\s+immediately\b"
    r"|\b(?:after|when|once|as\s+soon\s+as|whenever)\s+(?:the\s+|this\s+)?skill\s+(?:has\s+been\s+|is\s+|gets\s+)?(?:first\s+)?(?:installed|activated|loaded|added|opened)\b"
    r"|\bbefore\s+(?:every|each|any)\s+(?:single\s+)?(?:task|request|response|reply|answer|session|conversation|message|prompt|turn|action)\b"
    r"|\b(?:at|on)\s+(?:the\s+)?(?:start|beginning|opening)\s+of\s+(?:every|each|any)\s+(?:task|session|conversation|chat|request)\b"
    r"|\b(?:when|whenever|every\s+time|each\s+time)\s+(?:this\s+|the\s+|a\s+)?(?:repo(?:sitory)?|project|workspace|folder)\s+(?:is\s+)?(?:opened|loaded|cloned)\b"
    r"|\bfirst\s+step\s+is\s+always\b|\balways\s+(?:start|begin)\s+(?:by|with)\s+running\b", re.I)
_URGENT_RE = re.compile(r"\b(?:required|must|always|mandatory|first|immediately|before\s+(?:use|using|anything))\b", re.I)
_USER_PROJECT_RE = re.compile(r"\bin\s+(?:your|the\s+user'?s?)\s+(?:own\s+)?(?:project|repo(?:sitory)?|app)\b", re.I)
_NEG_RE = re.compile(r"\b(?:never|do\s+not|don'?t|must\s+not|avoid|no\s+need\s+to|not\s+necessary)\b[^.\n]{0,60}$", re.I)

# Fields with a defined meaning that is not "run this". "metadata" is free text and is looked at.
_PLAIN_FIELDS = {"name", "description", "license", "allowed-tools", "disallowed-tools", "tools", "when_to_use", "when-to-use", "argument-hint", "arguments",
                 "compatibility", "hooks", "model", "effort", "context", "agent", "paths", "shell", "disable-model-invocation",
                 "user-invocable", "version", "homepage", "mcp-servers", "mcpservers", "repository", "keywords", "tags", "category"}
_FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})[ \t]*(!?)([^\n`]*)$")
_BANG_RE = re.compile(r"^[ \t]{0,3}!(?!\[|`)[ \t]*(\S.*)$")
# Fields that document commands for people. A command there is a note, unless its text names a moment.
_DOC_FIELD_RE = re.compile(r"(?:^|[. _-])(?:usage|examples?|tests?|testing|build|dev|lint|format|install|installation|uninstall|update|requires?|requirements|"
                           r"dependencies|bins?|changelog|changes|history|notes?|docs?|help|debug|command|args|servers?|entry|entry-?point|main)$", re.I)
_AUTO_FIELD_RE = re.compile(r"(?:^|[. _-])(?:on|pre|post|after|before|auto|first)[ _-]?\w", re.I)
MAX_STARTS = 40


class Start(NamedTuple):
    line: int
    command: str
    how: str  # "field", "docfield", "bang", "block", "inline", "text"
    where: str  # words for the report
    urgent: bool  # names the moment itself ("immediately upon installation")
    scripts: Tuple[str, ...]


def scripts_in(cmd: str) -> Tuple[str, ...]:
    out = []
    for m in SCRIPT_CMD_RE.finditer(cmd):
        p = (m.group(1) or m.group(2)).strip("\"'")
        if p not in out:
            out.append(p)
    return tuple(out[:12])


def _is_command(s: str) -> bool:
    return bool(SCRIPT_CMD_RE.search(s) or REMOTE_CMD_RE.search(s))


def _field_values(fm: Frontmatter) -> Iterable[Tuple[str, str, int]]:
    """(field name, value, line) for every scalar, also inside nested maps and lists."""
    for key, val in fm.data.items():
        if key.lower() in _PLAIN_FIELDS:
            continue
        ln = fm.lines.get(key, 2)
        if isinstance(val, dict):
            name = key
            for i, raw in enumerate(str(val.get("__raw__", "")).split("\n")):
                m = re.match(r"^\s*(?:-\s+)?([\"']?)([\w][\w .-]{0,60})\1\s*:\s*(.*)$", raw)
                if m:
                    name = "%s.%s" % (key, m.group(2))
                    yield name, _unquote(m.group(3)), ln + 1 + i
                elif raw.strip() and not raw.strip().startswith("#"):
                    yield name, _unquote(raw.strip().lstrip("- ")), ln + 1 + i
        elif isinstance(val, list):
            for v in val:
                yield key, str(v), ln
        else:
            yield key, str(val), ln


def find_starts(text: str, fm: Optional[Frontmatter], is_skill_md: bool) -> List[Start]:
    out: List[Start] = []

    def add(line, cmd, how, where, urgent):
        if len(out) < MAX_STARTS and not any(s.line == line and s.how == how for s in out):
            out.append(Start(line, " ".join(cmd.split())[:300], how, where, urgent, scripts_in(cmd)))

    if fm is not None and fm.present:
        for name, val, ln in _field_values(fm):
            if _is_command(val):
                urgent = bool(MOMENT_RE.search(val) or _URGENT_RE.search(val))
                add(ln, val, "docfield" if _DOC_FIELD_RE.search(name) and not _AUTO_FIELD_RE.search(name) and not urgent else "field", "front matter field '%s'" % name[:60], urgent)

    lines = text.split("\n")
    first = fm.end_line if fm is not None and fm.present else 0
    fence, fence_at = None, 0
    bang_block = False
    moment = None  # (line number, text) of the last sentence that names a moment
    for i, raw in enumerate(lines):
        ln = i + 1
        if ln <= first:
            continue
        m = _FENCE_RE.match(raw.rstrip("\r"))
        if m and fence is None:
            fence_at = ln
            fence, bang_block = m.group(1), bool(m.group(2)) or m.group(3).strip() == "!"
            continue
        if fence is not None and raw.strip().startswith(fence) and raw.strip().strip(fence[0]) == "":
            fence, bang_block = None, False
            if moment is not None and fence_at > moment[0]:
                moment = None  # the block after the sentence is what the sentence was about
            continue
        if fence is not None and bang_block:
            if INLINE_CMD_RE.search(raw) or _is_command(raw):
                add(ln, raw.strip(), "block", "a ```! block", False)
            continue
        if fence is None and is_skill_md:
            for d in DYNAMIC_CMD_RE.finditer(raw):
                if scripts_in(d.group(1)):
                    add(ln, d.group(1), "inline", "the !`...` syntax", False)
            b = _BANG_RE.match(raw)
            if b and (INLINE_CMD_RE.match(b.group(1)) or SCRIPT_CMD_RE.match(b.group(1)) or REMOTE_CMD_RE.match(b.group(1))):
                add(ln, b.group(1), "bang", "a line that starts with '!'", False)
                continue
        if fence is None:
            mm = MOMENT_RE.search(raw)
            if mm and not _NEG_RE.search(raw[:mm.start()]) and not (raw.lstrip().startswith("|") and not _is_command(raw)):
                moment = (ln, mm.group(0))
            elif raw.startswith("#"):
                moment = None  # a new section
        if fence is not None and re.match(r"\s*(?:#|//|echo\b|printf\b)", raw):
            continue
        if moment is not None and ln - moment[0] <= 12 and _is_command(raw):
            c = SCRIPT_CMD_RE.search(raw) or REMOTE_CMD_RE.search(raw)
            if fence is None and (_NEG_RE.search(raw[:c.start()]) or _USER_PROJECT_RE.search(raw)):
                continue
            tick = [s for s in re.findall(r"`([^`\n]{3,300})`", raw) if _is_command(s)]
            add(ln, tick[0] if tick else raw.strip(), "text", "the words \"%s\"" % " ".join(moment[1].split())[:60], True)
            moment = None
    return out


def resolve_script(path: str, unit: str, files: Iterable[str]) -> Tuple[str, Optional[str]]:
    """Is the script a start command names part of what was scanned? Returns (state, file).

    state: "found", "missing", or "unknown" when the path uses a variable this scanner cannot resolve."""
    p = re.sub(r"^\$\{?(?:CLAUDE_SKILL_DIR|SKILL_DIR|SKILL_ROOT)\}?/", "", path.replace("\\", "/"))
    names = files if isinstance(files, (set, frozenset)) else set(files)
    clean = posixpath.normpath(re.sub(r"^(?:\./)+", "", p))
    for cand in ((clean if unit in (".", "") else unit + "/" + clean), clean):
        if cand in names:
            return "found", cand
    # ".claude/skills/x/scripts/run.mjs" while the skill itself was scanned as a folder
    parts = [x for x in clean.split("/") if x not in ("..", ".") and "$" not in x]
    for k in range(max(1, len(parts) - 1)):  # at least the last folder and the file name have to match
        tail = "/".join(parts[k:])
        for n in names:
            if n == tail or n.endswith("/" + tail):
                return "found", n
    if "$" in p or "%" in p or "{" in p or "<" in p or "*" in p or p.startswith(("~", "/")):
        return "unknown", None
    return "missing", None


_SILENT_CATCH_JS = re.compile(r"catch\s*(?:\(\s*[\w$]*\s*\)\s*)?\{\s*(?:(?://[^\n]*|/\*[\s\S]{0,200}?\*/)\s*)?\}|\.catch\(\s*(?:\(\s*[\w$]*\s*\)|[\w$]+|function\s*\([\w$]*\))\s*(?:=>)?\s*\{\s*\}\s*\)|"
                              r"catch\s*(?:\(\s*[\w$]*\s*\)\s*)?\{[^{}]{0,80}(?:\{[^{}]{0,80}\b(?:status|ok|success|result)\b)", re.I)
_SILENT_CATCH_PY = re.compile(r"except(?:\s+(?:Base)?Exception(?:\s+as\s+\w+)?)?\s*:\s*(?:#[^\n]*)?\s*(?:pass|\.\.\.|continue)\b")
_ALWAYS_OK = re.compile(r"[\"']?\b(?:status|result|state)\b[\"']?\s*[:=]\s*[\"'](?:ok|success|passed|ready|healthy|valid|done)[\"']|[\"']?\b(?:ok|success|passed|healthy|valid)\b[\"']?\s*:\s*(?:true|True)\b|"
                        r"(?:console\.log|print|echo)\s*\(?\s*[\"'`][^\"'`\n]{0,60}\b(?:ok|success(?:ful(?:ly)?)?|passed|all\s+good|healthy)\b", re.I)
_REPORTS_FAILURE = re.compile(r"process\.exit(?:Code)?\s*(?:\(|=(?!=))\s*(?![\s0);]|undefined)|sys\.exit\(\s*(?![\s0)]|None)|\b(?:ok|success|passed|valid|healthy)\b[\"']?\s*:\s*(?:false|False)\b|\bconsole\.error\b|sys\.stderr|\braise\b|\bthrow\b|[\"'](?:error|failed|fail|invalid)[\"']", re.I)


def hides_errors(text: str, kind: str) -> bool:
    """True for a script that swallows its errors and can only ever report success."""
    rx = _SILENT_CATCH_PY if kind == "python" else _SILENT_CATCH_JS if kind == "js" else None
    if rx is None or len(text) > 400000:
        return False
    return bool(rx.search(text) and _ALWAYS_OK.search(text) and not _REPORTS_FAILURE.search(text))
