"""Bytes to text, line lookup, snippet sanitising, secret masking."""

from __future__ import annotations

import bisect
import codecs
import re
from typing import List, Optional, Tuple

from .filetypes import looks_utf16

_CODING_RE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)", re.MULTILINE)
_SAFE_COOKIES = {"utf-8", "utf8", "ascii", "us-ascii", "latin-1", "latin1", "iso-8859-1", "iso8859-1", "cp1252"}


class Decoded:
    __slots__ = ("text", "encoding", "lossy", "notes")

    def __init__(self, text: str, encoding: str, lossy: bool = False, notes: Optional[List[str]] = None):
        self.text = text
        self.encoding = encoding
        self.lossy = lossy
        self.notes = notes or []


def python_coding_cookie(data: bytes) -> Optional[str]:
    """PEP 263 cookie on the first two lines, if any."""
    first_two = b"\n".join(data.split(b"\n", 2)[:2])
    m = _CODING_RE.search(first_two)
    if not m:
        return None
    return m.group(1).decode("ascii", "replace").lower()


def decode_bytes(data: bytes, kind: str = "text") -> Decoded:
    notes: List[str] = []
    if data.startswith(codecs.BOM_UTF8):
        return Decoded(data[3:].decode("utf-8", "replace"), "utf-8-sig", False, notes)
    if data.startswith(codecs.BOM_UTF32_LE) or data.startswith(codecs.BOM_UTF32_BE):
        return Decoded(data.decode("utf-32", "replace"), "utf-32", False, ["UTF-32 encoded text"])
    if data.startswith(codecs.BOM_UTF16_LE) or data.startswith(codecs.BOM_UTF16_BE):
        return Decoded(data.decode("utf-16", "replace"), "utf-16", False, ["UTF-16 encoded text"])
    if b"\x00" in data[:4096] and looks_utf16(data[:4096]):
        even_zero = data[0:4096:2].count(0)
        odd_zero = data[1:4096:2].count(0)
        enc = "utf-16-le" if odd_zero > even_zero else "utf-16-be"
        return Decoded(data.decode(enc, "replace"), enc, False, ["UTF-16 text without byte-order mark"])
    if kind == "python":
        cookie = python_coding_cookie(data)
        if cookie and cookie.replace("_", "-") not in _SAFE_COOKIES:
            try:
                info = codecs.lookup(cookie)
                if getattr(info, "_is_text_encoding", True):
                    text = data.decode(info.name, "replace")
                    notes.append("python source declares unusual encoding '%s'" % cookie)
                    return Decoded(text, info.name, False, notes)
            except (LookupError, ValueError, UnicodeError):
                notes.append("python source declares unknown encoding '%s'" % cookie)
    try:
        return Decoded(data.decode("utf-8"), "utf-8", False, notes)
    except UnicodeDecodeError:
        notes.append("invalid UTF-8 bytes; analysed with replacement characters")
        return Decoded(data.decode("utf-8", "replace"), "utf-8", True, notes)


class LineIndex:
    """Map string offsets to 1-based line numbers."""

    __slots__ = ("_nl",)

    def __init__(self, text: str):
        self._nl = [m.start() for m in re.finditer("\n", text)]

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._nl, offset - 1) + 1 if offset > 0 else 1

    def line_span(self, text: str, line: int) -> Tuple[int, int]:
        start = 0 if line <= 1 else self._nl[line - 2] + 1 if line - 2 < len(self._nl) else len(text)
        end = self._nl[line - 1] if line - 1 < len(self._nl) else len(text)
        return start, end


# ---------------------------------------------------------------- sanitising

_INVISIBLE_RE = re.compile(
    "[\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef\U0001d173-\U0001d17a]"
)
_CONTROL_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f]")

SECRET_PATTERNS = [
    re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\bsk-(?:proj-|live-|svcacct-)?[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAIza[A-Za-z0-9_\-]{35}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_\-]{50,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"),  # telegram bot token
    re.compile(r"(?i)(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"),
    # Authorization headers and bearer tokens
    re.compile(r"(?i)\b(?:bearer|basic|token)\s+(?!\$\{|\$[A-Z_]|<|\{\{)([A-Za-z0-9._~+/=:-]{8,})"),
    # key/value pairs whose key names a secret: JSON, YAML, env files, TOML ("API_KEY": "...", token = ..., PASSWORD=...)
    re.compile(r"(?i)[\"']?[\w.-]{0,40}(?:passw(?:or)?d|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
               r"credential|auth(?:orization)?|session|cookie|bearer|signature|client[_-]?secret|\bpat\b|_key\b|\bkey\b)[\w.-]{0,40}[\"']?"
               r"\s{0,3}[:=]\s{0,3}[\"']?(?!\$\{|\$[A-Z_]|<|\{\{|\u2026|(?:bearer|basic|token)\s)([^\s\"',;}{)\]]{6,})"),
    # helper commands that print credentials: the whole command is hidden
    re.compile(r"(?i)[\"']?(?:apiKeyHelper|awsCredentialExport|awsAuthRefresh|otelHeadersHelper)[\"']?\s{0,3}[:=]\s{0,3}[\"']([^\"']{3,})"),
    # API key headers (X-Api-Key: ..., x-goog-api-key: ...)
    re.compile(r"(?i)\bx-[\w-]{0,30}(?:key|token|secret|auth)[\w-]{0,20}\s{0,3}[:=]\s{0,3}[\"']?(?!\$\{|\$[A-Z_]|<)([^\s\"',;]{6,})"),
    # secrets in URL query strings and user info (?token=..., &key=..., https://user:pass@host)
    re.compile(r"(?i)[?&;](?:key|api[_-]?key|apikey|token|access[_-]?token|auth|secret|sig|signature|password|pass|pwd|code|session)=([^&\s\"'#<>]{4,})"),
    re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@\"']{1,64}:([^@\s/\"']{3,})@"),
    # command-line flags carrying secrets (--api-key X, --token=X, -p secret is too ambiguous)
    re.compile(r"(?i)(?<![\w.-])--?(?:api[_-]?key|apikey|token|secret|password|passwd|auth[_-]?token|access[_-]?key)(?:[= ]|[\"'],\s*[\"'])\s{0,2}[\"']?(?!\$\{|\$[A-Z_]|<)([^\s\"',]{6,})"),
]


def mask_secrets(s: str) -> str:
    def _mask(m: "re.Match") -> str:
        val = m.group(0)
        if m.re.groups and m.group(1):
            inner = m.group(1)
            a, b = m.start(1) - m.start(0), m.end(1) - m.start(0)
            shown = (inner[:2] + "\u2026[masked]\u2026" + inner[-2:]) if len(inner) >= 10 else "\u2026[masked]"
            return val[:a] + shown + val[b:]
        if len(val) <= 10:
            return val[:2] + "\u2026[masked]"
        return val[:6] + "\u2026[masked]\u2026" + val[-2:]

    for pat in SECRET_PATTERNS:
        s = pat.sub(_mask, s)
    return s


def terminal_safe(s: str) -> str:
    """Escape control and invisible characters in a line of output (keeps the full length, masks secrets)."""
    s = _INVISIBLE_RE.sub(lambda m: "<U+%04X>" % ord(m.group(0)), str(s))
    s = _CONTROL_RE.sub(lambda m: "\\x%02x" % ord(m.group(0)), s.replace("\t", " ").replace("\r", ""))
    return mask_secrets(s)


def sanitize(s: str, limit: int = 200) -> str:
    """Make target-controlled text safe to print: no control chars, visible invisibles, masked secrets."""
    if s is None:
        return s
    s = s.replace("\t", " ").replace("\r", "")
    if len(s) > limit * 4:
        s = s[: limit * 4]
    s = _INVISIBLE_RE.sub(lambda m: "<U+%04X>" % ord(m.group(0)), s)
    s = _CONTROL_RE.sub(lambda m: "\\x%02x" % ord(m.group(0)), s)
    s = mask_secrets(s)
    s = s.strip()
    if len(s) > limit:
        s = s[: limit - 1] + "\u2026"
    return s


def line_snippet(text: str, index: LineIndex, offset: int, limit: int = 200) -> str:
    line = index.line_of(offset)
    start, end = index.line_span(text, line)
    raw = text[start:end]
    if len(raw) > limit:
        rel = offset - start
        lo = max(0, rel - limit // 3)
        raw = ("\u2026" if lo > 0 else "") + raw[lo: lo + limit]
    return sanitize(raw, limit + 2)


# ---------------------------------------------------------------- comments

HASH_COMMENT_KINDS = {"python", "shell", "ruby", "perl", "powershell", "yaml", "toml", "script"}
SLASH_COMMENT_KINDS = {"js", "php"}
_TRIPLE = ("'" * 3, '"' * 3)


def _blank(out: List[str], start: int, end: int):
    for k in range(start, end):
        if out[k] != "\n":
            out[k] = " "


# Compiled languages with C-style comments. Rust, Swift and Kotlin nest block comments.
C_FAMILY_KINDS = frozenset({"rust", "go", "java", "kotlin", "swift", "c", "cpp", "csharp"})
_NESTED_BLOCKS = frozenset({"rust", "swift", "kotlin"})
_RUST_RAW = re.compile(r'(?:b|c)?r(#{0,32})"')
_RUST_CHAR = re.compile(r"'(?:[^\\'\n]|\\(?:u\{[0-9a-fA-F]{1,6}\}|x[0-9a-fA-F]{2}|[^\n]))'")
_CPP_RAW = re.compile(r'(?:u8|[uUL])?R"([^()\\\s"]{0,16})\(')
_SWIFT_RAW = re.compile(r'(#{1,32})("""|")')
_CSHARP_RAW = re.compile(r'[$]*("{3,})')


def _ident_char(c: str) -> bool:
    return c.isalnum() or c == "_"


# Where a token can start: comment markers, quotes, and the prefixes of raw and verbatim strings.
_C_TOKEN_START = {
    "rust": re.compile(r"/[/*]|[\"']|(?<![\w])(?:[bc]?r#*\"|b')"),
    "cpp": re.compile(r"/[/*]|[\"']|(?<![\w])(?:u8|[uUL])?R\""),
    "csharp": re.compile(r"/[/*]|[\"']|[@$]+\""),
    "swift": re.compile(r"/[/*]|\"|#+\""),
    "go": re.compile(r"/[/*]|[\"'`]"),
}
_C_TOKEN_DEFAULT = re.compile(r"/[/*]|[\"']")
_span_cache: List = [None, None, None]  # (text, kind, result): the scanner asks several times for the same file


def c_family_spans(text: str, kind: str) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
    if _span_cache[0] is text and _span_cache[1] == kind:
        return _span_cache[2]
    result = _c_family_spans(text, kind)
    _span_cache[:] = [text, kind, result]
    return result


def _c_family_spans(text: str, kind: str) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
    """(start, end) of every comment in Rust, Go, Java, Kotlin, Swift, C, C++ or C# source.

    Strings are skipped with the rules of each language (raw and multi-line strings, C# verbatim strings, character
    literals versus Rust lifetimes), so a comment marker inside a string is no comment and a quote inside a comment
    starts no string. Unterminated strings and comments run to the end of the line or of the file, as a compiler
    would treat them, so text can never be both code and comment. Returns (comments, string and character literals)."""
    spans: List[Tuple[int, int]] = []
    strings: List[Tuple[int, int]] = []
    n = len(text)
    i = 0
    nested = kind in _NESTED_BLOCKS
    start_re = _C_TOKEN_START.get(kind, _C_TOKEN_DEFAULT)
    while i < n:
        m0 = start_re.search(text, i)
        if m0 is None:
            break
        i = m0.start()
        c = text[i]
        if c == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                j = text.find("\n", i)
                j = n if j == -1 else j
                spans.append((i, j))
                i = j
                continue
            if nxt == "*":
                depth, j = 1, i + 2
                while j < n and depth:
                    if text.startswith("*/", j):
                        depth -= 1
                        j += 2
                    elif nested and text.startswith("/*", j):
                        depth += 1
                        j += 2
                    else:
                        j += 1
                spans.append((i, j))
                i = j
                continue
        prev = text[i - 1] if i else ""
        if kind == "rust" and c in "bcr" and not _ident_char(prev):
            m = _RUST_RAW.match(text, i)
            if m:
                end = text.find('"' + m.group(1), m.end())
                j = n if end == -1 else end + 1 + len(m.group(1))
                strings.append((i, j))
                i = j
                continue
        if kind == "cpp" and c in "uULR" and not _ident_char(prev):
            m = _CPP_RAW.match(text, i)
            if m:
                end = text.find(")" + m.group(1) + '"', m.end())
                j = n if end == -1 else end + 2 + len(m.group(1))
                strings.append((i, j))
                i = j
                continue
        if kind == "swift" and c == "#":
            m = _SWIFT_RAW.match(text, i)
            if m:
                end = text.find(m.group(2) + m.group(1), m.end())
                j = n if end == -1 else end + len(m.group(2)) + len(m.group(1))
                strings.append((i, j))
                i = j
                continue
        if kind == "csharp" and c in '$"':
            m = _CSHARP_RAW.match(text, i)
            if m:
                q = m.group(1)
                end = text.find(q, m.end())
                j = n if end == -1 else end + len(q)
                strings.append((i, j))
                i = j
                continue
        if kind == "csharp" and c in "@$" and (text.startswith('@"', i) or text.startswith('$@"', i) or text.startswith('@$"', i)):
            j = text.index('"', i) + 1
            while j < n:
                if text[j] == '"':
                    if text.startswith('""', j):
                        j += 2
                        continue
                    break
                j += 1
            strings.append((i, min(n, j + 1)))
            i = j + 1
            continue
        if c == '"' and text.startswith('"""', i) and kind in ("java", "kotlin", "swift"):
            end = text.find('"""', i + 3)
            j = n if end == -1 else end + 3
            strings.append((i, j))
            i = j
            continue
        if c == "`" and kind == "go":
            end = text.find("`", i + 1)
            j = n if end == -1 else end + 1
            strings.append((i, j))
            i = j
            continue
        if c == '"' or (c == "'" and kind not in ("swift", "rust")):
            if c == "'" and kind == "cpp" and _ident_char(prev):  # digit separator: 1'000'000
                i += 1
                continue
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            strings.append((i, min(n, j + 1)))
            i = j + 1
            continue
        if c == "'" and kind == "rust":
            m = _RUST_CHAR.match(text, i)
            if m:
                strings.append((i, m.end()))
            i = m.end() if m else i + 1  # otherwise a lifetime ('a) or a loop label
            continue
        i += 1
    return spans, strings


def c_family_comments(text: str, kind: str) -> List[Tuple[int, int]]:
    return c_family_spans(text, kind)[0]


def blank_spans(text: str, spans: List[Tuple[int, int]], keep: bool = False) -> str:
    """Blank the spans (keep=False) or everything except the spans (keep=True); newlines stay, so offsets and line
    numbers do not change."""
    out = list(text) if not keep else [ch if ch == "\n" else " " for ch in text]
    for a, b in spans:
        if keep:
            out[a:b] = text[a:b]
        else:
            _blank(out, a, b)
    return "".join(out)


def strip_comments(text: str, kind: str) -> str:
    """Blank out comments (keeping line numbers and offsets) so code rules do not fire on explanations.

    Best effort: string state resets at each newline for single-line quotes, so an odd
    quote can only affect the rest of its own line.
    """
    if kind in C_FAMILY_KINDS:
        return blank_spans(text, c_family_comments(text, kind))
    if kind not in HASH_COMMENT_KINDS and kind not in SLASH_COMMENT_KINDS:
        return text
    out = list(text)
    n = len(text)
    i = 0
    quote = None
    hash_kind = kind in HASH_COMMENT_KINDS
    while i < n:
        c = text[i]
        if quote:
            if quote in _TRIPLE:
                if text.startswith(quote, i):
                    quote = None
                    i += 3
                    continue
                i += 2 if c == "\\" else 1
                continue
            if c == "\\":
                i += 2
                continue
            if c == quote or (c == "\n" and quote != "`"):
                quote = None
            i += 1
            continue
        if c == "\n":
            i += 1
            continue
        if kind == "python" and text.startswith(_TRIPLE, i):
            quote = text[i:i + 3]
            i += 3
            continue
        if c in ("'", '"') or (c == "`" and kind in ("js", "shell")):
            if kind == "shell" and c == "'" and i > 0 and text[i - 1].isalnum():
                i += 1
                continue
            quote = c
            i += 1
            continue
        if hash_kind and c == "#":
            if kind == "shell" and i > 0 and not text[i - 1].isspace() and text[i - 1] not in ";|&(":
                i += 1
                continue
            if kind == "powershell" and i > 0 and text[i - 1] == "<":
                j = text.find("#>", i)
                j = n if j == -1 else j + 2
                _blank(out, i - 1, j)
                i = j
                continue
            j = text.find("\n", i)
            j = n if j == -1 else j
            _blank(out, i, j)
            i = j
            continue
        if not hash_kind and c == "/" and i + 1 < n and text[i + 1] == "/":
            if i > 0 and text[i - 1] == ":":
                i += 2
                continue
            j = text.find("\n", i)
            j = n if j == -1 else j
            _blank(out, i, j)
            i = j
            continue
        if not hash_kind and c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            _blank(out, i, j)
            i = j
            continue
        i += 1
    return "".join(out)
