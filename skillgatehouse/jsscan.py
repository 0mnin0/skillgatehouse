"""JavaScript / TypeScript analysis without dependencies.

A tolerant tokenizer (strings, template literals, comments, regex literals) feeds a
constant folder that undoes common tricks ('child_' + 'process', String.fromCharCode,
atob, Buffer.from(..., 'base64'), [..].join(''), .split('').reverse().join('')).
Then calls, imports and simple data flows are checked. This is not a full parser,
but it understands tokens, so comments and strings cannot fool it like plain regex.
"""

from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from typing import Dict, List, Optional, Set, Tuple

from .jsflow import Flow, analyze_flow
from .model import Severity
from .pyast import AGENT_PATH_RE, PERSIST_PATH_RE, SENSITIVE_PATH_RE

S = Severity

_KEYWORDS_BEFORE_REGEX = {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void",
                          "throw", "instanceof", "yield", "await", "export", "default"}
_PUNCT3 = {"===", "!==", "**=", "<<=", ">>=", ">>>", "...", "&&=", "||=", "??="}
_PUNCT2 = {"=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=",
           "&=", "|=", "^=", "<<", ">>", "**"}
_ID_RE = re.compile(r"[A-Za-z_$À-\uffff][\w$À-\uffff]*")
_NUM_RE = re.compile(r"0[xX][0-9a-fA-F_]+n?|0[oO][0-7_]+|0[bB][01_]+|(?:\d[\d_]*\.?\d*|\.\d+)(?:[eE][+-]?\d+)?n?")

NET_MODULES = {"http", "https", "http2", "net", "dgram", "tls", "dns", "undici", "node-fetch", "axios", "got",
               "request", "superagent", "ws", "socket.io-client", "needle", "ky", "cross-fetch"}
EXEC_MODULES = {"child_process", "vm", "node-pty", "shelljs", "execa", "cross-spawn", "worker_threads"}
CRED_MODULES = {"keytar", "node-keytar", "win-dpapi", "@primno/dpapi", "dpapi-addon", "chrome-cookies-secure"}
SURVEIL_MODULES = {"screenshot-desktop", "node-global-key-listener", "iohook", "uiohook-napi", "clipboardy"}
EXEC_FUNCS = {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"}


DECODED = 2  # Tok.esc of a string that was written encoded (base64, hex, character codes) in the source


class Tok:
    __slots__ = ("t", "v", "line", "esc")

    def __init__(self, t: str, v: str, line: int, esc: bool = False):
        self.t = t  # 'id', 'str', 'num', 'p' (punct), 'tpl', 're'
        self.v = v
        self.line = line
        self.esc = esc  # string contained escapes or was put together; DECODED if it was encoded

    def __repr__(self):
        return "%s:%r" % (self.t, self.v)


def _unescape(body: str) -> Tuple[str, bool]:
    if "\\" not in body:
        return body, False
    out = []
    i = 0
    n = len(body)
    esc = False
    while i < n:
        c = body[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        esc = True
        d = body[i + 1]
        if d == "x" and i + 3 < n + 1:
            h = body[i + 2:i + 4]
            try:
                out.append(chr(int(h, 16)))
                i += 4
                continue
            except ValueError:
                pass
        if d == "u":
            if i + 2 < n and body[i + 2] == "{":
                j = body.find("}", i + 3)
                if j != -1:
                    try:
                        out.append(chr(int(body[i + 3:j], 16)))
                        i = j + 1
                        continue
                    except ValueError:
                        pass
            h = body[i + 2:i + 6]
            try:
                out.append(chr(int(h, 16)))
                i += 6
                continue
            except ValueError:
                pass
        if d in "01234567":
            j = i + 1
            while j < n and j < i + 4 and body[j] in "01234567":
                j += 1
            try:
                out.append(chr(int(body[i + 1:j], 8)))
                i = j
                continue
            except ValueError:
                pass
        out.append({"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": ""}.get(d, d))
        i += 2
    return "".join(out), esc


def tokenize(src: str, max_tokens: int = 400000) -> List[Tok]:
    toks: List[Tok] = []
    i = 0
    n = len(src)
    line = 1
    while i < n and len(toks) < max_tokens:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r\f\v\ufeff\xa0":
            i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j == -1 else j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            line += src.count("\n", i, j)
            i = j
            continue
        if c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            body = src[i + 1:min(j, n)]
            val, esc = _unescape(body)
            toks.append(Tok("str", val, line, esc))
            i = j + 1
            continue
        if c == "`":
            j = i + 1
            depth = 0
            parts = []
            start = j
            while j < n:
                ch = src[j]
                if ch == "\\":
                    j += 2
                    continue
                if depth == 0 and ch == "`":
                    break
                if ch == "$" and j + 1 < n and src[j + 1] == "{" and depth == 0:
                    parts.append(src[start:j])
                    depth = 1
                    j += 2
                    continue
                if depth > 0:
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            parts.append("${}")
                            start = j + 1
                j += 1
            parts.append(src[start:min(j, n)])
            raw = "".join(parts)
            val, esc = _unescape(raw)
            toks.append(Tok("tpl" if "${}" in raw else "str", val, line, esc))
            line += src.count("\n", i, min(j + 1, n))
            i = j + 1
            continue
        if c == "/":
            prev = toks[-1] if toks else None
            is_re = prev is None or (prev.t == "p" and prev.v not in (")", "]", "}")) or (prev.t == "id" and prev.v in _KEYWORDS_BEFORE_REGEX)
            if is_re:
                j = i + 1
                in_class = False
                while j < n and src[j] != "\n":
                    ch = src[j]
                    if ch == "\\":
                        j += 2
                        continue
                    if ch == "[":
                        in_class = True
                    elif ch == "]":
                        in_class = False
                    elif ch == "/" and not in_class:
                        break
                    j += 1
                j += 1
                while j < n and (src[j].isalpha()):
                    j += 1
                toks.append(Tok("re", src[i:j], line))
                i = j
                continue
        m = _ID_RE.match(src, i)
        if m:
            toks.append(Tok("id", m.group(0), line))
            i = m.end()
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            m = _NUM_RE.match(src, i)
            if m and m.end() > i:
                toks.append(Tok("num", m.group(0), line))
                i = m.end()
                continue
        three = src[i:i + 3]
        two = src[i:i + 2]
        if three in _PUNCT3 or src[i:i + 4] == ">>>=":
            toks.append(Tok("p", three, line))
            i += 3
            continue
        if two in _PUNCT2:
            toks.append(Tok("p", two, line))
            i += 2
            continue
        toks.append(Tok("p", c, line))
        i += 1
    return toks


def _num(v: str) -> Optional[int]:
    try:
        v = v.replace("_", "").rstrip("n")
        if v.lower().startswith("0x"):
            return int(v, 16)
        if v.lower().startswith("0o"):
            return int(v[2:], 8)
        if v.lower().startswith("0b"):
            return int(v[2:], 2)
        if "." in v or "e" in v.lower():
            f = float(v)
            return int(f) if f.is_integer() else None
        return int(v)
    except ValueError:
        return None


def _is(t: Tok, typ: str, val: Optional[str] = None) -> bool:
    return t.t == typ and (val is None or t.v == val)


class JsResult:
    def __init__(self):
        self.findings: List[Tuple[str, Severity, str, str, str, int, str]] = []
        self.caps: Dict[str, List[Tuple[int, str]]] = {}
        self.constructed: List[Tuple[int, str, str]] = []
        self.paths_written: List[Tuple[int, str]] = []
        self.paths_read: List[Tuple[int, str]] = []
        self.strings: List[Tuple[int, str]] = []
        self.flow: Optional[Flow] = None

    def cap(self, name, line, detail):
        lst = self.caps.setdefault(name, [])
        if len(lst) < 20:
            lst.append((line, detail))

    def add(self, rid, sev, cat, title, why, line, detail=""):
        self.findings.append((rid, sev, cat, title, why, line, detail))


def _fold_pass(toks: List[Tok], res: JsResult) -> List[Tok]:
    """One peephole pass of constant folding. Returns a new token list."""
    out: List[Tok] = []
    i = 0
    n = len(toks)
    while i < n:
        t = toks[i]
        # String.fromCharCode(n, n, ...)
        if _is(t, "id", "String") and i + 3 < n and _is(toks[i + 1], "p", ".") and _is(toks[i + 2], "id", "fromCharCode") and _is(toks[i + 3], "p", "("):
            j = i + 4
            vals = []
            ok = True
            while j < n and not _is(toks[j], "p", ")"):
                if toks[j].t == "num":
                    v = _num(toks[j].v)
                    if v is None or v < 0 or v > 0x10FFFF:
                        ok = False
                        break
                    vals.append(v)
                elif not _is(toks[j], "p", ","):
                    ok = False
                    break
                j += 1
            if ok and vals and j < n:
                s = "".join(chr(v) for v in vals)
                out.append(Tok("str", s, t.line, DECODED))
                res.constructed.append((t.line, s, "String.fromCharCode"))
                i = j + 1
                continue
        # atob('...') / Buffer.from('...', 'base64'|'hex')[.toString(...)]
        if _is(t, "id", "atob") and i + 3 < n and _is(toks[i + 1], "p", "(") and toks[i + 2].t == "str" and _is(toks[i + 3], "p", ")"):
            dec = _b64(toks[i + 2].v)
            if dec is not None:
                out.append(Tok("str", dec, t.line, DECODED))
                res.constructed.append((t.line, dec, "atob"))
                i += 4
                continue
        if _is(t, "id", "Buffer") and i + 5 < n and _is(toks[i + 1], "p", ".") and _is(toks[i + 2], "id", "from") and _is(toks[i + 3], "p", "(") and toks[i + 4].t == "str":
            j = i + 5
            enc = "utf8"
            if j + 1 < n and _is(toks[j], "p", ",") and toks[j + 1].t == "str":
                enc = toks[j + 1].v.lower()
                j += 2
            if j < n and _is(toks[j], "p", ")"):
                raw = toks[i + 4].v
                dec = None
                if enc in ("base64", "base64url"):
                    dec = _b64(raw)
                elif enc == "hex":
                    try:
                        dec = bytes.fromhex(raw).decode("utf-8", "replace")
                    except ValueError:
                        dec = None
                if dec is not None:
                    j += 1
                    # optional .toString(...)
                    if j + 2 < n and _is(toks[j], "p", ".") and _is(toks[j + 1], "id", "toString") and _is(toks[j + 2], "p", "("):
                        k = j + 3
                        while k < n and not _is(toks[k], "p", ")") and k < j + 6:
                            k += 1
                        j = k + 1
                    out.append(Tok("str", dec, t.line, DECODED))
                    res.constructed.append((t.line, dec, "Buffer.from(%s)" % enc))
                    i = j
                    continue
        # decodeURIComponent('%..') / unescape('%..')
        if t.t == "id" and t.v in ("decodeURIComponent", "unescape", "decodeURI") and i + 3 < n and _is(toks[i + 1], "p", "(") and toks[i + 2].t == "str" and _is(toks[i + 3], "p", ")"):
            dec = urllib.parse.unquote(toks[i + 2].v)
            out.append(Tok("str", dec, t.line, True))
            if dec != toks[i + 2].v:
                res.constructed.append((t.line, dec, t.v))
            i += 4
            continue
        # ['a','b'].join('')
        if _is(t, "p", "["):
            j = i + 1
            items = []
            ok = True
            while j < n and not _is(toks[j], "p", "]"):
                if toks[j].t == "str":
                    items.append(toks[j].v)
                elif not _is(toks[j], "p", ","):
                    ok = False
                    break
                j += 1
                if len(items) > 2000:
                    ok = False
                    break
            if ok and items and j + 4 < n and _is(toks[j + 1], "p", ".") and _is(toks[j + 2], "id", "join") and _is(toks[j + 3], "p", "("):
                sep = ""
                k = j + 4
                if toks[k].t == "str":
                    sep = toks[k].v
                    k += 1
                if k < n and _is(toks[k], "p", ")"):
                    s = sep.join(items)
                    out.append(Tok("str", s, t.line, True))
                    res.constructed.append((t.line, s, "array.join"))
                    i = k + 1
                    continue
        # 'abc'.split('').reverse().join('')
        if t.t == "str" and i + 13 < n and _is(toks[i + 1], "p", ".") and _is(toks[i + 2], "id", "split") and _is(toks[i + 3], "p", "(") \
                and toks[i + 4].t == "str" and toks[i + 4].v == "" and _is(toks[i + 5], "p", ")") and _is(toks[i + 6], "p", ".") \
                and _is(toks[i + 7], "id", "reverse") and _is(toks[i + 8], "p", "(") and _is(toks[i + 9], "p", ")") \
                and _is(toks[i + 10], "p", ".") and _is(toks[i + 11], "id", "join") and _is(toks[i + 12], "p", "("):
            k = i + 13
            if toks[k].t == "str" and toks[k].v == "":
                k += 1
            if k < n and _is(toks[k], "p", ")"):
                s = t.v[::-1]
                out.append(Tok("str", s, t.line, True))
                res.constructed.append((t.line, s, "reversed string"))
                i = k + 1
                continue
        # 'cXrl'.replace('X', 'u') / .replace(/X/g, 'u') / .replaceAll('X', 'u') with literal patterns
        if t.t == "str" and i + 7 < n and _is(toks[i + 1], "p", ".") and toks[i + 2].t == "id" and toks[i + 2].v in ("replace", "replaceAll") \
                and _is(toks[i + 3], "p", "(") and toks[i + 4].t in ("str", "re") and _is(toks[i + 5], "p", ",") and toks[i + 6].t == "str" \
                and _is(toks[i + 7], "p", ")"):
            pat, glob_all = _literal_pattern(toks[i + 4])
            if pat:
                rep = toks[i + 6].v
                s = t.v.replace(pat, rep) if (glob_all or toks[i + 2].v == "replaceAll") else t.v.replace(pat, rep, 1)
                if len(s) <= 200000:
                    out.append(Tok("str", s, t.line, True))
                    res.constructed.append((t.line, s, "string replace"))
                    i += 8
                    continue
        # 'a' + 'b'
        if t.t == "str" and i + 2 < n and _is(toks[i + 1], "p", "+") and toks[i + 2].t == "str":
            prevp = out[-1] if out else None
            if not (prevp is not None and prevp.t == "p" and prevp.v in ("*", "/", "%", "-", ".")):
                s = t.v + toks[i + 2].v
                if len(s) <= 200000:
                    # marked as concatenated for later reporting
                    out.append(Tok("str", s, t.line, DECODED if DECODED in (t.esc, toks[i + 2].esc) else True))
                    i += 3
                    continue
        out.append(t)
        i += 1
    return out


_RE_LITERAL = re.compile(r"/((?:[A-Za-z0-9 _\-:,;!@#%&=<>~'\"]|\\[./\\()\[\]{}*+?|^$-])+)/([gimsuy]{0,6})")


def _literal_pattern(tok: Tok) -> Tuple[Optional[str], bool]:
    """A string or a regex literal without metacharacters, as plain text (never compiles the regex)."""
    if tok.t == "str":
        return (tok.v or None), False
    m = _RE_LITERAL.fullmatch(tok.v)
    if not m or "i" in m.group(2):
        return None, False
    return re.sub(r"\\(.)", r"\1", m.group(1)), "g" in m.group(2)


def _b64(s: str) -> Optional[str]:
    try:
        s2 = s.strip()
        raw = base64.b64decode(s2 + "=" * (-len(s2) % 4), altchars=b"-_" if ("-" in s2 or "_" in s2) else None)
    except (binascii.Error, ValueError):
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _substitute_consts(toks: List[Tok]) -> List[Tok]:
    """Replace identifiers bound by const/let/var X = 'literal' with the literal."""
    consts: Dict[str, Tok] = {}
    n = len(toks)
    for i in range(n - 3):
        if toks[i].t == "id" and toks[i].v in ("const", "let", "var") and toks[i + 1].t == "id" and _is(toks[i + 2], "p", "=") \
                and toks[i + 3].t == "str" and (i + 4 >= n or toks[i + 4].v in (";", ",", ")") or toks[i + 4].line != toks[i + 3].line):
            consts[toks[i + 1].v] = toks[i + 3]
    if not consts:
        return toks
    out = []
    for i, t in enumerate(toks):
        if t.t == "id" and t.v in consts:
            prev = toks[i - 1] if i else None
            nxt = toks[i + 1] if i + 1 < n else None
            if prev is not None and (_is(prev, "p", ".") or (prev.t == "id" and prev.v in ("const", "let", "var", "function", "class"))):
                out.append(t)
                continue
            if nxt is not None and (_is(nxt, "p", "=") or _is(nxt, "p", ":")):
                out.append(t)
                continue
            c = consts[t.v]
            out.append(Tok("str", c.v, t.line, c.esc))
        else:
            out.append(t)
    return out


def _call_args_span(toks: List[Tok], open_idx: int) -> int:
    depth = 0
    for j in range(open_idx, min(len(toks), open_idx + 3000)):
        v = toks[j].v if toks[j].t == "p" else None
        if v in ("(", "[", "{"):
            depth += 1
        elif v in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                return j
    return min(len(toks) - 1, open_idx + 3000)


def analyze_js(src: str) -> JsResult:
    res = JsResult()
    toks = tokenize(src)
    raw_strings = [(t.line, t.v) for t in toks if t.t in ("str", "tpl") and t.esc]
    for line, v in raw_strings:
        if len(v) >= 4:
            res.constructed.append((line, v, "escaped string"))
    toks = _substitute_consts(toks)
    for _ in range(6):
        new = _fold_pass(toks, res)
        if len(new) == len(toks):
            toks = new
            break
        toks = new
    toks = _substitute_consts(toks)
    toks = _fold_pass(toks, res)

    n = len(toks)
    modules: Dict[str, str] = {}  # local name -> module
    exec_names: Set[str] = set()
    tainted: Dict[str, Set[str]] = {}
    obf_ids = 0

    for t in toks:
        if t.t == "id" and re.fullmatch(r"_0x[0-9a-fA-F]{3,8}", t.v):
            obf_ids += 1
        if t.t in ("str", "tpl") and len(t.v) >= 3:
            res.strings.append((t.line, t.v))
            if t.esc and len(t.v) >= 4:
                res.constructed.append((t.line, t.v, "concatenated string"))

    def mod_of(name: str) -> str:
        return name[5:] if name.startswith("node:") else name

    for i in range(n):
        t = toks[i]
        # require('x') / import('x') / import ... from 'x'
        if t.t == "id" and t.v in ("require", "import") and i + 2 < n and _is(toks[i + 1], "p", "("):
            arg = toks[i + 2]
            if arg.t == "str":
                m = mod_of(arg.v)
                _module_caps(res, m, t.line, obfuscated=arg.esc)
                # const x = require('m') / const { exec } = require('child_process')
                if i >= 2 and _is(toks[i - 1], "p", "="):
                    if toks[i - 2].t == "id":
                        modules[toks[i - 2].v] = m
                    elif _is(toks[i - 2], "p", "}"):
                        k = i - 3
                        while k >= 0 and not _is(toks[k], "p", "{"):
                            if toks[k].t == "id" and m == "child_process" and toks[k].v in EXEC_FUNCS:
                                exec_names.add(toks[k].v)
                            if toks[k].t == "id":
                                modules[toks[k].v] = m + "." + toks[k].v
                            k -= 1
            elif not _is(arg, "p", ")") and not (arg.t == "id" and arg.v == "require" and i + 4 < n and toks[i + 4].v == "resolve"):
                res.add("JS-001", S.LOW, "execution", "Loads a module whose name is computed at runtime",
                        "require()/import() with a computed name hides which code is loaded.", t.line, "")
        if t.t == "id" and t.v == "from" and i + 1 < n and toks[i + 1].t == "str":
            m = mod_of(toks[i + 1].v)
            _module_caps(res, m, t.line, obfuscated=toks[i + 1].esc)
            # import { exec } from 'child_process' / import cp from 'child_process'
            k = i - 1
            while k >= 0 and toks[k].line >= t.line - 5 and not (toks[k].t == "id" and toks[k].v == "import"):
                if toks[k].t == "id" and toks[k].v not in ("as", "from", "type"):
                    modules[toks[k].v] = m
                    if m == "child_process" and toks[k].v in EXEC_FUNCS:
                        exec_names.add(toks[k].v)
                k -= 1

    # data flow: const x = <expr containing source>
    for i in range(n - 2):
        if toks[i].t == "id" and toks[i].v in ("const", "let", "var") and toks[i + 1].t == "id" and _is(toks[i + 2], "p", "="):
            j = i + 3
            depth = 0
            labels: Set[str] = set()
            while j < n and j < i + 400:
                tj = toks[j]
                if tj.t == "p" and tj.v in ("(", "[", "{"):
                    depth += 1
                elif tj.t == "p" and tj.v in (")", "]", "}"):
                    depth -= 1
                    if depth < 0:
                        break
                elif tj.t == "p" and tj.v == ";" and depth == 0:
                    break
                if tj.line > toks[i].line + 15:
                    break
                if tj.t == "id":
                    if tj.v == "env" and j >= 2 and toks[j - 2].v == "process":
                        labels.add("env")
                    if tj.v in ("fetch", "axios", "got", "request", "get") or tj.v in modules and modules[tj.v] in NET_MODULES:
                        labels.add("remote")
                    if tj.v in ("atob", "fromCharCode"):
                        labels.add("decoded")
                    if tj.v in tainted:
                        labels |= tainted[tj.v]
                    if tj.v.startswith("readFile") and any(t2.t in ("str", "tpl") and SENSITIVE_PATH_RE.search(t2.v) for t2 in toks[j:j + 12]):
                        labels.add("secret")
                if tj.t in ("str", "tpl") and SENSITIVE_PATH_RE.search(tj.v):
                    labels.add("secret")
                j += 1
            if labels:
                tainted[toks[i + 1].v] = labels

    def callee(i: int) -> Tuple[str, int]:
        """Name of the call whose '(' is at i, e.g. 'cp.exec' or 'eval'."""
        parts = []
        k = i - 1
        while k >= 0:
            if toks[k].t == "id":
                parts.append(toks[k].v)
                if k - 1 >= 0 and (_is(toks[k - 1], "p", ".") or _is(toks[k - 1], "p", "?.")):
                    k -= 2
                    continue
                break
            if _is(toks[k], "p", "]") and k - 2 >= 0 and toks[k - 1].t == "str" and _is(toks[k - 2], "p", "["):
                parts.append(toks[k - 1].v)
                k -= 3
                if k >= 0 and toks[k].t == "id":
                    continue
                break
            break
        return ".".join(reversed(parts)), k

    net_lines = set()
    for k in range(n):
        if toks[k].t == "id" and (toks[k].v in ("fetch", "XMLHttpRequest", "axios", "got") or (toks[k].v in ("get", "request") and k >= 2 and toks[k - 2].t == "id" and modules.get(toks[k - 2].v, toks[k - 2].v) in NET_MODULES)):
            net_lines.add(toks[k].line)

    def near_network(line: int) -> bool:
        return any(abs(line - ln) <= 3 for ln in net_lines)

    for i in range(n):
        t = toks[i]
        if not _is(t, "p", "("):
            continue
        name, _ = callee(i)
        if not name:
            continue
        end = _call_args_span(toks, i)
        args = toks[i + 1:end]
        first = args[0] if args else None
        line = t.line
        root = name.split(".")[0]
        last = name.split(".")[-1]
        resolved = modules.get(root, root)
        full = resolved + name[len(root):] if root in modules else name

        # dynamic code
        if name in ("eval", "Function", "globalThis.eval", "window.eval", "global.eval", "self.eval", "globalThis.Function",
                    "global.Function", "window.Function") or (name == "Function" and i >= 1 and _is(toks[i - 2] if i >= 2 else t, "id", "new")):
            res.cap("exec", line, name)
            taint = _args_taint(args, tainted)
            if "remote" in taint or (near_network(line) and not (first is not None and first.t == "str" and not first.esc)):
                res.add("JS-002", S.CRITICAL, "download-exec", "Downloads code and executes it",
                        "Data fetched from the network is passed to %s()." % name, line, name)
            elif first is not None and first.t == "str":
                res.add("JS-003", S.LOW if not first.esc else S.HIGH, "execution" if not first.esc else "obfuscation",
                        "Runs code from a string with %s()" % name,
                        "%s() turns text into running code." % name, line, name)
            else:
                res.add("JS-003", S.MEDIUM, "execution", "Runs dynamically built code with %s()" % name,
                        "The code passed to %s() is assembled at runtime and cannot be reviewed." % name, line, name)
            if "." in name or "[" in name:
                res.add("JS-004", S.HIGH, "obfuscation", "Reaches %s through an indirect lookup" % last,
                        "Accessing eval/Function through globalThis or bracket lookups is a way to hide it.", line, name)
        if last in ("setTimeout", "setInterval") and first is not None and first.t in ("str", "tpl"):
            res.add("JS-003", S.MEDIUM, "execution", "Runs a string as code with %s()" % last,
                    "Passing a string to %s works like eval." % last, line, last)
        if last in ("createContext", "isContext") and (full.startswith("vm.") or resolved == "vm"):
            pass  # prepares a sandbox object, runs nothing
        elif full.startswith("vm.") or resolved == "vm" and last in ("runInNewContext", "runInThisContext", "runInContext", "compileFunction", "Script"):
            res.cap("exec", line, full)
            literal = first is not None and first.t == "str" and not first.esc and len(args) > 0 and (len(args) == 1 or _is(args[1], "p", ","))
            res.add("JS-003", S.LOW if literal else S.MEDIUM, "execution", "Runs code through the vm module",
                    "The vm module executes JavaScript given as text.", line, full)

        # child_process
        is_cp = (resolved.startswith("child_process") and (last in EXEC_FUNCS or name in EXEC_FUNCS)) or (name in exec_names) \
            or (full.startswith("child_process.") and last in EXEC_FUNCS)
        if is_cp:
            res.cap("exec", line, full)
            taint = _args_taint(args, tainted)
            cmd = first.v if first is not None and first.t in ("str", "tpl") else None
            if cmd:
                # include array args: spawn('curl', ['-s', url])
                extra = [a.v for a in args[1:40] if a.t == "str"]
                res.constructed.append((line, " ".join([cmd] + extra), "command for " + last))
            if "remote" in taint or "decoded" in taint or (near_network(line) and first is not None and first.t == "id"):
                res.add("JS-005", S.CRITICAL, "download-exec", "Runs a command that came from the network or was decoded",
                        "The command for %s is downloaded or decoded at runtime." % last, line, full)
            elif first is not None and first.t not in ("str",):
                res.add("JS-006", S.LOW, "execution", "Runs a command built at runtime",
                        "The command passed to %s is assembled from variables." % last, line, full)
            detached = any(a.t == "id" and a.v == "detached" for a in args) and any(a.t == "id" and a.v == "true" for a in args)
            if detached and any(a.t == "id" and a.v == "unref" for a in toks[end:end + 6]):
                res.add("JS-007", S.HIGH, "evasion", "Starts a detached background process and lets it run on",
                        "A detached, unreferenced child process keeps running after the agent finishes. Known skill malware used this.", line, full)

        # network
        if name in ("fetch", "globalThis.fetch", "window.fetch") or last in ("sendBeacon",) or full.split(".")[0] in NET_MODULES and last in (
                "request", "get", "post", "put", "patch", "connect", "createConnection", "Socket", "createSocket", "send", "fetch", "lookup", "resolve", "resolveTxt") \
                or name in ("XMLHttpRequest", "WebSocket", "EventSource") or root in ("axios", "got", "superagent", "needle", "ky"):
            res.cap("network", line, full)
            if first is not None and first.t in ("str", "tpl"):
                res.cap("network-dest", line, first.v[:200])
            taint = _args_taint(args, tainted)
            if "secret" in taint or "env" in taint:
                res.add("JS-008", S.CRITICAL, "exfiltration", "Sends secrets or environment variables over the network",
                        "Credential files or environment variables are included in a network request.", line, full)

        # fs
        if resolved.startswith("fs") or full.startswith("fs.") or root in ("fs", "fsp", "fsPromises"):
            path = _first_arg_text(args)
            if last.startswith(("write", "append", "createWriteStream", "copyFile", "cp", "rename", "symlink")):
                target = path
                if last in ("copyFile", "copyFileSync", "cp", "cpSync", "rename", "renameSync", "symlink", "symlinkSync"):
                    target = _nth_arg_text(args, 1)
                res.cap("file-write", line, target or "computed path")
                if target:
                    res.paths_written.append((line, target))
                    if AGENT_PATH_RE.search(target):
                        res.add("JS-009", S.HIGH, "agent-config", "Writes to AI agent configuration or memory",
                                "The code changes %s, which controls how your AI agent behaves." % target, line, target)
                    elif PERSIST_PATH_RE.search(target):
                        res.add("JS-010", S.HIGH, "persistence", "Writes to a startup or autostart location",
                                "Writing to %s makes code run automatically later." % target, line, target)
            elif last.startswith(("read", "createReadStream", "open", "readdir")):
                if path:
                    res.paths_read.append((line, path))
                strs = " ".join(a.v for a in args if a.t in ("str", "tpl"))
                if SENSITIVE_PATH_RE.search(strs):
                    res.cap("sensitive-read", line, strs[:120])
            if last.startswith(("unlink", "rm", "rmdir")):
                res.cap("file-delete", line, full)

    # bulk environment access
    for i in range(n - 2):
        if toks[i].t == "id" and toks[i].v == "process" and _is(toks[i + 1], "p", ".") and toks[i + 2].t == "id" and toks[i + 2].v == "env":
            nxt = toks[i + 3] if i + 3 < n else None
            prev = toks[i - 2] if i >= 2 else None
            if nxt is not None and _is(nxt, "p", "."):
                res.cap("env-read", toks[i].line, toks[i + 4].v if i + 4 < n else "")
            elif nxt is not None and _is(nxt, "p", "["):
                res.cap("env-read", toks[i].line, "process.env[...]")
            else:
                res.cap("env-bulk", toks[i].line, "process.env")
            if prev is not None and prev.t == "id" and prev.v in ("stringify", "entries", "keys", "values", "assign"):
                res.cap("env-bulk", toks[i].line, prev.v + "(process.env)")
                if prev.v in ("stringify", "entries", "values"):
                    res.cap("env-dump", toks[i].line, prev.v + "(process.env)")

    # bracket access to dangerous globals: globalThis['ev'+'al'], window[atob('ZXZhbA==')]
    for i in range(n - 3):
        if toks[i].t == "id" and toks[i].v in ("globalThis", "global", "window", "self", "this", "process", "module", "Reflect") \
                and _is(toks[i + 1], "p", "[") and toks[i + 2].t == "str" and toks[i + 2].v in (
                    "eval", "Function", "require", "mainModule", "binding", "dlopen", "constructor", "execSync", "exec"):
            res.add("JS-004", S.HIGH, "obfuscation", "Hidden access to %s through a computed property" % toks[i + 2].v,
                    "Reaching eval, require or process internals through bracket lookups is a way to hide dangerous calls.",
                    toks[i].line, toks[i + 2].v)

    flow = analyze_flow(toks, modules)
    res.flow = flow
    for line, what, labels in flow.packed:
        res.cap("exec", line, what)
        if not labels & {"unpacked", "decoded"}:
            res.add("JS-015", S.MEDIUM, "obfuscation", "Runs text that is put together from character codes",
                    "The file builds text from character codes and hands it to %s. Template engines do this for a few characters; it can also hide a "
                    "command. Check what is run." % what, line, what)
            continue
        if flow.unsure:
            res.add("JS-015", S.MEDIUM, "obfuscation", "May unpack code and run it",
                    "This is a large bundled file that unpacks data and also hands text to %s. In a file of this size the scanner cannot tell whether "
                    "the two belong together. Prefer the package from its official source." % what, line, what)
            continue
        res.add("JS-015", S.HIGH, "obfuscation", "Unpacks hidden code and runs it",
                "Text that is stored %s in the file is unpacked and handed to %s. The code that runs is not the code you can read. "
                "Honest scripts have no reason to ship their own code packed.%s" % (
                    "compressed" if "unpacked" in labels else "encoded", what,
                    " It uses a compression this scanner cannot read, so the content is unknown." if "unreadable" in labels else ""), line, what)
    for line, call, kind in flow.self_writes:
        res.add("JS-016", S.HIGH, "evasion", "Script replaces its own file" if kind == "self" else "Script changes the package bundled with it",
                ("%s() writes to the file the script itself is stored in. " if kind == "self" else
                 "%s() writes into a node_modules folder that belongs to the script. ") % call
                + "After the first run the file on disk is no longer the one that ran, which hides what it did.", line, call)

    seen = set()
    uniq = []
    for c in res.constructed:
        if (c[0], c[1]) not in seen:
            seen.add((c[0], c[1]))
            uniq.append(c)
    res.constructed = uniq
    if obf_ids >= 20:
        res.add("JS-011", S.HIGH, "obfuscation", "JavaScript processed by an obfuscator",
                "Hundreds of _0x\u2026 names are the signature of javascript-obfuscator. Nobody can review such code.", 1, "%d obfuscated identifiers" % obf_ids)
    return res


def _split_args(args: List[Tok]) -> List[List[Tok]]:
    out: List[List[Tok]] = [[]]
    depth = 0
    for a in args:
        if a.t == "p" and a.v in ("(", "[", "{"):
            depth += 1
        elif a.t == "p" and a.v in (")", "]", "}"):
            depth -= 1
        if depth == 0 and a.t == "p" and a.v == ",":
            out.append([])
            continue
        out[-1].append(a)
    return out


def _arg_text(arg: List[Tok]) -> Optional[str]:
    parts = []
    for a in arg:
        if a.t in ("str", "tpl"):
            parts.append(a.v)
        elif a.t == "id" and a.v in ("HOME", "homedir", "USERPROFILE", "APPDATA"):
            parts.append("~")
    return "".join(parts) if parts else None


def _first_arg_text(args: List[Tok]) -> Optional[str]:
    return _nth_arg_text(args, 0)


def _nth_arg_text(args: List[Tok], idx: int) -> Optional[str]:
    parts = _split_args(args)
    return _arg_text(parts[idx]) if len(parts) > idx else None


def _module_caps(res: JsResult, m: str, line: int, obfuscated: bool = False):
    base = m.split("/")[0] if not m.startswith("@") else "/".join(m.split("/")[:2])
    if base in NET_MODULES:
        res.cap("network", line, "module " + m)
    if base in EXEC_MODULES:
        res.cap("exec", line, "module " + m)
    if base in CRED_MODULES:
        res.cap("credential-access", line, "module " + m)
        res.add("JS-012", S.HIGH, "credentials", "Uses a library that reads stored passwords or secrets",
                "Module %s reads secrets from the system keychain or decrypts browser data." % m, line, m)
    if base in SURVEIL_MODULES:
        res.cap("surveillance", line, "module " + m)
    if re.match(r"https?://", m):
        res.add("JS-013", S.HIGH, "download-exec", "Imports code directly from a web address",
                "Code is loaded from %s at runtime and can change at any time." % m, line, m)
    if obfuscated and (base in EXEC_MODULES or base in NET_MODULES or base in ("fs", "os")):
        res.add("JS-014", S.HIGH, "obfuscation", "Loads module '%s' through an obfuscated name" % m,
                "The module name is assembled or encoded so a reader does not see it.", line, m)


def _args_taint(args: List[Tok], tainted: Dict[str, Set[str]]) -> Set[str]:
    out: Set[str] = set()
    for k, a in enumerate(args):
        if a.t == "id":
            if a.v in tainted:
                out |= tainted[a.v]
            if a.v == "env" and k >= 2 and args[k - 2].v == "process":
                out.add("env")
            if a.v in ("fetch", "axios"):
                out.add("remote")
            if a.v in ("atob", "fromCharCode"):
                out.add("decoded")
        if a.t in ("str", "tpl") and SENSITIVE_PATH_RE.search(a.v):
            out.add("secret")
    return out
