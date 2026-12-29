"""Follows packed text through a JavaScript file.

Two questions are answered from the token list of jsscan:

* Does text that was decoded or decompressed reach something that runs it (eval, Function, the vm
  module, a data: import, an interpreter started as a child process)? Unpacking alone is ordinary.
* Does the script write to its own file, or to the package bundled next to it?

This is not an interpreter. Names are followed through assignments, destructuring, returned values,
parameters of local functions and callbacks. Nothing is executed.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple

DECOMPRESS = {"inflateRawSync", "inflateRaw", "inflateSync", "inflate", "gunzipSync", "gunzip", "unzipSync", "unzip", "ungzip",
              "brotliDecompressSync", "brotliDecompress", "zstdDecompressSync", "zstdDecompress", "decompressSync", "decompress",
              "createInflateRaw", "createInflate", "createGunzip", "createUnzip", "createBrotliDecompress", "DecompressionStream"}
UNREADABLE = {"brotliDecompressSync", "brotliDecompress", "createBrotliDecompress", "zstdDecompressSync", "zstdDecompress"}
DECODE = {"atob", "fromCharCode", "fromCodePoint"}
_ENCODINGS = {"base64", "base64url", "hex"}
_EVAL = {"eval", "Function", "AsyncFunction", "GeneratorFunction"}
_VM = {"runInThisContext", "runInNewContext", "runInContext", "compileFunction", "Script", "SourceTextModule"}
_GLOBALS = {"globalThis", "window", "global", "self"}
_CP = {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"}
_INTERPRETER_RE = re.compile(r"(?:^|[/\\\s])(?:node|nodejs|deno|bun|bash|sh|zsh|dash|python[\d.]*|pwsh|powershell|cmd|perl|ruby|php|osascript)(?:\.exe)?(?:\s|$)", re.I)
_WRITE = {"writeFile": 0, "writeFileSync": 0, "appendFile": 0, "appendFileSync": 0, "createWriteStream": 0, "outputFile": 0, "outputFileSync": 0,
          "copyFile": 1, "copyFileSync": 1, "cp": 1, "cpSync": 1, "rename": 1, "renameSync": 1, "unlink": 0, "unlinkSync": 0, "rm": 0, "rmSync": 0,
          "truncate": 0, "truncateSync": 0}
_SELF_WRAP = {"fileURLToPath", "URL", "new", "resolve", "normalize", "realpathSync", "realpath", "String", "toString", "path", "url", "fs", "await",
              "pathname", "href", "import", "meta", "process", "argv", "require", "main", "module", "filename"}
_OPEN, _CLOSE = ("(", "[", "{"), (")", "]", "}")
MAX_SPAN = 600
NEAR = 700  # one- and two-letter names are reused all over minified files: only follow them over this many tokens
KEYWORDS = {"const", "let", "var", "return", "await", "async", "function", "new", "if", "else", "for", "while", "typeof", "true", "false",
            "null", "undefined", "try", "catch", "export", "default", "class", "this", "in", "of", "throw", "void", "import", "from"}


class Flow:
    __slots__ = ("packed", "unreadable", "self_writes", "cross", "exports_packed")

    def __init__(self):
        self.packed: List[Tuple[int, str, Set[str]]] = []  # line, what runs it, labels
        self.unreadable: List[Tuple[int, str]] = []
        self.self_writes: List[Tuple[int, str, str]] = []  # line, call, "self" or "package"
        self.cross: List[Tuple[int, str, str]] = []  # line, what runs it, local module the text came from
        self.exports_packed = False


def _p(t, v: str) -> bool:
    return t.t == "p" and t.v == v


def callee(toks, i: int) -> Tuple[str, int]:
    """Name of the call whose '(' is at i, e.g. 'cp.exec' or 'eval', and the index just before the name."""
    parts = []
    k = i - 1
    if k >= 0 and _p(toks[k], "?."):
        k -= 1
    # (0, eval)(code) and (eval)(code)
    if k >= 2 and _p(toks[k], ")") and toks[k - 1].t == "id" and (_p(toks[k - 2], "(") or _p(toks[k - 2], ",")):
        j = k - 2
        while j > 0 and k - j < 8 and not _p(toks[j], "("):
            j -= 1
        if _p(toks[j], "(") and not (j > 0 and toks[j - 1].t == "id" and toks[j - 1].v not in KEYWORDS):
            return toks[k - 1].v, j - 1
    while k >= 0:
        if toks[k].t == "id":
            parts.append(toks[k].v)
            if k - 1 >= 0 and (_p(toks[k - 1], ".") or _p(toks[k - 1], "?.")):
                k -= 2
                if k >= 0 and toks[k].t != "id" and not _p(toks[k], "]"):
                    parts.append("")  # method of an expression: "().name"
                    break
                continue
            k -= 1
            break
        if _p(toks[k], "]") and k - 2 >= 0 and toks[k - 1].t == "str" and _p(toks[k - 2], "["):
            parts.append(toks[k - 1].v)
            k -= 3
            if k >= 0 and toks[k].t == "id":
                continue
            break
        break
    return ".".join(reversed(parts)), k


def _close(toks, i: int, limit: int = 4000) -> int:
    depth = 0
    end = min(len(toks), i + limit)
    for j in range(i, end):
        if toks[j].t == "p":
            if toks[j].v in _OPEN:
                depth += 1
            elif toks[j].v in _CLOSE:
                depth -= 1
                if depth <= 0:
                    return j
    return end - 1


def _split(toks, a: int, b: int) -> List[Tuple[int, int]]:
    """Top-level comma separated parts of toks[a:b] as index ranges."""
    out, depth, start = [], 0, a
    for j in range(a, b):
        if toks[j].t == "p":
            v = toks[j].v
            if v in _OPEN:
                depth += 1
            elif v in _CLOSE:
                depth -= 1
            elif v == "," and depth == 0:
                out.append((start, j))
                start = j + 1
    if start < b:
        out.append((start, b))
    return out


class _Analysis:
    def __init__(self, toks, modules: Dict[str, str]):
        self.toks = toks
        self.modules = modules
        self.names: Dict[str, List[Tuple[int, Set[str]]]] = {}
        self.alias: Dict[str, str] = {}  # local name -> dangerous function it stands for
        self.orig: Dict[str, str] = {}  # import { a as b }: b -> a
        self.funcs: Dict[str, List[str]] = {}  # local function -> parameter names
        self.selfs: Set[str] = set()
        self.dirs: Set[str] = set()
        self.assigns: List[Tuple[int, List[str], int, int]] = []
        self.changed = False
        self.calls = [i for i, t in enumerate(toks) if t.t == "p" and t.v == "(" and i]

    # ---------------------------------------------------------------- names
    def mark(self, name: str, at: int, labels: Set[str]):
        if not labels or name in KEYWORDS:
            return
        lst = self.names.setdefault(name, [])
        for a, have in lst:
            if a == at:
                if not labels <= have:
                    have |= labels
                    self.changed = True
                return
        if len(lst) < 60:
            lst.append((at, set(labels)))
            self.changed = True

    def lookup(self, name: str, at: int) -> Set[str]:
        out: Set[str] = set()
        for a, labels in self.names.get(name, ()):
            if len(name) > 2 or abs(at - a) <= NEAR:
                out |= labels
        return out

    def labels(self, a: int, b: int) -> Set[str]:
        """What the expression toks[a:b] is made of."""
        toks = self.toks
        out: Set[str] = set()
        if b - a >= 2 and toks[b - 1].v in ("length", "byteLength", "size") and _p(toks[b - 2], "."):
            return out  # a number
        j = a
        while j < b:
            t = toks[j]
            if t.t != "id":
                if t.t == "str" and t.esc == 2 and len(t.v) >= 8:  # already decoded by the constant folder
                    out.add("decoded")
                j += 1
                continue
            prev = toks[j - 1] if j else None
            nxt = toks[j + 1] if j + 1 < len(toks) else None
            member = prev is not None and prev.t == "p" and prev.v in (".", "?.")
            name = self.orig.get(t.v, t.v)
            if name in DECOMPRESS and nxt is not None and nxt.t == "p" and nxt.v in ("(", ",", ")") and (name not in ("decompress", "inflate", "unzip") or nxt.v == "("):
                out.add("unpacked")
                if name in UNREADABLE:
                    out.add("unreadable")
            elif name in DECODE and nxt is not None and nxt.t == "p":
                out.add("decoded")
            elif t.v == "from" and member and nxt is not None and _p(nxt, "("):
                end = _close(toks, j + 1)
                parts = _split(toks, j + 2, end)
                if len(parts) > 1 and any(toks[x].t == "str" and toks[x].v.lower() in _ENCODINGS for x in range(*parts[1])):
                    out.add("decoded")
            elif t.v in ("import", "require") and nxt is not None and _p(nxt, "(") and j + 2 < len(toks) and toks[j + 2].t == "str" and toks[j + 2].v.startswith("."):
                out.add("from:" + toks[j + 2].v)
            elif not member and not (nxt is not None and _p(nxt, ":") and prev is not None and prev.t == "p" and prev.v in ("{", ",")):
                if t.v in self.names:
                    if not (nxt is not None and nxt.t == "p" and nxt.v in (".", "?.") and j + 2 < len(toks) and toks[j + 2].v in ("length", "byteLength", "size")):
                        out |= self.lookup(t.v, j)
            j += 1
        return out

    # ---------------------------------------------------------------- structure
    def rhs_end(self, i: int) -> int:
        toks = self.toks
        depth = 0
        end = min(len(toks), i + MAX_SPAN)
        for j in range(i, end):
            t = toks[j]
            if t.t == "p":
                if t.v in _OPEN:
                    depth += 1
                elif t.v in _CLOSE:
                    depth -= 1
                    if depth < 0:
                        return j
                elif depth == 0 and t.v in (";", ","):
                    return j
            if depth == 0 and j > i and t.line > toks[j - 1].line:
                # a new line ends the statement unless an operator continues it
                last = toks[j - 1]
                if t.t != "p" and not (last.t == "p" and last.v not in _CLOSE) and not (last.t == "id" and last.v in ("await", "new", "return")):
                    return j
        return end

    def collect(self):
        toks, n = self.toks, len(self.toks)
        for i in range(1, n - 1):
            t = toks[i]
            if t.t == "id" and t.v == "as" and toks[i - 1].t == "id" and toks[i + 1].t == "id":
                self.orig[toks[i + 1].v] = toks[i - 1].v
            if t.t == "id" and t.v == "function" and toks[i + 1].t == "id" and i + 2 < n and _p(toks[i + 2], "("):
                self.function(toks[i + 1].v, i + 2)
            if t.t == "id" and t.v == "from" and toks[i + 1].t == "str" and toks[i + 1].v.startswith("."):
                k = i - 1
                while k >= 0 and i - k < 200 and not (toks[k].t == "id" and toks[k].v == "import"):
                    if toks[k].t == "id" and toks[k].v not in ("as", "type"):
                        self.mark(toks[k].v, i, {"from:" + toks[i + 1].v})
                    k -= 1
            if not (t.t == "p" and t.v == "="):
                continue
            names: List[str] = []
            left = toks[i - 1]
            if left.t == "id":
                if i >= 4 and _p(toks[i - 2], ":") and toks[i - 3].t == "id" and toks[i - 4].t == "id" and toks[i - 4].v in ("const", "let", "var"):
                    names = [toks[i - 3].v]  # TypeScript annotation
                elif i >= 3 and toks[i - 2].t == "p" and toks[i - 2].v == ".":
                    names = [left.v] if toks[i - 3].v == "this" else ([toks[i - 3].v] if toks[i - 3].t == "id" else [])
                    if names == ["module"] or names == ["exports"]:
                        names = ["module.exports"]
                else:
                    names = [left.v]
            elif left.t == "p" and left.v in ("}", "]"):
                k, depth = i - 1, 0
                while k >= 0 and i - k < 200:
                    if toks[k].t == "p" and toks[k].v in ("}", "]"):
                        depth += 1
                    elif toks[k].t == "p" and toks[k].v in ("{", "["):
                        depth -= 1
                        if depth == 0:
                            break
                    elif toks[k].t == "id":
                        if k + 2 < n and _p(toks[k + 1], ":") and toks[k + 2].t == "id":
                            self.orig.setdefault(toks[k + 2].v, toks[k].v)
                        else:
                            names.append(toks[k].v)
                    k -= 1
                if left.v == "]" and k >= 1 and toks[k - 1].t == "id" and toks[k - 1].v not in KEYWORDS:
                    names = [toks[k - 1].v]
            end = self.rhs_end(i + 1)
            fn = self.function_value(i + 1, end)
            if fn is not None:
                for nm in names:
                    self.function(nm, fn)
                continue
            if names:
                self.assigns.append((i, names, i + 1, end))
                if len(names) == 1:
                    self.collect_alias(names[0], i + 1, end)

    def function_value(self, a: int, b: int) -> Optional[int]:
        """Index of the parameter list if toks[a:b] is a function, else None."""
        toks = self.toks
        j = a
        while j < b and toks[j].t == "id" and toks[j].v in ("async", "function"):
            j += 1
        if j < b and j > a and toks[j - 1].v == "function" and toks[j].t == "id":
            j += 1
        if j < b and _p(toks[j], "("):
            c = _close(toks, j)
            if toks[j - 1].v == "function" or (j - 2 >= a and toks[j - 2].v == "function") or (c + 1 < len(toks) and _p(toks[c + 1], "=>")):
                return j
        if j + 1 < b and toks[j].t == "id" and _p(toks[j + 1], "=>"):
            return j
        return None

    def function(self, name: str, i: int):
        """Remember parameters and the returned expressions of a function whose parameter list starts at i."""
        toks, n = self.toks, len(self.toks)
        if _p(toks[i], "("):
            c = _close(toks, i)
            params = []
            for a, b in _split(toks, i + 1, c):
                ids = [toks[k].v for k in range(a, b) if toks[k].t == "id"]
                params.append(ids[0] if ids else "")
        else:
            c, params = i, [toks[i].v]
        self.funcs[name] = params
        j = c + 1
        while j < n and j < c + 12 and not (toks[j].t == "p" and toks[j].v in ("{", "=>")):
            j += 1  # return type
        if j < n and _p(toks[j], "=>"):
            j += 1
            if j < n and not _p(toks[j], "{"):
                self.assigns.append((j, [name], j, self.rhs_end(j)))
                return
        if j < n and _p(toks[j], "{"):
            end = _close(toks, j, 6000)
            k = j
            found = 0
            while k < end and found < 40:
                if toks[k].t == "id" and toks[k].v == "return" and k + 1 < end:
                    self.assigns.append((k, [name], k + 1, self.rhs_end(k + 1)))
                    found += 1
                k += 1

    def collect_alias(self, name: str, a: int, b: int):
        ids = [t for t in self.toks[a:b]]
        if not ids or len(ids) > 24:
            return
        last = ids[-1]
        if any(_p(t, "(") for t in ids[-2:]):
            return
        if last.t == "id":
            v = self.orig.get(last.v, last.v)
            if len(ids) <= 5 and (v in ("eval", "Function") or v in _VM) and not any(_p(t, "(") for t in ids):
                self.alias[name] = v
            elif v == "constructor" and len(ids) >= 3:
                self.alias[name] = "Function"

    # ---------------------------------------------------------------- flow
    def spread(self):
        toks = self.toks
        for _ in range(6):
            self.changed = False
            for at, names, a, b in self.assigns:
                lab = self.labels(a, b)
                if lab:
                    for nm in names:
                        self.mark(nm, at, lab)
            for i in self.calls:
                nm = toks[i - 1].v if toks[i - 1].t == "id" else ""
                if not nm:
                    continue
                real = self.orig.get(nm, nm)
                is_then = nm in ("then", "on") and i >= 2 and _p(toks[i - 2], ".")
                if nm in self.funcs and not (i >= 2 and toks[i - 2].t == "id" and toks[i - 2].v == "function"):
                    end = _close(toks, i)
                    for k, (a, b) in enumerate(_split(toks, i + 1, end)[:12]):
                        if k < len(self.funcs[nm]) and self.funcs[nm][k]:
                            lab = self.labels(a, b)
                            if lab:
                                self.mark(self.funcs[nm][k], i, lab)
                elif real in DECOMPRESS or is_then:
                    end = _close(toks, i)
                    parts = _split(toks, i + 1, end)
                    if is_then:
                        k = i
                        depth = 0
                        while k > 0 and i - k < 200:
                            k -= 1
                            if toks[k].t == "p":
                                if toks[k].v in _CLOSE:
                                    depth += 1
                                elif toks[k].v in _OPEN:
                                    depth -= 1
                                    if depth < 0:
                                        break
                                elif toks[k].v == ";" and depth == 0:
                                    break
                        lab = self.labels(k, i - 1)
                    else:
                        lab = {"unpacked"} | ({"unreadable"} if real in UNREADABLE else set())
                    if not lab or not parts:
                        continue
                    a, b = parts[-1] if not is_then else parts[-1 if nm == "on" else 0]
                    fn = self.function_value(a, b)
                    if fn is None:
                        if b - a == 1 and toks[a].t == "id" and toks[a].v in self.funcs:
                            for q in self.funcs[toks[a].v]:
                                self.mark(q, i, lab)
                        continue
                    c = _close(toks, fn) if _p(toks[fn], "(") else fn
                    for k in range(fn, c + 1):
                        if toks[k].t == "id":
                            self.mark(toks[k].v, k, lab)
            if not self.changed:
                break

    # ---------------------------------------------------------------- own file
    def is_self(self, a: int, b: int) -> Optional[str]:
        """'self' if the expression is the path of this very file, 'dir' if it is built from its folder."""
        toks = self.toks
        atom = folder = other = False
        j = a
        while j < b:
            t = toks[j]
            if t.t in ("str", "tpl", "num", "re"):
                if not (t.t == "num" and j >= 2 and toks[j - 2].v == "argv"):
                    other = True
            elif t.t == "id":
                nxt = [x.v for x in toks[j + 1:j + 5]]
                if t.v == "__filename" or t.v in self.selfs:
                    atom = True
                elif t.v == "import" and nxt[:2] == [".", "meta"] and len(nxt) == 4 and nxt[3] in ("url", "filename"):
                    atom = True
                    j += 4
                elif t.v == "import" and nxt[:4] == [".", "meta", ".", "dirname"] or t.v == "__dirname" or t.v in self.dirs:
                    folder = True
                    j += 4 if t.v == "import" else 0
                elif t.v == "process" and nxt == [".", "argv", "[", "1"] or t.v in ("require", "module") and "filename" in nxt:
                    atom = True
                elif t.v == "dirname":
                    folder = True
                elif t.v not in _SELF_WRAP:
                    other = True
            elif t.t == "p" and t.v in ("+", "?", "=>", "{", "||", "&&", "??"):
                other = True
            j += 1
        if atom and not folder and not other:
            return "self"
        if atom or folder:
            return "dir"
        return None

    def own_paths(self):
        for _ in range(3):
            for _, names, a, b in self.assigns:
                if len(names) != 1 or b - a > 40:
                    continue
                k = self.is_self(a, b)
                if k == "self":
                    self.selfs.add(names[0])
                elif k == "dir":
                    self.dirs.add(names[0])


def analyze_flow(toks, modules: Dict[str, str]) -> Flow:
    res = Flow()
    words = {t.v for t in toks if t.t == "id"}
    writes = bool(words & set(_WRITE))
    has_self = bool(words & {"__filename", "__dirname", "meta", "argv", "filename"})
    packs = bool(words & (DECOMPRESS | DECODE)) or any(t.t == "str" and t.esc == 2 for t in toks) or ("from" in words and any(t.t == "str" and t.v.lower() in _ENCODINGS for t in toks))
    local = any(t.t == "str" and t.v.startswith("./") for t in toks) and bool(words & (_EVAL | _VM | {"_compile"}))
    if not (packs or local or (writes and has_self)):
        return res
    an = _Analysis(toks, modules)
    an.collect()
    if packs or local:
        an.spread()
    n = len(toks)

    def hit(line: int, what: str, labels: Set[str]):
        if labels & {"unpacked", "decoded"}:
            res.packed.append((line, what, labels))
        else:
            for lb in labels:
                if lb.startswith("from:"):
                    res.cross.append((line, what, lb[5:]))

    written: Set[str] = set()
    if packs or local:
        for i in an.calls:
            name, before = callee(toks, i)
            last = name.rsplit(".", 1)[-1]
            root = name.split(".", 1)[0]
            line = toks[i].line
            if not name and not (toks[i - 1].t == "id"):
                continue
            end = None
            real = an.orig.get(last, last)
            target = an.alias.get(name) or (real if real in _EVAL and (name == last or root in _GLOBALS) else None)
            if target is None and real in _VM and (modules.get(root) == "vm" or (modules.get(root) or "").startswith("vm.") or root == "vm" or "." in name):
                target = real
            if target is None and last == "_compile":
                target = "module._compile"
            if target is None and last == "constructor" and "." in name:
                target = "Function"
            if target is None and last in ("call", "apply") and "." in name:
                owner = name.split(".")[-2]
                if owner in ("eval", "Function") or owner in an.alias:
                    target = owner
            if target is not None:
                end = _close(toks, i)
                lab = an.labels(i + 1, end)
                if lab:
                    hit(line, "%s()" % target, lab)
                continue
            if name in ("import", "require") or last in ("Worker",):
                end = _close(toks, i)
                parts = _split(toks, i + 1, end)
                if not parts:
                    continue
                a, b = parts[0]
                lab = an.labels(a, b)
                data = any(toks[k].t in ("str", "tpl") and re.match(r"\s*data:[^,]{0,80}(?:javascript|ecmascript|typescript|wasm)", toks[k].v, re.I) for k in range(a, b))
                if data and any(";base64," in toks[k].v[:200] and len(toks[k].v) > 60 for k in range(a, b) if toks[k].t in ("str", "tpl")):
                    lab = lab | {"decoded"}
                if data and lab:
                    hit(line, "%s('data:...')" % last, lab)
                elif last == "Worker" and lab & {"unpacked", "decoded"} and any(toks[k].v == "eval" for k in range(a, end)):
                    hit(line, "new Worker()", lab)
                elif written and _key(toks, a, b) in written:
                    hit(line, "%s() of a file it unpacked" % last, {"unpacked"})
                continue
            if real in _WRITE and _WRITE[real] == 0 and packs:
                end = _close(toks, i)
                parts = _split(toks, i + 1, end)
                if len(parts) > 1 and an.labels(*parts[1]) & {"unpacked", "decoded"}:
                    written.add(_key(toks, *parts[0]))
                continue
            if real in _CP and ((modules.get(root) or "").startswith("child_process") or root in ("child_process", "cp")):
                end = _close(toks, i)
                parts = _split(toks, i + 1, end)
                if not parts:
                    continue
                a, b = parts[0]
                first = an.labels(a, b) & {"unpacked", "decoded"}
                cmd = " ".join(toks[k].v for k in range(a, b))
                interp = "execPath" in cmd or bool(_INTERPRETER_RE.search(cmd)) or real == "fork"
                rest = an.labels(b, end) & {"unpacked", "decoded"} if interp else set()
                if first or rest:
                    hit(line, "%s()" % real, first | rest)
                elif written and (_key(toks, a, b) in written or interp and any(toks[k].t in ("id", "str") and toks[k].v in written for k in range(a, end))):
                    hit(line, "%s() of a file it unpacked" % real, {"unpacked"})
                continue
            if last in UNREADABLE or real in UNREADABLE:
                res.unreadable.append((line, real))
        for i in range(n - 1):
            if toks[i].t == "id" and toks[i].v == "export" and i + 2 < n:
                for k in range(i + 1, min(n, i + 60)):
                    if toks[k].t == "id" and toks[k].v not in KEYWORDS:
                        if an.lookup(toks[k].v, k) & {"unpacked", "decoded"}:
                            res.exports_packed = True
                        if not _p(toks[i + 1], "{"):
                            break
                    elif _p(toks[k], "}") or _p(toks[k], ";"):
                        break
        if an.lookup("module.exports", 0) & {"unpacked", "decoded"}:
            res.exports_packed = True
    if writes and has_self:
        an.own_paths()
        for i in an.calls:
            name, _ = callee(toks, i)
            last = name.rsplit(".", 1)[-1]
            real = an.orig.get(last, last)
            if real not in _WRITE:
                continue
            root = name.split(".", 1)[0]
            if real in ("cp", "rm", "rename", "unlink", "truncate") and not (modules.get(root, root).startswith(("fs", "node:fs")) or root in ("fs", "fsp", "fsPromises")):
                continue
            parts = _split(toks, i + 1, _close(toks, i))
            k = _WRITE[real]
            if len(parts) <= k:
                continue
            a, b = parts[k]
            kind = an.is_self(a, b)
            if kind == "self":
                res.self_writes.append((toks[i].line, real, "self"))
            elif kind == "dir" and any(t.t in ("str", "tpl") and re.search(r"(?:^|[/\\])node_modules(?:[/\\]|$)", t.v) for t in toks[a:b]):
                res.self_writes.append((toks[i].line, real, "package"))
    return res


def _key(toks, a: int, b: int) -> str:
    """A comparable form of a path expression, without the usual wrappers."""
    return "".join(t.v for t in toks[a:b] if not (t.t == "id" and t.v in ("pathToFileURL", "href", "await", "String", "toString")) and not (t.t == "p" and t.v in ("(", ")", ".", "?.")))
