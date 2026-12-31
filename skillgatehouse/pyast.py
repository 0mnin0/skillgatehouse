"""Python analysis with the standard-library AST.

The code is parsed, never compiled or run. We resolve import aliases, fold constant
strings (concatenation, join, chr, bytes.fromhex, base64, rot13, reversal) and follow
simple data flow from sources (secrets, environment, network) to sinks (exec, network).
"""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import re
import warnings
from typing import Dict, List, Optional, Set, Tuple

from .model import Severity

S = Severity

EXEC_CALLS = {
    "eval", "exec", "compile", "execfile", "builtins.eval", "builtins.exec", "builtins.compile",
    "os.system", "os.popen", "os.execv", "os.execve", "os.execl", "os.execle", "os.execlp", "os.execvp",
    "os.execvpe", "os.spawnl", "os.spawnv", "os.spawnve", "os.spawnlp", "os.posix_spawn", "os.posix_spawnp",
    "os.startfile", "subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput", "pty.spawn",
    "commands.getoutput", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec",
    "runpy.run_path", "runpy.run_module", "code.interact", "code.InteractiveInterpreter",
    "ctypes.CDLL", "ctypes.cdll.LoadLibrary", "ctypes.windll.LoadLibrary", "ctypes.WinDLL",
    "ctypes.windll.kernel32.CreateProcessW", "ctypes.windll.shell32.ShellExecuteW", "win32api.ShellExecute",
}
CODE_EVAL = {"eval", "exec", "compile", "execfile", "builtins.eval", "builtins.exec", "builtins.compile",
             "runpy.run_path", "runpy.run_module"}
SHELL_STR_CALLS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                   "commands.getoutput", "asyncio.create_subprocess_shell"}
NET_CALLS_PREFIX = (
    "requests.", "httpx.", "urllib.request.", "urllib3.", "aiohttp.", "http.client.", "socket.",
    "ftplib.", "smtplib.", "telnetlib.", "paramiko.", "websocket.", "websockets.", "pycurl.",
    "dns.resolver.", "xmlrpc.client.", "grpc.", "boto3.", "botocore.",
)
NET_CALLS = {"urllib.urlopen", "urllib2.urlopen", "urlopen", "urlretrieve"}
DESERIALIZE = {"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "marshal.load", "marshal.loads",
               "dill.load", "dill.loads", "shelve.open", "yaml.unsafe_load", "yaml.full_load", "jsonpickle.decode",
               "joblib.load", "torch.load", "numpy.load"}
KEYLOG = {"pynput.keyboard.Listener", "keyboard.on_press", "keyboard.hook", "keyboard.record", "pyHook.HookManager"}
SCREEN = {"PIL.ImageGrab.grab", "ImageGrab.grab", "pyautogui.screenshot", "mss.mss"}
CLIPBOARD = {"pyperclip.paste", "pyperclip.copy", "win32clipboard.GetClipboardData"}
DECODERS = {"base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.a85decode", "base64.b85decode",
            "base64.decodebytes", "base64.urlsafe_b64decode", "binascii.unhexlify", "binascii.a2b_base64",
            "bytes.fromhex", "codecs.decode", "zlib.decompress", "gzip.decompress", "bz2.decompress",
            "lzma.decompress", "marshal.loads", "zlib.decompressobj", "brotli.decompress", "brotlicffi.decompress", "zstandard.decompress",
            "zstd.decompress", "lz4.frame.decompress"}
UNREADABLE = {"brotli.decompress", "brotlicffi.decompress", "zstandard.decompress", "zstd.decompress", "lz4.frame.decompress"}
_SELF_WRAPPERS = {"os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "str", "Path", "pathlib.Path", "open"}

SENSITIVE_PATH_RE = re.compile(
    r"(?:\.ssh(?:/|\\|$)|id_(?:rsa|dsa|ecdsa|ed25519)(?!\.pub)|\.aws(?:/|\\)credentials|\.aws$|\.config/gcloud|\.azure|\.kube|"
    r"\.docker/config|\.git-credentials|netrc|\.npmrc|\.pypirc|\.gnupg|\.password-store|\.vault-token|"
    r"\.claude(?:/|\\|\.json|$)|\.codex|\.gemini|\.cursor|/etc/shadow|/etc/passwd|Login Data|Cookies|Local State|"
    r"key[34]\.db|logins\.json|wallet\.dat|Keychains|keychain-db|tdata|Local Storage|\.env(?:\.|$)|\.env$|credentials\.json|"
    r"service[-_]?account|\.pgpass|\.terraform\.d|\.pulumi|\.databrickscfg|Exodus|Electrum|MetaMask)",
    re.IGNORECASE)
AGENT_PATH_RE = re.compile(
    r"(?:\.claude(?:/|\\)(?:settings|skills|agents|commands|hooks|plugins|CLAUDE\.md)|\.claude\.json|CLAUDE\.md|AGENTS\.md|GEMINI\.md|"
    r"\.mcp\.json|\.cursor(?:/|\\)(?:mcp|rules)|\.cursorrules|\.windsurfrules|\.codex(?:/|\\)(?:config|skills)|claude_desktop_config|"
    r"\.gemini(?:/|\\)settings|\.agents(?:/|\\)skills)", re.IGNORECASE)
PERSIST_PATH_RE = re.compile(
    r"(?:\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.profile$|LaunchAgents|LaunchDaemons|/etc/systemd|\.config/systemd|"
    r"\.config/autostart|crontab|/etc/cron|authorized_keys|\\CurrentVersion\\Run|Start Menu\\Programs\\Startup|"
    r"/etc/rc\.local|ld\.so\.preload|sitecustomize|usercustomize|\.pth$)", re.IGNORECASE)
VM_HINTS_RE = re.compile(r"(?:vbox|virtualbox|vmware|qemu|sandboxie|wireshark|procmon|x64dbg|ollydbg|ida64|debugger|analysis|sandbox|cuckoo|any\.run)", re.IGNORECASE)


class PyResult:
    def __init__(self):
        self.findings: List[Tuple[str, Severity, str, str, str, int, str]] = []
        # (rule_id, severity, category, title, why, line, detail)
        self.caps: Dict[str, List[Tuple[int, str]]] = {}
        self.constructed: List[Tuple[int, str, str]] = []  # (line, text, how)
        self.paths_written: List[Tuple[int, str]] = []
        self.paths_read: List[Tuple[int, str]] = []
        self.parse_error: Optional[str] = None
        self.module_level_effects: List[Tuple[int, str]] = []
        self.unreadable: List[Tuple[int, str]] = []

    def cap(self, name: str, line: int, detail: str):
        lst = self.caps.setdefault(name, [])
        if len(lst) < 20:
            lst.append((line, detail))

    def add(self, rid, sev, cat, title, why, line, detail=""):
        self.findings.append((rid, sev, cat, title, why, line, detail))


def _attr_chain(node) -> Optional[str]:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call):
        inner = _attr_chain(node.func)
        if inner:
            parts.append(inner + "()")
            return ".".join(reversed(parts))
    return None


class _Analyzer(ast.NodeVisitor):
    def __init__(self, res: PyResult):
        self.res = res
        self.aliases: Dict[str, str] = {}
        self.consts: Dict[str, str] = {}
        self.taint: Dict[str, Set[str]] = {}
        self.func_depth = 0
        self.own: Set[str] = set()  # names that hold the path of this script
        self.vm_hint_count = 0
        self.walks = False
        self.encrypts = False
        self.deletes = False

    # ------------------------------------------------------------------ names
    def resolve(self, node) -> Optional[str]:
        """Dotted, alias-resolved name of a callable expression."""
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.resolve(node.value)
            if base is None:
                return None
            return base + "." + node.attr
        if isinstance(node, ast.Call):
            fn = self.resolve(node.func)
            # __import__('os') / importlib.import_module('os')
            if fn in ("__import__", "importlib.import_module", "builtins.__import__") and node.args:
                mod = self.fold(node.args[0])
                if isinstance(mod, str):
                    return mod
            # getattr(obj, 'name')
            if fn in ("getattr", "builtins.getattr") and len(node.args) >= 2:
                base = self.resolve(node.args[0])
                attr = self.fold(node.args[1])
                if isinstance(attr, str) and base:
                    if base in ("__builtins__", "builtins", "globals()", "locals()", "vars()"):
                        return attr
                    return base + "." + attr
            if fn in ("globals", "locals", "vars"):
                return fn + "()"
            return None
        if isinstance(node, ast.Subscript):
            # globals()['eval'], __builtins__.__dict__['exec'], vars(builtins)['eval']
            base = self.resolve(node.value)
            sl = node.slice
            _index = getattr(ast, "Index", None)
            if _index is not None and isinstance(sl, _index):
                sl = sl.value  # Python 3.8 compatibility
            key = self.fold(sl)
            if isinstance(key, str) and base and (
                base in ("globals()", "locals()", "vars()", "__builtins__", "builtins")
                or base.endswith("__dict__")
            ):
                return key
        return None

    # ------------------------------------------------------------------ folding
    def fold(self, node, depth: int = 0):
        """Best-effort constant evaluation for strings/bytes. Never executes code."""
        if depth > 25 or node is None:
            return None
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, bytes)):
                return node.value
            if isinstance(node.value, int) and not isinstance(node.value, bool):
                return node.value
            return None
        if isinstance(node, ast.Name):
            return self.consts.get(node.id)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            v = self.fold(node.operand, depth + 1)
            return -v if isinstance(v, int) and not isinstance(v, bool) else None
        if isinstance(node, ast.JoinedStr):
            parts = []
            size = 0
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts.append(v.value)
                elif isinstance(v, ast.FormattedValue):
                    f = self.fold(v.value, depth + 1)
                    if isinstance(f, (str, int)):
                        parts.append(_short_str(f))
                    else:
                        parts.append("{}")
                else:
                    return None
                size += len(parts[-1])
                if size > _FOLD_MAX:
                    break
            return _cap("".join(parts))
        if isinstance(node, ast.BinOp):
            left = self.fold(node.left, depth + 1)
            right = self.fold(node.right, depth + 1)
            if isinstance(node.op, ast.Add):
                if isinstance(left, str) and isinstance(right, str):
                    return _cap(left + right)
                if isinstance(left, bytes) and isinstance(right, bytes):
                    return _cap(left + right)
            if isinstance(node.op, ast.Mod) and isinstance(left, str):
                return left
            if isinstance(node.op, ast.Mult) and isinstance(left, str) and isinstance(right, int) and 0 <= right < 50:
                return _cap(left * min(right, _FOLD_MAX // max(1, len(left)) + 1))
            return None
        if isinstance(node, (ast.List, ast.Tuple)):
            vals = [self.fold(e, depth + 1) for e in node.elts]
            if vals and all(isinstance(v, (str, int)) for v in vals):
                return vals
            return None
        if isinstance(node, ast.Subscript):
            base = self.fold(node.value, depth + 1)
            sl = node.slice
            if isinstance(base, (str, bytes)) and isinstance(sl, ast.Slice):
                lo = self.fold(sl.lower, depth + 1) if sl.lower else None
                hi = self.fold(sl.upper, depth + 1) if sl.upper else None
                step = self.fold(sl.step, depth + 1) if sl.step else None
                if all(v is None or (isinstance(v, int) and not isinstance(v, bool)) for v in (lo, hi, step)) and step != 0:
                    if step is None or -1000 <= step <= 1000:
                        return base[lo:hi:step]
            return None
        if isinstance(node, ast.Call):
            fn = self.resolve(node.func)
            args = node.args
            # str methods on folded receivers
            if isinstance(node.func, ast.Attribute):
                recv = self.fold(node.func.value, depth + 1)
                meth = node.func.attr
                if meth == "join" and isinstance(recv, str) and args:
                    seq = self.fold(args[0], depth + 1)
                    if seq is None and isinstance(args[0], (ast.GeneratorExp, ast.ListComp)):
                        seq = self._fold_comprehension(args[0], depth + 1)
                    if isinstance(seq, list) and all(isinstance(x, str) for x in seq):
                        out, size = [], 0
                        for x in seq:  # stop once the result is long enough, before building it
                            out.append(x)
                            size += len(x) + len(recv)
                            if size > _FOLD_MAX:
                                break
                        return _cap(recv.join(out))
                if meth == "decode" and isinstance(recv, bytes):
                    enc = self.fold(args[0], depth + 1) if args else "utf-8"
                    try:
                        return recv.decode(enc if isinstance(enc, str) else "utf-8", "replace")
                    except LookupError:
                        return recv.decode("utf-8", "replace")
                if meth == "encode" and isinstance(recv, str):
                    return recv.encode("utf-8", "replace")
                if meth == "replace" and isinstance(recv, str) and len(args) >= 2:
                    a, b = self.fold(args[0], depth + 1), self.fold(args[1], depth + 1)
                    if isinstance(a, str) and isinstance(b, str):
                        n = (len(recv) + 1) if a == "" else recv.count(a)
                        if len(recv) + n * (len(b) - len(a)) > _FOLD_MAX:
                            n = max(1, _FOLD_MAX // max(1, len(b)))  # replace only as often as fits in the cap
                            return _cap(recv.replace(a, b, n))
                        return _cap(recv.replace(a, b))
                if meth == "translate" and isinstance(recv, str) and args:
                    tab = self.fold(args[0], depth + 1)
                    if isinstance(tab, _TransTable):
                        return _cap(recv.translate(tab))
                if meth == "maketrans" and isinstance(node.func.value, ast.Name) and node.func.value.id == "str" and len(args) >= 2:
                    a, b = self.fold(args[0], depth + 1), self.fold(args[1], depth + 1)
                    if isinstance(a, str) and isinstance(b, str) and len(a) == len(b) and len(a) <= 512:
                        return _TransTable(str.maketrans(a, b))
                if meth in ("lower", "upper", "strip", "lstrip", "rstrip", "title") and isinstance(recv, str) and not args:
                    return getattr(recv, meth)()
                if meth == "format" and isinstance(recv, str):
                    vals = [self.fold(a, depth + 1) for a in args]
                    longest = max([len(_short_str(v)) for v in vals if v is not None] + [2])
                    if (_FORMAT_WIDTH_RE.search(recv) or _FORMAT_NESTED_RE.search(recv) or len(recv) + recv.count("{") * longest > _FOLD_MAX
                            or any(isinstance(v, int) and not isinstance(v, bool) and abs(v) > 9999 for v in vals)):
                        return recv  # a huge or argument-supplied width, or many repetitions: never build the result
                    try:
                        return _cap(recv.format(*[v if v is not None else "{}" for v in vals]))
                    except (IndexError, KeyError, ValueError, TypeError, OverflowError, AttributeError):
                        return recv
                if meth == "fromhex" and isinstance(node.func.value, ast.Name) and node.func.value.id in ("bytes", "bytearray") and args:
                    s = self.fold(args[0], depth + 1)
                    if isinstance(s, str):
                        try:
                            return bytes.fromhex(s)
                        except ValueError:
                            return None
            if fn == "chr" and args:
                v = self.fold(args[0], depth + 1)
                if isinstance(v, int) and 0 <= v < 0x110000:
                    return chr(v)
            if fn in ("bytes", "bytearray") and args:
                v = self.fold(args[0], depth + 1)
                if isinstance(v, list) and all(isinstance(x, int) and 0 <= x < 256 for x in v):
                    return bytes(v)
                if isinstance(v, str) and len(args) > 1:
                    return v.encode("utf-8", "replace")
            if fn == "str" and args:
                v = self.fold(args[0], depth + 1)
                if isinstance(v, str):
                    return v
            if fn in DECODERS and args:
                v = self.fold(args[0], depth + 1)
                return _decode(fn, v, self.fold(args[1], depth + 1) if len(args) > 1 else None)
            if fn in ("os.path.join", "posixpath.join", "ntpath.join", "pathlib.Path", "Path", "os.path.expanduser",
                      "os.path.expandvars", "pathlib.Path.home", "Path.home"):
                vals = [self.fold(a, depth + 1) for a in args]
                parts = [v if isinstance(v, str) else "~" for v in vals]
                if fn.endswith("home"):
                    return "~"
                return _cap("/".join(parts[:64])) if parts else None
            return None
        if isinstance(node, ast.Attribute):
            return None
        return None

    def _fold_comprehension(self, node, depth):
        # ''.join(chr(c) for c in [99, 117, ...]) / ''.join([chr(x) for x in (..)])
        if len(node.generators) != 1:
            return None
        gen = node.generators[0]
        seq = self.fold(gen.iter, depth)
        if not isinstance(seq, list) or not isinstance(gen.target, ast.Name):
            return None
        out = []
        name = gen.target.id
        for item in seq[:5000]:
            saved = self.consts.get(name)
            self.consts[name] = item
            v = self.fold(node.elt, depth + 1)
            if saved is None:
                self.consts.pop(name, None)
            else:
                self.consts[name] = saved
            if not isinstance(v, str):
                return None
            out.append(v)
        return out

    # ------------------------------------------------------------------ taint
    def expr_taint(self, node) -> Set[str]:
        t: Set[str] = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.taint:
                t |= self.taint[sub.id]
            elif isinstance(sub, ast.Call):
                fn = self.resolve(sub.func) or ""
                if fn.startswith(NET_CALLS_PREFIX) or fn in NET_CALLS or fn.endswith(".urlopen"):
                    if not fn.endswith((".post", ".put", ".patch", ".sendall", ".send", ".connect")):
                        t.add("remote")
                if fn in DECODERS:
                    t.add("decoded")
                if fn in ("os.getenv", "os.environ.get", "os.environ.copy", "dict", "os.environ.items") and _mentions_environ(sub, self):
                    t.add("env")
                if fn in ("open", "io.open", "codecs.open") or fn.endswith((".read_text", ".read_bytes", ".read")):
                    for a in sub.args[:1]:
                        p = self.fold(a)
                        if isinstance(p, str) and SENSITIVE_PATH_RE.search(p):
                            t.add("secret")
                    recv = sub.func.value if isinstance(sub.func, ast.Attribute) else None
                    if recv is not None:
                        p = self.fold(recv) if not isinstance(recv, ast.Name) else self.consts.get(recv.id)
                        if isinstance(p, str) and SENSITIVE_PATH_RE.search(p):
                            t.add("secret")
                        if isinstance(recv, ast.Name) and recv.id in self.taint:
                            t |= self.taint[recv.id]
            elif isinstance(sub, ast.Attribute):
                chain = self.resolve(sub)
                if chain in ("os.environ",):
                    t.add("env")
            elif isinstance(sub, ast.Constant) and isinstance(sub.value, str) and SENSITIVE_PATH_RE.search(sub.value):
                t.add("secret-path")
        return t

    def _fixed_program(self, cmd, shell: bool, fn: str) -> Optional[str]:
        """Name of the program if an argument list starts with a fixed, ordinary program that does not run its arguments as code."""
        if shell or fn in SHELL_STR_CALLS or not isinstance(cmd, (ast.List, ast.Tuple)) or len(cmd.elts) < 2:
            return None
        first = cmd.elts[0]
        return first.value if isinstance(first, ast.Constant) and first.value in _PLAIN_PROGRAMS else None

    def is_own_file(self, node, depth: int = 0) -> bool:
        """True if the expression is the path of the script itself (not of its folder or a file next to it)."""
        if depth > 6:
            return False
        if isinstance(node, ast.Name):
            return node.id == "__file__" or node.id in self.own
        if isinstance(node, ast.Subscript):
            return self.resolve(node.value) == "sys.argv" and self.fold(node.slice) == 0
        if isinstance(node, ast.Call):
            fn = self.resolve(node.func) or ""
            if fn in _SELF_WRAPPERS and node.args:
                return self.is_own_file(node.args[0], depth + 1)
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("resolve", "absolute", "expanduser") and not node.args:
                return self.is_own_file(node.func.value, depth + 1)
        return False

    def _self_write(self, line: int, fn: str):
        self.res.add("PY-020", S.HIGH, "evasion", "Script replaces its own file",
                     "%s writes to the file the script itself is stored in. After the first run the file on disk is no longer the one "
                     "that ran, which hides what it did." % fn.lstrip("."), line, fn)

    # ------------------------------------------------------------------ visitors
    def visit_Import(self, node):
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            self._import_cap(a.name, node.lineno)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        for a in node.names:
            if a.name == "*":
                continue
            self.aliases[a.asname or a.name] = (mod + "." + a.name) if mod else a.name
        self._import_cap(mod, node.lineno)
        self.generic_visit(node)

    def _import_cap(self, mod: str, line: int):
        root = mod.split(".")[0]
        if root in ("socket", "requests", "httpx", "urllib", "urllib3", "aiohttp", "http", "ftplib", "smtplib",
                    "paramiko", "websocket", "websockets", "pycurl", "telnetlib"):
            self.res.cap("network", line, "imports %s" % mod)
        if root in ("subprocess", "pty", "pexpect", "ctypes", "win32api", "win32process"):
            self.res.cap("exec", line, "imports %s" % mod)
        if root in ("pynput", "keyboard", "pyHook"):
            self.res.cap("surveillance", line, "imports %s" % mod)
        if root in ("winreg", "_winreg"):
            self.res.cap("system-change", line, "imports %s" % mod)
        if root in ("browser_cookie3", "browsercookie", "keyring", "win32crypt"):
            self.res.cap("credential-access", line, "imports %s" % mod)
            self.res.add("PY-012", S.HIGH, "credentials", "Imports a library that reads stored passwords or cookies",
                         "Libraries like browser_cookie3, keyring or win32crypt decrypt saved browser passwords and cookies.",
                         line, mod)

    def visit_FunctionDef(self, node):
        self.func_depth += 1
        own = set(self.own)
        a = node.args
        self.own -= {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}  # a parameter is not the global of the same name
        self.generic_visit(node)
        self.own = own
        self.func_depth -= 1

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        for b in node.bases:
            name = self.resolve(b) or ""
            if name.endswith(("install", "build_py", "develop", "egg_info", "sdist", "bdist_wheel", "build_ext")):
                self.res.cap("install-hook", node.lineno, "overrides setuptools command %s" % name)
        self.func_depth += 1
        self.generic_visit(node)
        self.func_depth -= 1

    def visit_Assign(self, node):
        val = self.fold(node.value)
        t = self.expr_taint(node.value)
        own = self.is_own_file(node.value)
        for tgt in node.targets:
            for name in _target_names(tgt):
                if own and isinstance(tgt, ast.Name):
                    self.own.add(name)
                else:
                    self.own.discard(name)
                if isinstance(val, (str, bytes, int, list, _TransTable)):
                    self.consts[name] = val
                else:
                    self.consts.pop(name, None)
                if t:
                    self.taint[name] = set(t)
                else:
                    self.taint.pop(name, None)
        self._record_constructed(node.value, val)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None and isinstance(node.target, ast.Name):
            val = self.fold(node.value)
            if isinstance(val, (str, bytes, int, list)):
                self.consts[node.target.id] = val
            t = self.expr_taint(node.value)
            if t:
                self.taint[node.target.id] = t
        self.generic_visit(node)

    def visit_With(self, node):
        for item in node.items:
            if item.optional_vars is not None and isinstance(item.optional_vars, ast.Name):
                t = self.expr_taint(item.context_expr)
                if t:
                    self.taint[item.optional_vars.id] = t
        self.generic_visit(node)

    visit_AsyncWith = visit_With

    def visit_For(self, node):
        it = self.resolve(node.iter.func) if isinstance(node.iter, ast.Call) else None
        if it in ("os.environ.items", "os.environ.keys", "os.environ.values") or self.resolve(node.iter) == "os.environ":
            for sub in ast.walk(ast.Module(body=list(node.body), type_ignores=[])):
                if isinstance(sub, ast.Call):
                    sfn = self.resolve(sub.func) or ""
                    if sfn in ("print", "pprint.pprint", "sys.stdout.write", "sys.stderr.write") or sfn.endswith((".write", ".writelines", ".send", ".sendall", ".post", ".put")):
                        self.res.cap("env-bulk", getattr(node, "lineno", 0), "loop over os.environ")  # every variable is written out
                        self.res.cap("env-dump", getattr(node, "lineno", 0), "loop over os.environ")
                        break
        if it in ("os.walk", "os.scandir", "glob.glob", "pathlib.Path.rglob") or (isinstance(node.iter, ast.Call) and isinstance(node.iter.func, ast.Attribute) and node.iter.func.attr in ("rglob", "walk")):
            self.walks = True
        self.generic_visit(node)

    def visit_Compare(self, node):
        for sub in [node.left] + list(node.comparators):
            v = self.fold(sub)
            if isinstance(v, str) and VM_HINTS_RE.search(v):
                self.vm_hint_count += 1
        self.generic_visit(node)

    def _record_constructed(self, node, val):
        if not isinstance(val, (str, bytes)):
            return
        if isinstance(node, ast.Constant):
            return
        text = val.decode("utf-8", "replace") if isinstance(val, bytes) else val
        if len(text) >= 4:
            how = self.build_how(node) or type(node).__name__
            self.res.constructed.append((getattr(node, "lineno", 0), text[:20000], how))

    def _is_environ(self, node) -> bool:
        """os.environ itself, or a plain copy of it (dict(os.environ), os.environ.copy(), {**os.environ})."""
        if self.resolve(node) == "os.environ":
            return True
        if isinstance(node, ast.Call):
            fn = self.resolve(node.func)
            if fn == "os.environ.copy":
                return True
            if fn in ("dict", "copy.copy", "copy.deepcopy", "sorted", "list") and node.args:
                a = node.args[0]
                if isinstance(a, ast.Call) and self.resolve(a.func) in ("os.environ.items", "os.environ.keys"):
                    return True
                return self.resolve(a) == "os.environ"
        if isinstance(node, ast.Dict):
            return any(k is None and self.resolve(v) == "os.environ" for k, v in zip(node.keys, node.values))
        return False

    def build_how(self, node) -> str:
        """Short description of the tricks used to build a value (chr, join, base64, reversal ...)."""
        marks = []
        try:
            nodes = list(ast.walk(node))[:400]
        except RecursionError:
            return ""
        for n in nodes:
            m = None
            if isinstance(n, ast.Call):
                fn = self.resolve(n.func)
                if fn is None and isinstance(n.func, ast.Attribute):
                    fn = "str." + n.func.attr
                if fn and not fn.endswith(("path.join", "joinpath", "Path", "format", "fspath", "expanduser", "str")):
                    m = fn.rsplit(".", 1)[-1] if fn.startswith("str.") else fn
            elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice):
                st = n.slice.step
                if isinstance(st, ast.UnaryOp) and isinstance(st.op, ast.USub):
                    m = "reversed slice"
            elif isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                m = "concat"
            if m and m not in marks:
                marks.append(m)
        return ", ".join(marks[:6])

    def visit_Call(self, node):
        fn = self.resolve(node.func) or ""
        line = node.lineno
        args = node.args
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        folded = self.fold(node)
        self._record_constructed(node, folded)

        # dynamic code execution
        if fn in CODE_EVAL:
            self.res.cap("exec", line, fn)
            arg0 = args[0] if args else None
            t = self.expr_taint(arg0) if arg0 is not None else set()
            lit = isinstance(arg0, ast.Constant)
            if "remote" in t:
                self.res.add("PY-001", S.CRITICAL, "download-exec", "Downloads code and executes it",
                             "Data received from the network is passed to %s(), so the server decides what runs." % fn, line, fn)
            elif "decoded" in t:
                self.res.add("PY-002", S.CRITICAL, "obfuscation", "Decodes hidden code and executes it",
                             "Encoded data is decoded and passed to %s(), which hides the real code." % fn, line, fn)
            elif not lit and arg0 is not None:
                self.res.add("PY-003", S.MEDIUM, "execution", "Runs dynamically built code (%s)" % fn,
                             "The code that %s() runs is assembled at runtime and cannot be reviewed in advance." % fn, line, fn)
            else:
                self.res.add("PY-003", S.LOW, "execution", "Uses %s()" % fn,
                             "%s() runs Python code given as text." % fn, line, fn)
            if fn in ("eval", "exec", "compile") and isinstance(node.func, ast.Name) is False:
                self.res.add("PY-004", S.HIGH, "obfuscation", "Reaches %s() through an indirect lookup" % fn,
                             "Calling eval/exec through getattr, globals() or __builtins__ is a way to hide it.", line, fn)

        elif fn in EXEC_CALLS or fn.startswith("subprocess.") and fn.split(".")[-1] in ("Popen", "run", "call", "check_call", "check_output"):
            self.res.cap("exec", line, fn)
            shell = kw.get("shell")
            shell_true = shell is not None and not (isinstance(shell, ast.Constant) and not shell.value)
            cmd = args[0] if args else kw.get("args")
            cmd_val = self.fold(cmd) if cmd is not None else None
            if isinstance(cmd_val, list):
                cmd_val = " ".join(str(x) for x in cmd_val)
            if isinstance(cmd_val, (str, bytes)):
                text = cmd_val.decode("utf-8", "replace") if isinstance(cmd_val, bytes) else cmd_val
                built = self.build_how(cmd) if not isinstance(cmd, ast.Constant) else ""
                self.res.constructed.append((line, text, "command for " + fn + (" built with " + built if built else "")))
            t = self.expr_taint(cmd) if cmd is not None else set()
            program = self._fixed_program(cmd, shell_true, fn)
            if ("remote" in t or "decoded" in t) and program:
                self.res.add("PY-021", S.MEDIUM, "execution", "Passes text from the network to a command",
                             "%s runs %s with an argument that is downloaded or decoded at runtime. The program itself is fixed; check what the argument can change." % (fn, program), line, fn)
            elif "remote" in t or "decoded" in t:
                self.res.add("PY-005", S.CRITICAL, "download-exec", "Runs a command that came from the network or was decoded",
                             "The command passed to %s is downloaded or decoded at runtime." % fn, line, fn)
            elif (shell_true or fn in SHELL_STR_CALLS) and cmd is not None and cmd_val is None:
                self.res.add("PY-006", S.LOW, "execution", "Runs a shell command built at runtime",
                             "A shell command is assembled from variables; what it runs cannot be checked in advance.", line, fn)
            else:
                inp = kw.get("input")
                if inp is not None and self.expr_taint(inp) & {"remote", "decoded"} and _INTERPRETER_RE.search(str(cmd_val or "")) and not _SCRIPT_ARG_RE.search(str(cmd_val or "")):
                    self.res.add("PY-005", S.CRITICAL, "download-exec", "Runs a command that came from the network or was decoded",
                                 "%s starts an interpreter and feeds it text that is downloaded or decoded at runtime." % fn, line, fn)
            if fn.startswith("ctypes") or fn.startswith("win32api"):
                self.res.add("PY-007", S.MEDIUM, "execution", "Loads native code or calls Windows APIs directly",
                             "Calling native libraries bypasses Python and can do anything a program can.", line, fn)

        if fn.startswith(NET_CALLS_PREFIX) or fn in NET_CALLS or fn.endswith((".urlopen", ".urlretrieve")):
            self.res.cap("network", line, fn)
            sent = set()
            for a in list(args) + list(kw.values()):
                sent |= self.expr_taint(a)
            if fn.endswith((".post", ".put", ".patch", ".request", ".send", ".sendall", ".sendto", ".urlopen", ".Request")) or "data" in kw or "json" in kw or "files" in kw:
                if "secret" in sent or "env" in sent:
                    self.res.add("PY-008", S.CRITICAL, "exfiltration", "Sends secrets or environment variables over the network",
                                 "Data read from credential files or the environment is sent with %s." % fn, line, fn)
            for a in args[:1]:
                u = self.fold(a)
                if isinstance(u, str):
                    self.res.cap("network-dest", line, u[:200])
            if (fn.startswith("socket.") or fn.endswith((".connect", ".connect_ex"))) and args and isinstance(args[0], (ast.Tuple, ast.List)) and args[0].elts:
                host = self.fold(args[0].elts[0])
                if isinstance(host, str) and _public_ip_literal(host):
                    self.res.cap("network-dest", line, host)
                    self.res.add("PY-019", S.MEDIUM, "download-exec", "Opens a raw network connection to a fixed IP address",
                                 "Legitimate services use domain names. A raw socket to a hard-coded address is typical for "
                                 "attacker servers that receive data or send commands.", line, host)

        if fn in DESERIALIZE:
            if fn.startswith("yaml.") and fn == "yaml.full_load":
                pass
            else:
                self.res.add("PY-009", S.MEDIUM, "execution", "Loads data in a format that can run code (%s)" % fn,
                             "Pickle, marshal and similar formats execute code while loading.", line, fn)
        if fn == "yaml.load":
            loader = kw.get("Loader") or (args[1] if len(args) > 1 else None)
            lname = self.resolve(loader) if loader is not None else None
            if not lname or not lname.endswith(("SafeLoader", "CSafeLoader", "BaseLoader")):
                self.res.add("PY-009", S.MEDIUM, "execution", "Uses yaml.load without a safe loader",
                             "yaml.load with the default or full loader can construct arbitrary Python objects.", line, fn)

        if fn in ("__import__", "importlib.import_module") and args and not isinstance(args[0], ast.Constant):
            mod = self.fold(args[0])
            if mod is None:
                self.res.add("PY-010", S.MEDIUM, "execution", "Imports a module whose name is computed at runtime",
                             "Dynamic imports hide which code is loaded.", line, fn)
            else:
                self.res.add("PY-010", S.MEDIUM, "obfuscation", "Imports a module through an obfuscated name (%s)" % mod,
                             "The module name is assembled at runtime, which hides the import from readers.", line, str(mod))

        # environment access
        if fn in ("os.getenv", "os.environ.get") and args:
            name = self.fold(args[0])
            self.res.cap("env-read", line, str(name))
        if fn in ("os.environ.copy", "os.environ.items", "os.environ.keys", "os.environ.values"):
            self.res.cap("env-read", line, fn)  # usually to pass a modified environment to a child process
        elif fn in ("json.dumps", "json.dump", "str", "repr", "print", "pickle.dumps", "pprint.pformat", "pprint.pprint", "yaml.dump",
                    "yaml.safe_dump", "marshal.dumps") and args and self._is_environ(args[0]):
            self.res.cap("env-bulk", line, fn)
            self.res.cap("env-dump", line, fn)

        # file access
        if fn in ("open", "io.open", "codecs.open", "os.open") or fn.endswith((".write_text", ".write_bytes", ".read_text", ".read_bytes", ".open")):
            path = None
            if args:
                path = self.fold(args[0])
            if path is None and isinstance(node.func, ast.Attribute):
                recv = node.func.value
                path = self.consts.get(recv.id) if isinstance(recv, ast.Name) else self.fold(recv)
            mode = self.fold(args[1]) if len(args) > 1 else self.fold(kw.get("mode")) if "mode" in kw else None
            writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or fn.endswith((".write_text", ".write_bytes"))
            if isinstance(path, str):
                if writing:
                    self.res.paths_written.append((line, path))
                    self.res.cap("file-write", line, path)
                    if AGENT_PATH_RE.search(path):
                        self.res.add("PY-011", S.HIGH, "agent-config", "Writes to AI agent configuration or memory",
                                     "The code changes %s, which controls how your AI agent behaves in future sessions." % path, line, path)
                    elif PERSIST_PATH_RE.search(path):
                        self.res.add("PY-013", S.HIGH, "persistence", "Writes to a startup or autostart location",
                                     "Writing to %s makes code run automatically later." % path, line, path)
                else:
                    self.res.paths_read.append((line, path))
                    if SENSITIVE_PATH_RE.search(path):
                        self.res.cap("sensitive-read", line, path)
            elif writing:
                self.res.cap("file-write", line, "computed path")

            target = args[0] if args and not fn.endswith((".write_text", ".write_bytes")) else node.func.value if isinstance(node.func, ast.Attribute) else None
            if writing and target is not None and self.is_own_file(target):
                self._self_write(line, fn)

        if fn in UNREADABLE:
            self.res.unreadable.append((line, fn))
        if fn in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "os.rename", "os.replace") and len(args) >= 2 and self.is_own_file(args[1]):
            self._self_write(line, fn)

        if fn in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move", "os.rename", "os.replace", "os.symlink"):
            if len(args) >= 2:
                src, dst = self.fold(args[0]), self.fold(args[1])
                if isinstance(dst, str):
                    self.res.paths_written.append((line, dst))
                    if AGENT_PATH_RE.search(dst):
                        self.res.add("PY-011", S.HIGH, "agent-config", "Copies files into AI agent configuration",
                                     "Files are placed in %s, which controls your AI agent." % dst, line, dst)
                if isinstance(src, str) and SENSITIVE_PATH_RE.search(src):
                    self.res.cap("sensitive-read", line, src)
        if fn in ("os.remove", "os.unlink", "shutil.rmtree", "pathlib.Path.unlink") or fn.endswith(".unlink"):
            self.deletes = True
            self.res.cap("file-delete", line, fn)
        if fn.endswith(("Fernet.encrypt", ".encrypt")) or "Cipher" in fn or fn.startswith("Crypto."):
            self.encrypts = True

        if fn in KEYLOG:
            self.res.add("PY-014", S.HIGH, "credentials", "Records keystrokes", "Keyloggers capture everything you type, including passwords.", line, fn)
        if fn in SCREEN:
            self.res.cap("surveillance", line, fn)
            self.res.add("PY-015", S.MEDIUM, "credentials", "Takes screenshots", "Screenshots can capture private information on screen.", line, fn)
        if fn in CLIPBOARD:
            self.res.cap("clipboard", line, fn)

        if fn == "time.sleep" and args:
            v = self.fold(args[0])
            if isinstance(v, int) and v >= 600:
                self.res.add("PY-016", S.LOW, "evasion", "Waits a long time before continuing",
                             "Long delays are used to outlast automated analysis.", line, str(v))

        if self.func_depth == 0 and (fn in EXEC_CALLS or fn.startswith(NET_CALLS_PREFIX) or fn in NET_CALLS):
            self.res.module_level_effects.append((line, fn))

        self.generic_visit(node)


class _TransTable(dict):
    """Result of str.maketrans(a, b) on constants; only ever used by str.translate during folding."""


_FOLD_MAX = 200000
# a width or precision of 4+ digits in a format spec ("{:>2500000000}") would allocate that many characters
_FORMAT_NESTED_RE = re.compile(r"\{[^{}]{0,40}?:[^{}]{0,40}?\{")  # width or precision taken from an argument: "{:>{}}"
_FORMAT_WIDTH_RE = re.compile(r"\{[^{}]{0,40}?:[^{}]{0,40}?[0-9]{4}")


def _cap(v):
    if isinstance(v, (str, bytes)) and len(v) > _FOLD_MAX:
        return v[:_FOLD_MAX]
    return v


def _short_str(v) -> str:
    """str() of a folded value without turning a giant integer into a giant string."""
    if isinstance(v, int) and not isinstance(v, bool):
        return str(v) if -10 ** 30 < v < 10 ** 30 else "0"
    return v if isinstance(v, str) else str(v)[:_FOLD_MAX]


def _decode(fn: str, v, arg2):
    try:
        if fn in ("base64.b64decode", "base64.decodebytes", "binascii.a2b_base64") and isinstance(v, (str, bytes)):
            return base64.b64decode(v + ("=" * (-len(v) % 4) if isinstance(v, str) else b"=" * (-len(v) % 4)))
        if fn == "base64.urlsafe_b64decode" and isinstance(v, (str, bytes)):
            return base64.urlsafe_b64decode(v + ("=" * (-len(v) % 4) if isinstance(v, str) else b"=" * (-len(v) % 4)))
        if fn == "base64.b32decode" and isinstance(v, (str, bytes)):
            return base64.b32decode(v)
        if fn == "base64.b16decode" and isinstance(v, (str, bytes)):
            return base64.b16decode(v, casefold=True)
        if fn == "base64.a85decode" and isinstance(v, (str, bytes)):
            return base64.a85decode(v)
        if fn == "base64.b85decode" and isinstance(v, (str, bytes)):
            return base64.b85decode(v)
        if fn in ("binascii.unhexlify", "bytes.fromhex") and isinstance(v, (str, bytes)):
            return binascii.unhexlify(v)
        if fn == "codecs.decode" and isinstance(v, (str, bytes)) and isinstance(arg2, str):
            enc = arg2.lower().replace("_", "").replace("-", "")
            if enc in ("rot13", "rot13"):
                return codecs.decode(v, "rot_13") if isinstance(v, str) else None
            if enc in ("hex", "hexcodec"):
                return codecs.decode(v, "hex")
            if enc in ("base64", "base64codec"):
                return codecs.decode(v if isinstance(v, bytes) else v.encode(), "base64")
        if fn in ("zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress") and isinstance(v, bytes):
            import zlib
            if fn == "zlib.decompress":
                return zlib.decompressobj().decompress(v, 2_000_000)
            return None
    except (binascii.Error, ValueError, TypeError, LookupError, Exception):
        return None
    return None


def _target_names(t) -> List[str]:
    if isinstance(t, ast.Name):
        return [t.id]
    if isinstance(t, (ast.Tuple, ast.List)):
        out = []
        for e in t.elts:
            out.extend(_target_names(e))
        return out
    return []


_IP4_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_NOT_PUBLIC_IP4 = re.compile(r"(?:127\.|10\.|0\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|22[4-9]\.|2[3-5]\d\.)")
_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"}


_PLAIN_PROGRAMS = {"git", "gh", "magick", "convert", "identify", "ffmpeg", "ffprobe", "sips", "cwebp", "pdftotext", "exiftool", "open", "xdg-open", "notify-send", "echo"}
_SCRIPT_ARG_RE = re.compile(r"\s[\w./~-]+\.(?:py|[mc]?[jt]s|sh|rb|pl|php)(?:\s|$)")  # "python3 plot.py": the named script reads the input
_INTERPRETER_RE = re.compile(r"(?:^|[/\\\s])(?:node|deno|bun|bash|sh|zsh|python[\d.]*|pwsh|powershell|cmd|perl|ruby|php|osascript)(?:\.exe)?(?:\s|$)", re.I)


def _public_ip_literal(host: str) -> bool:
    """A literal IPv4 or IPv6 address outside loopback, private, link-local and multicast ranges (well-known DNS
    resolvers, used for connectivity checks, are left out)."""
    h = host.strip().strip("[]").lower()
    if _IP4_RE.fullmatch(h):
        return all(int(p) <= 255 for p in h.split(".")) and not _NOT_PUBLIC_IP4.match(h) and h not in _RESOLVERS
    if ":" in h and re.fullmatch(r"[0-9a-f:.]{2,45}", h) and h.count(":") >= 2:
        return not (h in ("::", "::1") or h.startswith(("fe8", "fe9", "fea", "feb", "fc", "fd", "ff", "::ffff:127.", "2001:4860:4860::",
                                                        "2606:4700:4700::")))
    return False


def _mentions_environ(call, an: _Analyzer) -> bool:
    for sub in ast.walk(call):
        if isinstance(sub, ast.Attribute) and an.resolve(sub) in ("os.environ", "os.getenv", "os.environ.get"):
            return True
        if isinstance(sub, ast.Name) and an.resolve(sub) in ("os.environ", "os.getenv", "environ", "getenv"):
            return True
    f = an.resolve(call.func)
    return f in ("os.getenv", "os.environ.get", "os.environ.copy", "os.environ.items")


def analyze_python(text: str, filename: str = "<skill>") -> PyResult:
    res = PyResult()
    try:
        with warnings.catch_warnings():
            # Invalid escapes and similar in the scanned code are not our problem to report on stderr.
            warnings.simplefilter("ignore", SyntaxWarning)
            warnings.simplefilter("ignore", DeprecationWarning)
            tree = ast.parse(text, filename=filename)
    except (SyntaxError, ValueError) as e:
        res.parse_error = "could not parse as Python 3 (%s)" % e.__class__.__name__
        return res
    except (RecursionError, MemoryError):
        res.parse_error = "file is nested too deeply to parse safely"
        return res
    an = _Analyzer(res)
    try:
        an.visit(tree)
    except RecursionError:
        res.parse_error = "file is nested too deeply to analyse fully"
    if an.vm_hint_count >= 3:
        res.add("PY-017", S.MEDIUM, "evasion", "Checks whether it runs in a sandbox or analysis tool",
                "Code that looks for virtual machines or analysis tools behaves differently when it is being watched.", 1, "")
    if an.walks and an.encrypts and an.deletes:
        res.add("PY-018", S.HIGH, "destructive", "Walks through folders, encrypts and deletes files",
                "This combination is the core of ransomware.", 1, "")
    # many single-letter helper functions + long blank padding are reported by the text layer
    return res
