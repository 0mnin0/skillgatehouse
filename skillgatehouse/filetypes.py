"""Identify files by content (magic bytes), not by extension."""

from __future__ import annotations

import os
from typing import Optional, Tuple

# Kinds that can run directly on a machine.
EXECUTABLE_KINDS = {
    "pe": "Windows program or DLL (PE)",
    "elf": "Linux program or library (ELF)",
    "macho": "macOS program or library (Mach-O)",
    "macho-fat": "macOS universal program (Mach-O fat binary)",
    "java-class": "Java class file",
    "wasm": "WebAssembly module",
    "pyc": "compiled Python bytecode",
    "lnk": "Windows shortcut (LNK)",
    "dex": "Android DEX bytecode",
    "msi": "Windows installer / Office container (OLE)",
}

ARCHIVE_KINDS = {
    "zip": "ZIP archive (also .jar, .docx, .xlsx, .whl, .vsix, .crx)",
    "gzip": "gzip compressed data",
    "bzip2": "bzip2 compressed data",
    "xz": "xz compressed data",
    "zstd": "zstd compressed data",
    "7z": "7-Zip archive",
    "rar": "RAR archive",
    "tar": "tar archive",
    "cab": "Windows cabinet archive",
    "dmg": "macOS disk image",
    "iso": "ISO disk image",
    "pickle": "Python pickle (can run code when loaded)",
}

MEDIA_KINDS = {
    "png", "jpeg", "gif", "webp", "bmp", "ico", "pdf", "woff", "woff2",
    "ttf", "otf", "mp3", "mp4", "wav", "ogg", "sqlite", "tiff", "psd",
}

# Expected content kinds per extension. A mismatch is a strong signal.
EXT_EXPECT = {
    ".png": {"png"},
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".gif": {"gif"},
    ".webp": {"webp"},
    ".bmp": {"bmp"},
    ".ico": {"ico", "png"},
    ".pdf": {"pdf"},
    ".woff": {"woff"},
    ".woff2": {"woff2"},
    ".ttf": {"ttf", "otf"},
    ".otf": {"otf", "ttf"},
    ".mp3": {"mp3"},
    ".mp4": {"mp4"},
    ".wav": {"wav"},
    ".ogg": {"ogg"},
    ".zip": {"zip"},
    ".gz": {"gzip"},
    ".tgz": {"gzip"},
    ".bz2": {"bzip2"},
    ".xz": {"xz"},
    ".7z": {"7z"},
    ".rar": {"rar"},
    ".tar": {"tar"},
    ".jar": {"zip"},
    ".whl": {"zip"},
    ".docx": {"zip"},
    ".xlsx": {"zip"},
    ".pptx": {"zip"},
    ".exe": {"pe"},
    ".dll": {"pe"},
    ".sys": {"pe"},
    ".so": {"elf"},
    ".dylib": {"macho", "macho-fat"},
    ".wasm": {"wasm"},
    ".class": {"java-class"},
    ".pyc": {"pyc"},
    ".pkl": {"pickle"},
    ".pickle": {"pickle"},
    ".sqlite": {"sqlite"},
    ".db": {"sqlite"},
    ".tif": {"tiff"},
    ".tiff": {"tiff"},
    ".psd": {"psd"},
}

# Extensions people expect to be harmless text. Binary content behind them is a red flag.
TEXT_EXTENSIONS = {
    ".md", ".markdown", ".mdx", ".txt", ".rst", ".json", ".jsonc", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".csv", ".tsv", ".xml", ".html", ".htm",
    ".css", ".scss", ".svg", ".py", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts",
    ".tsx", ".mts", ".cts", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1",
    ".bat", ".cmd", ".rb", ".pl", ".php", ".go", ".rs", ".java", ".kt", ".swift",
    ".c", ".h", ".cpp", ".hpp", ".cs", ".lua", ".r", ".sql", ".env", ".lock",
    ".gitignore", ".editorconfig", ".license", ".log", ".xsd", ".tex",
}

CODE_KINDS_BY_EXT = {
    ".py": "python", ".pyw": "python", ".pyi": "python",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
    ".mts": "js", ".cts": "js",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell", ".fish": "shell",
    ".command": "shell",
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell",
    ".bat": "batch", ".cmd": "batch",
    ".vbs": "vbscript", ".vbe": "vbscript", ".wsf": "vbscript", ".hta": "html",
    ".applescript": "applescript",
    ".md": "markdown", ".markdown": "markdown", ".mdx": "markdown",
    ".json": "json", ".jsonc": "json", ".ipynb": "json",
    ".yaml": "yaml", ".yml": "yaml",
    ".toml": "toml",
    ".html": "html", ".htm": "html", ".xhtml": "html", ".svg": "svg",
    ".rb": "ruby", ".pl": "perl", ".php": "php", ".lua": "lua",
    # Compiled languages: their comments and strings are told apart, so prose rules do not read code as text.
    ".rs": "rust", ".go": "go", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".swift": "swift",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp",
    ".cs": "csharp",
}

SPECIAL_NAMES = {
    "makefile": "shell", "gnumakefile": "shell", "dockerfile": "shell",
    "containerfile": "shell", ".envrc": "shell", ".bashrc": "shell", ".zshrc": "shell",
    ".profile": "shell", "justfile": "shell", "rakefile": "ruby", "gemfile": "ruby",
    "vagrantfile": "ruby", "procfile": "shell",
}


def sniff_magic(head: bytes) -> Optional[str]:
    """Return a content kind from the first bytes, or None if unknown."""
    if not head:
        return None
    h = head
    if h.startswith(b"MZ"):
        return "pe"
    if h.startswith(b"\x7fELF"):
        return "elf"
    if h[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if h[:4] == b"\xca\xfe\xba\xbe":
        # Java class files and Mach-O fat binaries share this magic.
        if len(h) >= 8:
            major = int.from_bytes(h[6:8], "big")
            if major >= 45:
                return "java-class"
        return "macho-fat"
    if h[:4] == b"\xbe\xba\xfe\xca":
        return "macho-fat"
    if h.startswith(b"\x00asm"):
        return "wasm"
    if h.startswith(b"dex\n"):
        return "dex"
    if h.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk"
    if h.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "msi"
    if h.startswith(b"PK\x03\x04") or h.startswith(b"PK\x05\x06") or h.startswith(b"PK\x07\x08"):
        return "zip"
    if h.startswith(b"\x1f\x8b"):
        return "gzip"
    if h.startswith(b"BZh"):
        return "bzip2"
    if h.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if h.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if h.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if h.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if h.startswith(b"MSCF"):
        return "cab"
    if len(h) > 262 and h[257:262] == b"ustar":
        return "tar"
    if h.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if h.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if h.startswith(b"GIF87a") or h.startswith(b"GIF89a"):
        return "gif"
    if h.startswith(b"RIFF") and h[8:12] == b"WEBP":
        return "webp"
    if h.startswith(b"RIFF") and h[8:12] == b"WAVE":
        return "wav"
    if h.startswith(b"BM") and len(h) > 14 and h[6:10] == b"\x00\x00\x00\x00":
        return "bmp"
    if h.startswith(b"\x00\x00\x01\x00"):
        return "ico"
    if h.startswith(b"%PDF-"):
        return "pdf"
    if h.startswith(b"wOFF"):
        return "woff"
    if h.startswith(b"wOF2"):
        return "woff2"
    if h.startswith(b"\x00\x01\x00\x00") or h.startswith(b"true"):
        return "ttf"
    if h.startswith(b"OTTO"):
        return "otf"
    if h.startswith(b"ID3") or h[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "mp3"
    if h[4:8] == b"ftyp":
        return "mp4"
    if h.startswith(b"OggS"):
        return "ogg"
    if h.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if h[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if h.startswith(b"8BPS"):
        return "psd"
    if h.startswith(b"koly") or h[-512:-508] == b"koly":
        return "dmg"
    # Python bytecode: 2 magic bytes + b"\r\n", then flags.
    if len(h) >= 16 and h[2:4] == b"\r\n" and 3000 <= int.from_bytes(h[0:2], "little") <= 4000:
        return "pyc"
    # Pickle protocol 2+ starts with PROTO opcode 0x80 followed by the protocol number.
    if len(h) >= 2 and h[0] == 0x80 and 2 <= h[1] <= 5 and (b"\x94" in h[:64] or b"c" in h[2:6] or b"\x8c" in h[:16]):
        return "pickle"
    return None


def looks_binary(data: bytes) -> bool:
    """Heuristic: NUL bytes or many control bytes mean binary (unless it is UTF-16 text)."""
    if not data:
        return False
    sample = data[:8192]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return False
    if b"\x00" in sample:
        if looks_utf16(sample):
            return False
        return True
    ctrl = sum(1 for b in sample if b < 9 or (13 < b < 32 and b != 27))
    return ctrl / max(1, len(sample)) > 0.10


def looks_utf16(sample: bytes) -> bool:
    """Detect BOM-less UTF-16 text (an evasion trick against naive scanners)."""
    if len(sample) < 8:
        return False
    even = sample[0::2]
    odd = sample[1::2]
    n = min(len(even), len(odd))
    if n == 0:
        return False
    zeros_odd = odd[:n].count(0) / n
    zeros_even = even[:n].count(0) / n
    return (zeros_odd > 0.6 and zeros_even < 0.1) or (zeros_even > 0.6 and zeros_odd < 0.1)


def shebang_kind(head: bytes) -> Optional[str]:
    if not head.startswith(b"#!"):
        return None
    line = head.split(b"\n", 1)[0].decode("latin-1", "replace").lower()
    if "python" in line:
        return "python"
    if "node" in line or "deno" in line or "bun" in line:
        return "js"
    if "pwsh" in line or "powershell" in line:
        return "powershell"
    if "ruby" in line:
        return "ruby"
    if "perl" in line:
        return "perl"
    if "osascript" in line:
        return "applescript"
    if any(s in line for s in ("sh", "bash", "zsh", "ksh", "dash", "fish")):
        return "shell"
    return "script"


def classify(name: str, head: bytes) -> Tuple[str, Optional[str]]:
    """Return (kind, magic_kind). kind is a text language, 'text', or a binary kind."""
    magic = sniff_magic(head)
    if magic:
        return magic, magic
    if looks_binary(head):
        return "binary", None
    base = os.path.basename(name).lower()
    ext = os.path.splitext(base)[1]
    sb = shebang_kind(head)
    if sb:
        return sb, None
    if base in SPECIAL_NAMES:
        return SPECIAL_NAMES[base], None
    if base.endswith(".mk"):
        return "shell", None
    if ext in CODE_KINDS_BY_EXT:
        return CODE_KINDS_BY_EXT[ext], None
    return "text", None


def extension_mismatch(name: str, kind: str) -> Optional[str]:
    """Return a description if the content does not match what the extension promises."""
    base = os.path.basename(name).lower()
    ext = os.path.splitext(base)[1]
    if kind in EXECUTABLE_KINDS or kind in ARCHIVE_KINDS or kind in MEDIA_KINDS or kind == "binary":
        expected = EXT_EXPECT.get(ext)
        if expected is not None:
            if kind not in expected and not (kind == "binary" and ext in (".db",)):
                return "file is named %s but contains %s" % (ext, describe(kind))
            return None
        if ext in TEXT_EXTENSIONS or ext == "":
            if kind in MEDIA_KINDS and ext == "":
                return None
            return "file %s contains %s" % (
                ("is named %s but" % ext) if ext else "has no extension but",
                describe(kind),
            )
    elif ext in EXT_EXPECT:
        # Text content behind a binary-only extension (e.g. a script named photo.png).
        return "file is named %s but contains text (%s)" % (ext, kind)
    return None


def describe(kind: str) -> str:
    if kind in EXECUTABLE_KINDS:
        return EXECUTABLE_KINDS[kind]
    if kind in ARCHIVE_KINDS:
        return ARCHIVE_KINDS[kind]
    if kind in MEDIA_KINDS:
        return "%s data" % kind.upper()
    if kind == "binary":
        return "unidentified binary data"
    return kind
