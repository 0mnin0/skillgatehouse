"""Find encoded blobs (base64, hex, escapes, char codes), decode them safely, report what is inside.

Decoded content is never executed. It is handed back to the scanner, which runs all
rules over it again (bounded depth).
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse
import zlib
from typing import List, Optional, Tuple

from .filetypes import sniff_magic

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])([A-Za-z0-9+/]{32,}={0,2}|[A-Za-z0-9_\-]{40,}={0,2})(?![A-Za-z0-9+/=_\-])")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_UNI_ESC_RE = re.compile(r"(?:\\u00[0-9a-fA-F]{2}){6,}")
_OCT_ESC_RE = re.compile(r"(?:\\[0-3][0-7]{2}){6,}")
_URL_ESC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){8,}")
_HEX_PLAIN_RE = re.compile(r"(?<![0-9a-fA-Fx])((?:[0-9a-fA-F]{2}){20,})(?![0-9a-fA-F])")
_BYTE_ARRAY_RE = re.compile(r"(?:\b(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){8,}(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\b")
_PS_ENC_RE = re.compile(r"\s[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
_DATA_URI_RE = re.compile(r"data:([\w.+-]+/[\w.+-]+);base64,", re.IGNORECASE)
_INTEGRITY_PREFIX_RE = re.compile(r"(?:sha(?:1|256|384|512)-|integrity|\"hash\"|sha256:|sha512:|ssh-(?:rsa|ed25519)\s|ecdsa-sha2|-----BEGIN)", re.IGNORECASE)

MAX_BLOBS_PER_FILE = 400
MAX_DECODED_BYTES = 2 * 1024 * 1024  # per blob, and for the output of each layer of compression
MAX_INFLATED_PER_FILE = 8 * 1024 * 1024
MAX_LAYERS = 4
MAX_JSON_FIELDS = 50


class Blob:
    __slots__ = ("offset", "encoding", "data", "text", "magic", "note", "limit")

    def __init__(self, offset: int, encoding: str, data: bytes, text: Optional[str], magic: Optional[str], note: str = "", limit: bool = False):
        self.offset = offset
        self.encoding = encoding
        self.data = data
        self.text = text
        self.magic = magic
        self.note = note
        self.limit = limit  # unpacking stopped at a size or depth limit


def _printable_text(data: bytes) -> Optional[str]:
    if len(data) < 6:
        return None
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s:
        return None
    good = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    if good / len(s) < 0.92:
        return None
    letters = sum(1 for c in s if c.isalpha())
    if letters / len(s) < 0.30:
        return None
    return s


def _inflate(data: bytes, wbits: int) -> Tuple[Optional[bytes], bool]:
    """Decompress at most MAX_DECODED_BYTES. Returns (output, complete)."""
    d = zlib.decompressobj(wbits)
    try:
        out = d.decompress(data, MAX_DECODED_BYTES)
    except zlib.error:
        return None, False
    return out, d.eof and not d.unused_data.strip(b"\0")


def _decompress_once(data: bytes) -> Tuple[Optional[bytes], str, bool]:
    """Try gzip, zlib and raw deflate. Returns (output, format, too big to unpack completely)."""
    if data[:2] == b"\x1f\x8b":
        out, _ = _inflate(data, 16 + zlib.MAX_WBITS)
        return out, "gzip", bool(out) and len(out) >= MAX_DECODED_BYTES
    if len(data) > 2 and data[0] & 0x0F == 8 and data[0] >> 4 <= 7 and (data[0] * 256 + data[1]) % 31 == 0:
        out, _ = _inflate(data, zlib.MAX_WBITS)
        if out:
            return out, "zlib", len(out) >= MAX_DECODED_BYTES
    if len(data) >= 16:
        # Raw deflate has no header, so random bytes can look like the start of a stream. Only a stream that ends
        # exactly where the data ends counts, or one that is still going at the size limit.
        out, complete = _inflate(data, -zlib.MAX_WBITS)
        if out and (complete or len(out) >= MAX_DECODED_BYTES):
            return out, "raw deflate", len(out) >= MAX_DECODED_BYTES
    return None, "", False


def unpack(data: bytes) -> Tuple[Optional[bytes], List[str], bool]:
    """Remove up to MAX_LAYERS layers of compression. Returns (content, layers from the outside in, hit a limit)."""
    layers: List[str] = []
    cur = data
    while len(layers) < MAX_LAYERS:
        out, fmt, big = _decompress_once(cur)
        if not out:
            break
        if fmt == "raw deflate" and len(out) < 12:
            break
        layers.append(fmt)
        cur = out
        if big:
            return cur, layers, True
        if _printable_text(cur) is not None:
            break
    if not layers:
        return None, layers, False
    return cur, layers, len(layers) >= MAX_LAYERS and _printable_text(cur) is None


def _classify(data: bytes) -> Tuple[Optional[str], Optional[str], str, bool]:
    """Returns (text, kind of program or archive, note, hit a limit)."""
    magic = sniff_magic(data[:600])
    if magic in (None, "gzip"):
        plain = _printable_text(data) if magic is None else None
        if plain is not None:
            return plain, None, "", False
        inner, layers, limit = unpack(data)
        if inner is not None:
            note = "compressed (%s)" % ", ".join(layers)
            m2 = sniff_magic(inner[:600])
            if m2:
                return None, m2, note, limit
            t = _printable_text(inner.decode("utf-8", "ignore").encode("utf-8") if limit else inner)  # may be cut mid-character
            if t is not None or limit:
                return t, None, note, limit
    if magic:
        return None, magic, "", False
    return None, None, "", False


def json_fields(text: str) -> List[Tuple[str, str]]:
    """Long text values inside a JSON document, as (field name, value). Packed code often sits in such a field."""
    t = text.strip()
    if t[:1] not in "{[" or len(t) > MAX_DECODED_BYTES:
        return []
    try:
        doc = json.loads(t)
    except (ValueError, RecursionError):
        return []
    out: List[Tuple[str, str]] = []
    todo = [("", doc, 0)]
    seen = 0
    while todo and len(out) < MAX_JSON_FIELDS and seen < 20000:
        name, v, depth = todo.pop()
        seen += 1
        if isinstance(v, str):
            if len(v) >= 24:
                out.append((name, v))
        elif depth < 8 and isinstance(v, dict):
            todo.extend((str(k)[:60], x, depth + 1) for k, x in v.items())
        elif depth < 8 and isinstance(v, list):
            todo.extend((name, x, depth + 1) for x in v[:2000])
    return out


def _b64decode(s: str) -> Optional[bytes]:
    s2 = s.rstrip("=")
    if len(s2) < 24:
        return None
    try:
        if "-" in s or "_" in s:
            return base64.urlsafe_b64decode(s2 + "=" * (-len(s2) % 4))
        return base64.b64decode(s2 + "=" * (-len(s2) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _looks_like_identifier(s: str) -> bool:
    # Long camelCase / path-like words decode to garbage anyway, but skip obvious ones fast.
    if s.isalpha() and (s.islower() or s.isupper()):
        return True
    # [A-Za-z]+(?:[A-Z][a-z]+)+ without the backtracking: letters only, ending in Upper + lower+, with a prefix
    if s.isascii() and s.isalpha():
        t = s.rstrip("abcdefghijklmnopqrstuvwxyz")
        if len(t) < len(s) and len(t) >= 2 and t[-1].isupper():
            return True
    return False


def find_blobs(text: str) -> List[Blob]:
    blobs: List[Blob] = []
    budget = MAX_DECODED_BYTES
    inflated = MAX_INFLATED_PER_FILE

    def add(offset, enc, data, note=""):
        nonlocal budget, inflated
        if budget <= 0 or inflated <= 0 or len(blobs) >= MAX_BLOBS_PER_FILE or not data:
            if blobs and data and inflated <= 0:
                blobs[-1].limit = True  # the rest of the file stays unread: say so
            return
        budget -= len(data)
        t, magic, extra, limit = _classify(data)
        if extra:
            inflated -= MAX_DECODED_BYTES if limit else len(t or "")
        if t is None and magic is None and not limit:
            return
        blobs.append(Blob(offset, enc, data, t, magic, " ".join(x for x in (note, extra) if x), limit))

    # PowerShell -EncodedCommand is UTF-16LE base64.
    for m in _PS_ENC_RE.finditer(text):
        raw = _b64decode(m.group(1))
        if raw:
            try:
                s = raw.decode("utf-16-le")
                blobs.append(Blob(m.start(1), "powershell-encodedcommand", raw, s, None))
            except UnicodeDecodeError:
                pass

    data_uri_spans = []
    for m in _DATA_URI_RE.finditer(text):
        data_uri_spans.append((m.end(), m.group(1).lower()))

    for m in _B64_RE.finditer(text):
        s = m.group(1)
        if _looks_like_identifier(s):
            continue
        if re.fullmatch(r"[0-9a-fA-F]+", s):
            continue  # hex, handled below
        prefix = text[max(0, m.start() - 24): m.start()]
        if _INTEGRITY_PREFIX_RE.search(prefix):
            continue
        raw = _b64decode(s)
        if not raw:
            continue
        declared = None
        for end, mime in data_uri_spans:
            if end == m.start():
                declared = mime
                break
        if declared:
            magic = sniff_magic(raw[:600])
            if declared.startswith("image/") or declared.startswith("font/") or declared.startswith("audio/"):
                sub = declared.split("/", 1)[1]
                if magic and (sub.startswith(magic) or (magic == "jpeg" and "jp" in sub) or (sub == "svg+xml")):
                    continue
                if declared == "image/svg+xml":
                    t = _printable_text(raw)
                    if t:
                        blobs.append(Blob(m.start(), "base64 (data URI svg)", raw, t, None))
                    continue
                if magic is None and _printable_text(raw) is None:
                    continue
                add(m.start(), "base64 (data URI declared %s)" % declared, raw, "content does not match declared type")
                continue
        add(m.start(), "base64", raw)

    for regex, enc in ((_HEX_ESC_RE, "\\x escapes"), (_UNI_ESC_RE, "\\u escapes"), (_OCT_ESC_RE, "octal escapes")):
        for m in regex.finditer(text):
            s = m.group(0)
            try:
                if enc == "\\x escapes":
                    raw = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", s))
                elif enc == "\\u escapes":
                    raw = "".join(chr(int(h, 16)) for h in re.findall(r"\\u([0-9a-fA-F]{4})", s)).encode("utf-8")
                else:
                    raw = bytes(int(o, 8) for o in re.findall(r"\\([0-7]{3})", s))
            except ValueError:
                continue
            add(m.start(), enc, raw)

    for m in _URL_ESC_RE.finditer(text):
        raw = urllib.parse.unquote_to_bytes(m.group(0))
        add(m.start(), "URL encoding", raw)

    for m in _HEX_PLAIN_RE.finditer(text):
        s = m.group(1)
        if len(s) in (32, 40, 56, 64, 96, 128) and not s.lower().startswith(("4d5a", "7f454c46")):
            # Typical hash lengths: only report if they decode to readable text.
            pass
        prefix = text[max(0, m.start() - 24): m.start()]
        if _INTEGRITY_PREFIX_RE.search(prefix):
            continue
        try:
            raw = bytes.fromhex(s)
        except ValueError:
            continue
        add(m.start(), "hex", raw)

    for m in _BYTE_ARRAY_RE.finditer(text):
        nums = re.findall(r"0x[0-9a-fA-F]{1,2}|\d{1,3}", m.group(0))
        try:
            vals = [int(n, 16) if n.lower().startswith("0x") else int(n) for n in nums]
        except ValueError:
            continue
        if any(v > 255 for v in vals):
            continue
        add(m.start(), "byte array", bytes(vals))

    return blobs
