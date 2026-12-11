"""Find encoded blobs (base64, hex, escapes, char codes), decode them safely, report what is inside.

Decoded content is never executed. It is handed back to the scanner, which runs all
rules over it again (bounded depth).
"""

from __future__ import annotations

import base64
import binascii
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
MAX_DECODED_BYTES = 2 * 1024 * 1024


class Blob:
    __slots__ = ("offset", "encoding", "data", "text", "magic", "note")

    def __init__(self, offset: int, encoding: str, data: bytes, text: Optional[str], magic: Optional[str], note: str = ""):
        self.offset = offset
        self.encoding = encoding
        self.data = data
        self.text = text
        self.magic = magic
        self.note = note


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


def _maybe_decompress(data: bytes) -> Optional[bytes]:
    try:
        if data[:2] == b"\x1f\x8b":
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return d.decompress(data, MAX_DECODED_BYTES)
        if data[:1] == b"\x78" and len(data) > 2 and (data[0] * 256 + data[1]) % 31 == 0:
            d = zlib.decompressobj()
            return d.decompress(data, MAX_DECODED_BYTES)
    except zlib.error:
        return None
    return None


def _classify(data: bytes) -> Tuple[Optional[str], Optional[str], str]:
    magic = sniff_magic(data[:600])
    if magic in ("gzip",) or (data[:1] == b"\x78"):
        inner = _maybe_decompress(data)
        if inner:
            m2 = sniff_magic(inner[:600])
            if m2:
                return None, m2, "compressed"
            t = _printable_text(inner)
            if t:
                return t, None, "compressed"
    if magic:
        return None, magic, ""
    return _printable_text(data), None, ""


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

    def add(offset, enc, data, note=""):
        nonlocal budget
        if budget <= 0 or len(blobs) >= MAX_BLOBS_PER_FILE or not data:
            return
        budget -= len(data)
        t, magic, extra = _classify(data)
        if t is None and magic is None:
            return
        blobs.append(Blob(offset, enc, data, t, magic, " ".join(x for x in (note, extra) if x)))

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
