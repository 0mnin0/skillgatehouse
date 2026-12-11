"""Look inside archives and special binary formats without extracting to disk.

Everything happens in memory with hard limits on member count, member size, total
decompressed size and nesting. Nothing is ever executed or unpickled.
"""

from __future__ import annotations

import bz2
import copy
import io
import lzma
import pickletools
import re
import stat
import tarfile
import zipfile
import zlib
from typing import List, Optional, Tuple

from .model import Limits, Severity

S = Severity
Hit = Tuple[str, Severity, str, str, str, int, str]
Member = Tuple[str, bytes, bool]  # (name, data, truncated)

_DANGEROUS_PICKLE_MODULES = re.compile(
    r"^(?:os|posix|nt|subprocess|builtins|__builtin__|sys|socket|importlib|runpy|webbrowser|shutil|ctypes|pty|"
    r"code|codeop|commands|platform|multiprocessing|urllib|requests|http|ftplib|telnetlib|marshal|types|"
    r"pickle|_pickle|operator|functools|base64|zlib|io|asyncio|pip|setuptools|torch\._utils|numpy\.testing)\b")
_DANGEROUS_PICKLE_NAMES = re.compile(r"^(?:eval|exec|compile|open|system|popen|run|call|check_output|Popen|spawn\w*|"
                                     r"getattr|__import__|apply|load|loads|remove|rmtree|exec\w*|attrgetter|methodcaller)$")


def _safe_name(name: str) -> str:
    return name.replace("\\", "/")


def _traversal(name: str) -> bool:
    n = _safe_name(name)
    return n.startswith("/") or re.match(r"^[A-Za-z]:", n) is not None or ".." in n.split("/")


def _new_decompressor(kind: str):
    if kind == "gzip":
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if kind == "bzip2":
        return bz2.BZ2Decompressor()
    return lzma.LZMADecompressor()


def _decompress_stream(data: bytes, kind: str, cap: int, max_members: int = 10000
                       ) -> Tuple[Optional[bytes], bool, Optional[str], int, int]:
    """Decompress gzip/bzip2/xz with an output cap, following every concatenated member the way
    gunzip, bzip2 -d and xz -d do. Returns (data, truncated, error, members, trailing_bytes)."""
    if kind not in ("gzip", "bzip2", "xz"):
        return None, False, "unsupported", 0, 0
    out = bytearray()
    rest = data
    members = 0
    while rest:
        if members and not rest.strip(b"\0"):
            break  # zero padding after the last member is normal
        if members >= max_members:
            return bytes(out), True, None, members, 0
        d = _new_decompressor(kind)
        room = cap + 1 - len(out)
        try:
            chunk = d.decompress(rest, room) if kind == "gzip" else d.decompress(rest, max_length=room)
        except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as e:
            if members == 0:
                return None, False, str(e)[:100], 0, 0
            return bytes(out), False, None, members, len(rest)  # data after the last member that no tool unpacks
        members += 1
        out += chunk
        if len(out) > cap:
            return bytes(out[:cap]), True, None, members, 0
        if not d.eof:
            break  # the stream ends early: everything that can be unpacked was unpacked
        rest = d.unused_data
    return bytes(out), False, None, members, 0


def inspect_archive(name: str, data: bytes, kind: str, limits: Limits) -> Tuple[List[Hit], List[Member], bool]:
    """Returns (hits, members, partial)."""
    hits: List[Hit] = []
    members: List[Member] = []
    partial = False

    def add(rid, sev, cat, title, why, detail=""):
        hits.append((rid, sev, cat, title, why, 1, detail))

    if kind in ("gzip", "bzip2", "xz"):
        out, trunc, err, nmem, trailing = _decompress_stream(data, kind, limits.max_archive_total_bytes, limits.max_archive_members)
        if err or out is None:
            add("ARC-007", S.MEDIUM, "evasion", "Compressed file cannot be unpacked for checking",
                "The %s data is damaged or uses an unknown format (%s). Its content was not checked." % (kind, err), err or "")
            return hits, members, True
        if nmem > 1:
            add("ARC-014", S.MEDIUM, "evasion", "Compressed file is made of several joined parts",
                "It contains %d compressed streams back to back. Standard tools unpack all of them, some scanners only the "
                "first. All parts were checked." % nmem, "%d streams" % nmem)
        if trailing:
            add("ARC-014", S.MEDIUM, "evasion", "Unexplained data after the compressed content",
                "%d bytes follow the end of the compressed data and are not part of it. Hiding data there is a way to "
                "carry content past tools." % trailing, "%d trailing bytes" % trailing)
        if trunc:
            partial = True
            add("ARC-005", S.MEDIUM, "evasion", "Compressed file is too large to check completely",
                "It unpacks to more than %d MB. Only the beginning was checked." % (limits.max_archive_total_bytes // 1048576))
        if len(out) > 262 and out[257:262] == b"ustar":
            h2, m2, p2 = _tar(out, limits, add)
            return hits + h2, m2, partial or p2
        inner = re.sub(r"\.(gz|tgz|bz2|xz|z)$", "", name, flags=re.I) or "content"
        members.append((inner.rsplit("/", 1)[-1], out, trunc))
        return hits, members, partial
    if kind == "zip":
        h2, m2, p2 = _zip(data, limits, add)
        return hits + h2, m2, p2
    if kind == "tar":
        h2, m2, p2 = _tar(data, limits, add)
        return hits + h2, m2, p2
    add("ARC-007", S.MEDIUM, "evasion", "Archive format cannot be checked (%s)" % kind,
        "This scanner cannot look inside %s files. Their content is unknown; unpack and scan them separately or do not install." % kind, kind)
    return hits, members, True


def _zip_data_start(data: bytes, info: "zipfile.ZipInfo") -> Optional[int]:
    off = info.header_offset
    if off < 0 or off + 30 > len(data) or data[off:off + 4] != b"PK\x03\x04":
        return None
    nlen = int.from_bytes(data[off + 26:off + 28], "little")
    elen = int.from_bytes(data[off + 28:off + 30], "little")
    return off + 30 + nlen + elen


def _zip_read(zf: "zipfile.ZipFile", data: bytes, info: "zipfile.ZipInfo", cap: int) -> bytes:
    """Read one member (up to cap + 1 bytes) without trusting its declared size or checksum. A compressed member is
    unpacked until its compressed stream ends, as unzip does; a stored one is read for its stored length."""
    probe = copy.copy(info)
    probe.file_size = cap + 1
    start = _zip_data_start(data, info)
    if info.compress_type != zipfile.ZIP_STORED and start is not None:
        probe.compress_size = max(info.compress_size, len(data) - start)
    try:
        del probe.CRC  # compared separately
    except AttributeError:
        pass
    if hasattr(probe, "_end_offset"):
        probe._end_offset = None  # the extended read may run past where the index says the entry ends
    with zf.open(probe) as fh:
        return fh.read(cap + 1)


def _zip_hidden_entries(data: bytes, zf: "zipfile.ZipFile", infos) -> int:
    """Local file headers that the central directory does not list (streaming unpackers still extract them)."""
    spans = []
    for info in infos:
        st = _zip_data_start(data, info)
        if st is not None:
            spans.append((info.header_offset, st + max(0, info.compress_size)))
    end = getattr(zf, "start_dir", len(data))
    hidden = 0
    pos = data.find(b"PK\x03\x04", 0, end)
    while pos != -1 and hidden < 1000:
        if not any(a <= pos < b for a, b in spans):
            hidden += 1
        pos = data.find(b"PK\x03\x04", pos + 4, end)
    return hidden


def _zip(data: bytes, limits: Limits, add) -> Tuple[List[Hit], List[Member], bool]:
    members: List[Member] = []
    partial = False
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, EOFError) as e:
        add("ARC-007", S.MEDIUM, "evasion", "ZIP archive is damaged and cannot be checked",
            "Some tools may still open it, but this scanner could not (%s)." % str(e)[:80], "")
        return [], members, True
    if len(infos) > limits.max_archive_members:
        partial = True
        add("ARC-006", S.MEDIUM, "evasion", "Archive has too many files to check completely",
            "%d entries; only the first %d were checked." % (len(infos), limits.max_archive_members))
    names_seen = set()
    total = 0
    encrypted = []
    for info in infos[:limits.max_archive_members]:
        n = info.filename
        if n in names_seen:
            add("ARC-010", S.MEDIUM, "evasion", "Archive contains the same file name twice",
                "'%s' appears more than once. Different unpackers keep different copies." % n[:100], n[:200])
        names_seen.add(n)
        if _traversal(n):
            add("ARC-003", S.HIGH, "evasion", "Archive entry would be written outside the target folder",
                "Entry '%s' uses '..' or an absolute path (zip slip)." % n[:100], n[:200])
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            add("ARC-004", S.MEDIUM, "evasion", "Archive contains a symbolic link",
                "Entry '%s' is a link that can point anywhere on your disk when unpacked." % n[:100], n[:200])
            continue
        if info.is_dir():
            continue
        if info.flag_bits & 0x1:
            encrypted.append(n)
            continue
        cap = min(limits.max_archive_member_bytes, limits.max_archive_total_bytes - total)
        if info.file_size > limits.max_archive_member_bytes or (info.compress_size and info.file_size / max(1, info.compress_size) > 200 and info.file_size > 1048576):
            partial = True
            add("ARC-005", S.MEDIUM, "evasion", "Archive entry is too large or compressed suspiciously well",
                "'%s' unpacks to %d bytes and was not fully checked." % (n[:100], info.file_size), n[:200])
            cap = min(cap, 1048576)
        if cap <= 0:
            partial = True
            add("ARC-005", S.MEDIUM, "evasion", "Archive is too large to check completely",
                "Checking stopped after %d MB." % (limits.max_archive_total_bytes // 1048576))
            break
        try:
            blob = _zip_read(zf, data, info, cap)
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, EOFError, RuntimeError, zlib.error,
                lzma.LZMAError) as e:
            add("ARC-007", S.HIGH, "evasion", "Archive entry cannot be read",
                "'%s': %s. Other unpackers may still extract it, so its content is unknown." % (n[:100], str(e)[:80]), n[:200])
            partial = True
            continue
        trunc = len(blob) > cap
        if trunc:
            blob = blob[:cap]
            partial = True
        if (trunc and info.file_size <= cap) or (not trunc and (len(blob) != info.file_size or (zlib.crc32(blob) & 0xFFFFFFFF) != info.CRC)):
            add("ARC-015", S.HIGH, "evasion", "Archive entry does not match its own size or checksum",
                "'%s' claims %d bytes but its data unpacks to %s%d bytes. A tampered size or checksum makes some tools show "
                "nothing, or something other than what other tools extract. The real data was checked." % (
                    n[:100], info.file_size, "more than " if trunc else "", len(blob)), n[:200])
        total += len(blob)
        members.append((_safe_name(n), blob, trunc))
    hidden = _zip_hidden_entries(data, zf, infos)
    if hidden:
        partial = True
        add("ARC-016", S.HIGH, "evasion", "Archive contains entries its table of contents does not list",
            "%d file entr%s are stored in the archive but missing from its index. Some unpackers extract them anyway; "
            "they were not checked." % (hidden, "y" if hidden == 1 else "ies"), "%d hidden" % hidden)
    if encrypted:
        add("ARC-001", S.HIGH, "evasion", "Archive is password-protected",
            "%d file(s) are encrypted (%s). Password-protected archives are a common way to slip malware past scanners." % (
                len(encrypted), ", ".join(e[:60] for e in encrypted[:3])), ", ".join(encrypted[:5])[:200])
        partial = True
    lower = {m[0].lower() for m in members} | {i.filename.lower() for i in infos[:limits.max_archive_members]}
    if any(x.endswith("vbaproject.bin") for x in lower):
        add("ARC-011", S.HIGH, "execution", "Office document contains macros", "Macros are programs that can run when the document is opened.")
    return [], members, partial


def _tar(data: bytes, limits: Limits, add) -> Tuple[List[Hit], List[Member], bool]:
    members: List[Member] = []
    partial = False
    strict = _tar_count(data, False, limits.max_archive_members)
    try:
        # ignore_zeros: skip damaged blocks and end markers and keep reading, like GNU tar's "Skipping to next header"
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:", ignore_zeros=True)
    except (tarfile.TarError, OSError, ValueError, EOFError) as e:
        add("ARC-007", S.MEDIUM, "evasion", "TAR archive is damaged and cannot be checked", str(e)[:100], "")
        return [], members, True
    total = 0
    count = 0
    try:
        for ti in tf:
            count += 1
            if count > limits.max_archive_members:
                partial = True
                add("ARC-006", S.MEDIUM, "evasion", "Archive has too many files to check completely",
                    "Only the first %d entries were checked." % limits.max_archive_members)
                break
            n = ti.name
            if _traversal(n):
                add("ARC-003", S.HIGH, "evasion", "Archive entry would be written outside the target folder",
                    "Entry '%s' uses '..' or an absolute path." % n[:100], n[:200])
            if ti.issym() or ti.islnk():
                add("ARC-004", S.MEDIUM, "evasion", "Archive contains a link",
                    "Entry '%s' links to '%s'." % (n[:80], ti.linkname[:80]), n[:200])
                continue
            if ti.ischr() or ti.isblk() or ti.isfifo():
                add("ARC-012", S.MEDIUM, "evasion", "Archive contains a device file", "Entry '%s' is a device or pipe." % n[:100], n[:200])
                continue
            odd_size = [k for k in ("size", "GNU.sparse.size", "GNU.sparse.realsize") if k in ti.pax_headers
                        and not re.fullmatch(r"[0-9]{1,20}", ti.pax_headers[k])]
            if odd_size:
                partial = True
                add("ARC-017", S.HIGH, "evasion", "Archive entry has a malformed size",
                    "Entry '%s' gives its size as '%s'. Unpackers read such values differently, so they may extract data this check "
                    "never saw." % (n[:80], ti.pax_headers[odd_size[0]][:20]), n[:200])
            if ti.isdir():
                continue
            if not ti.isfile():
                # An entry type Python does not know ('Z', '8', 'A', ...). GNU tar extracts it as a normal file, so read
                # its bytes straight from the archive and check them like any other member.
                add("ARC-017", S.HIGH, "evasion", "Archive entry has a non-standard type",
                    "Entry '%s' has type %r. Some unpackers extract it as a normal file, others skip it." % (n[:80], ti.type[:4]), n[:200])
                take = min(max(ti.size, 0), limits.max_archive_member_bytes)
                if take < ti.size:
                    partial = True
                if total + take > limits.max_archive_total_bytes:
                    partial = True
                    add("ARC-005", S.MEDIUM, "evasion", "Archive is too large to check completely", "Checking stopped early.")
                    break
                blob = data[ti.offset_data: ti.offset_data + take]
                total += len(blob)
                members.append((_safe_name(n), blob, take < ti.size or len(blob) < take))
                continue
            if ti.mode & 0o4000 or ti.mode & 0o2000:
                add("ARC-013", S.HIGH, "privilege", "Archive contains a file that runs with elevated rights (setuid)",
                    "'%s' is marked setuid/setgid." % n[:100], n[:200])
            take = min(ti.size, limits.max_archive_member_bytes)
            if take < ti.size:
                partial = True
            if total + take > limits.max_archive_total_bytes:
                partial = True
                add("ARC-005", S.MEDIUM, "evasion", "Archive is too large to check completely", "Checking stopped early.")
                break
            fh = tf.extractfile(ti)
            if fh is None:
                continue
            blob = fh.read(take)
            total += len(blob)
            members.append((_safe_name(n), blob, take < ti.size))
    except (tarfile.TarError, OSError, ValueError, EOFError) as e:
        partial = True
        add("ARC-007", S.HIGH, "evasion", "TAR archive is partly damaged",
            "%s. Other unpackers may still extract the rest, so it is unknown." % str(e)[:100], "")
    if strict is not None and count > strict:
        add("ARC-016", S.HIGH, "evasion", "Archive hides entries behind a damaged block or end marker",
            "A strict reader sees %d entr%s, a tolerant one %d. Some unpackers skip the damaged part and extract the rest. "
            "All entries were checked." % (strict, "y" if strict == 1 else "ies", count), "%d vs %d" % (strict, count))
    return [], members, partial


def _tar_count(data: bytes, ignore_zeros: bool, cap: int) -> Optional[int]:
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:", ignore_zeros=ignore_zeros)
        n = 0
        for _ in tf:
            n += 1
            if n > cap:
                break
        return n
    except (tarfile.TarError, OSError, ValueError, EOFError):
        return None


# ---------------------------------------------------------------------------- other formats

def inspect_pickle(data: bytes, max_ops: int = 200000) -> List[Hit]:
    hits: List[Hit] = []
    globals_found: List[str] = []
    reduce_count = 0
    strings: List[str] = []
    try:
        for i, (op, arg, _pos) in enumerate(pickletools.genops(io.BytesIO(data))):
            if i > max_ops:
                break
            if op.name in ("GLOBAL", "INST") and isinstance(arg, str):
                globals_found.append(arg.replace(" ", "."))
            elif op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8") and isinstance(arg, str):
                strings.append(arg)
            elif op.name == "STACK_GLOBAL" and len(strings) >= 2:
                globals_found.append(strings[-2] + "." + strings[-1])
            elif op.name in ("REDUCE", "BUILD", "OBJ", "NEWOBJ", "NEWOBJ_EX"):
                reduce_count += 1
    except (ValueError, EOFError, IndexError, KeyError, TypeError) as e:
        hits.append(("PKL-003", S.MEDIUM, "evasion", "Pickle data is malformed", "The pickle could not be read fully (%s)." % str(e)[:60], 1, ""))
    bad = [g for g in globals_found if _DANGEROUS_PICKLE_MODULES.match(g) and (_DANGEROUS_PICKLE_NAMES.match(g.rsplit(".", 1)[-1]) or g.split(".")[0] in ("os", "posix", "nt", "subprocess", "pty", "runpy"))]
    if bad:
        hits.append(("PKL-001", S.CRITICAL, "execution", "Pickle file runs code when loaded",
                     "Loading this file calls %s. Pickle files can execute any command." % ", ".join(sorted(set(bad))[:4]), 1, ", ".join(sorted(set(bad))[:6])))
    elif globals_found and reduce_count:
        hits.append(("PKL-002", S.MEDIUM, "execution", "Pickle file creates objects when loaded",
                     "Loading it calls %s. Pickle can run code; prefer safe formats like JSON or safetensors." % ", ".join(sorted(set(globals_found))[:4]), 1, ""))
    return hits


_PDF_JS_RE = re.compile(rb"/(?:JavaScript|JS|Launch|OpenAction|AA|EmbeddedFile|SubmitForm|ImportData|RichMedia|XFA)\b")


def inspect_pdf(data: bytes) -> List[Hit]:
    keys = sorted({m.group(0).decode() for m in _PDF_JS_RE.finditer(data[:16 * 1048576])})
    hits: List[Hit] = []
    if any(k in ("/JavaScript", "/JS", "/Launch") for k in keys):
        hits.append(("PDF-001", S.HIGH, "execution", "PDF contains scripts or launch actions",
                     "The PDF uses %s, which can run code or programs when opened." % ", ".join(keys[:6]), 1, ", ".join(keys)))
    elif "/EmbeddedFile" in keys:
        hits.append(("PDF-002", S.MEDIUM, "binary", "PDF contains embedded files", "Files are hidden inside the PDF.", 1, ""))
    return hits


def inspect_ole(data: bytes) -> List[Hit]:
    if b"_\x00V\x00B\x00A\x00_\x00P\x00R\x00O\x00J\x00E\x00C\x00T" in data or b"V\x00B\x00A\x00\x00\x00" in data:
        return [("ARC-011", S.HIGH, "execution", "Office document contains macros", "Macros are programs that can run when the document is opened.", 1, "")]
    return []


_EMBED_SIGS = [
    (re.compile(rb"MZ.{60,400}?This program cannot be run in DOS mode", re.S), "a Windows program"),
    (re.compile(rb"\x7fELF[\x01\x02][\x01\x02]\x01"), "a Linux program"),
    (re.compile(rb"PK\x03\x04.{26}", re.S), "a ZIP archive"),
    (re.compile(rb"\xcf\xfa\xed\xfe[\x07\x0c]\x00\x00[\x01\x02]"), "a macOS program"),
]


def trailing_zip(data: bytes) -> bool:
    """True when the file ends in a readable ZIP directory. unzip and most extractors find a ZIP by its end record, so a
    PDF, image or unknown file with one attached is also a ZIP archive (a polyglot), whatever its first bytes say."""
    if b"PK\x05\x06" not in data[-(65535 + 22 + 1024):]:
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return len(zf.infolist()) > 0
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError, EOFError, NotImplementedError, OverflowError):
        return False


def embedded_payloads(data: bytes, kind: str) -> List[Hit]:
    """Media files that carry a program or archive inside (polyglots, appended payloads)."""
    hits: List[Hit] = []
    window = data[16:24 * 1048576]
    for rx, what in _EMBED_SIGS:
        if what == "a ZIP archive" and kind in ("woff2",):
            continue
        m = rx.search(window)
        if m:
            off = m.start() + 16
            sev = S.HIGH if what != "a ZIP archive" else S.MEDIUM
            if what == "a ZIP archive" and kind in ("pdf",):
                continue
            hits.append(("BIN-005", sev, "binary", "%s file hides %s inside" % (kind.upper(), what),
                         "At byte %d of this %s file starts %s. Images and documents do not normally contain that." % (off, kind, what), 1, "offset %d" % off))
            break
    return hits


_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{6,}")
_U16_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def binary_strings(data: bytes, limit: int = 4 * 1048576, max_total: int = 2 * 1048576) -> str:
    out: List[str] = []
    size = 0
    for rx, enc in ((_ASCII_STR_RE, "ascii"), (_U16_STR_RE, "utf-16-le")):
        for m in rx.finditer(data[:limit]):
            s = m.group(0).decode(enc, "replace")
            out.append(s)
            size += len(s)
            if size > max_total:
                break
    return "\n".join(out)
