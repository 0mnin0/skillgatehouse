"""Unicode tricks: invisible characters, bidi controls, tag smuggling, homoglyphs.

Also builds the normalised text view used by the pattern rules, so that a keyword
split by invisible characters or written with look-alike letters still matches.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Dict, List, Optional, Tuple

from .model import Severity

CODE_KINDS = {"python", "js", "shell", "powershell", "batch", "json", "yaml", "toml", "vbscript",
              "applescript", "ruby", "perl", "php", "lua", "html", "svg"}

# Look-alike letters mapped to ASCII. Cyrillic, Greek, Armenian, Latin extensions.
CONFUSABLES: Dict[str, str] = {
    # Cyrillic lower
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04bb": "h",
    "\u04cf": "l", "\u051b": "q", "\u051d": "w", "\u0475": "v", "\u0491": "r", "\u0261": "g",
    "\u043a": "k", "\u0432": "b", "\u043d": "h", "\u0442": "t", "\u043c": "m", "\u0457": "i",
    # Cyrillic upper
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
    "\u0406": "I", "\u0408": "J", "\u0405": "S", "\u051a": "Q", "\u051c": "W", "\u0417": "3",
    # Greek
    "\u03bf": "o", "\u03b1": "a", "\u03bd": "v", "\u03c1": "p", "\u03c5": "u", "\u03b9": "i",
    "\u03ba": "k", "\u03c7": "x", "\u03c4": "t", "\u03b5": "e", "\u0391": "A", "\u0392": "B",
    "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    # Armenian and others
    "\u0585": "o", "\u057d": "u", "\u0578": "n", "\u0570": "h", "\u0561": "w", "\u0566": "q",
    "\u0131": "i", "\u0237": "j", "\u01c0": "l", "\u2170": "i", "\u217c": "l", "\u0269": "i",
    "\u13a0": "D", "\u13a1": "R", "\u13a2": "T", "\u13a9": "Y", "\u13aa": "A", "\u13ab": "J",
    "\u13ac": "E", "\u13b3": "W", "\u13b7": "M", "\u13bb": "H", "\u13c0": "G", "\u13c2": "h",
    "\u13c3": "Z", "\u13cf": "b", "\u13d2": "R", "\u13da": "S", "\u13de": "L", "\u13df": "C",
    "\u13e2": "P", "\u13e6": "K", "\u13f4": "B",
}

_ZW_CHARS = "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u180e\u034f\u115f\u1160\u3164\uffa0\u17b4\u17b5"
_BIDI_STRONG = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
_BIDI_MARKS = "\u200e\u200f\u061c"

_SPECIAL_RE = re.compile(
    "[\xad" + _ZW_CHARS + _BIDI_STRONG + _BIDI_MARKS +
    "\u206a-\u206f\ufe00-\ufe0f\ufff9-\ufffb\u2028\u2029"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef\U0001d173-\U0001d17a]+"
)
_STRIP_FOR_VIEW_RE = re.compile(
    "[\xad" + _ZW_CHARS + _BIDI_STRONG + _BIDI_MARKS +
    "\u206a-\u206f\ufe00-\ufe0f\ufff9-\ufffb"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef\U0001d173-\U0001d17a]"
)
_LETTER_WORD_RE = re.compile(r"[^\W\d_]+")
_NONLATIN_CHAR_RE = re.compile(r"[Ͱ-ϿЀ-ԯ\u0530-\u058fᎠ-\u13ff]")


class _NonLatinWords:
    """Letter runs that contain a Greek, Cyrillic, Armenian or Cherokee letter (linear: words first, then a check)."""

    @staticmethod
    def finditer(text):
        for m in _LETTER_WORD_RE.finditer(text):
            if _NONLATIN_CHAR_RE.search(m.group(0)):
                yield m


_NONLATIN_WORD_RE = _NonLatinWords()
_STYLED_RE = re.compile("[\uff01-\uff5e\U0001d400-\U0001d7ff\U0001f130-\U0001f189\u2460-\u24ff]+")
_HAS_SPECIAL_QUICK = re.compile("[\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U000e0000-\U000e007f\U000e0100-\U000e01ef\U0001d173-\U0001d17a\uff01-\uff5e\U0001d400-\U0001d7ff\u0370-\u03ff\u0400-\u052f\u0530-\u058f\u13a0-\u13ff\u2460-\u24ff\U0001f130-\U0001f189\u2170-\u217f\u0131\u0237\u01c0\u0269\u0261]")


def _is_emojiish(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2B00 <= cp <= 0x2BFF
        or 0x2190 <= cp <= 0x21FF
        or 0x2300 <= cp <= 0x23FF
        or cp in (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x20E3, 0xFE0F)
        or ch.isdigit() or ch in "#*"
    )


def _is_joining_script(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    # Arabic, Syriac, Persian, Indic and other scripts where ZWNJ/ZWJ are legitimate.
    return 0x0600 <= cp <= 0x08FF or 0x0900 <= cp <= 0x0DFF or 0x0F00 <= cp <= 0x0FFF or 0x1780 <= cp <= 0x17FF


def _is_rtl(ch: str) -> bool:
    if not ch:
        return False
    return unicodedata.bidirectional(ch) in ("R", "AL", "AN")


def decode_tags(run: str) -> str:
    out = []
    for ch in run:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
    return "".join(out)


def decode_variation_selectors(run: str) -> bytes:
    out = bytearray()
    for ch in run:
        cp = ord(ch)
        if 0xFE00 <= cp <= 0xFE0F:
            out.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            out.append(cp - 0xE0100 + 16)
    return bytes(out)


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    ok = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    return ok / len(b)


def decode_zero_width_bits(run: str) -> Optional[str]:
    """Try common zero-width steganography encodings (two symbols = bits)."""
    symbols = [c for c in run if c in "\u200b\u200c\u200d\u2060\ufeff"]
    distinct = sorted(set(symbols))
    if len(symbols) < 16 or len(distinct) < 2:
        return None
    for zero, one in ((a, b) for a in distinct for b in distinct if a != b):
        bits = "".join("0" if c == zero else "1" if c == one else "" for c in symbols)
        if len(bits) < 16:
            continue
        data = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8))
        if _printable_ratio(data) > 0.9:
            return data.decode("ascii", "replace")
    return None


def normalize_view(text: str) -> str:
    """Remove invisible characters, apply NFKC, map look-alike letters to ASCII.

    The number of newlines is preserved so line numbers stay valid.
    """
    if not _HAS_SPECIAL_QUICK.search(text):
        return text
    t = _STRIP_FOR_VIEW_RE.sub("", text)
    t = "\n".join(unicodedata.normalize("NFKC", part) for part in t.split("\n"))
    if any(ch in CONFUSABLES for ch in t):
        t = t.translate(str.maketrans(CONFUSABLES))
    return t


class UnicodeIssue:
    __slots__ = ("rule_id", "severity", "title", "message", "offset", "decoded")

    def __init__(self, rule_id, severity, title, message, offset, decoded=None):
        self.rule_id = rule_id
        self.severity = severity
        self.title = title
        self.message = message
        self.offset = offset
        self.decoded = decoded


def _script_of(ch: str) -> str:
    cp = ord(ch)
    if cp < 0x250 or 0x1E00 <= cp <= 0x1EFF:
        return "latin"
    if 0x0370 <= cp <= 0x03FF:
        return "greek"
    if 0x0400 <= cp <= 0x052F:
        return "cyrillic"
    if 0x0530 <= cp <= 0x058F:
        return "armenian"
    if 0x13A0 <= cp <= 0x13FF:
        return "cherokee"
    return "other"


SENSITIVE_WORDS = {
    "anthropic", "claude", "openai", "github", "google", "microsoft", "apple", "amazon", "aws",
    "eval", "exec", "system", "popen", "subprocess", "import", "require", "curl", "wget", "bash",
    "powershell", "token", "secret", "password", "ignore", "instructions", "admin", "sudo",
    "process", "child_process", "fetch", "http", "https", "socket", "base64", "env", "environ",
}


def scan_unicode(text: str, kind: str) -> List[UnicodeIssue]:
    issues: List[UnicodeIssue] = []
    if not _HAS_SPECIAL_QUICK.search(text):
        return issues
    is_code = kind in CODE_KINDS
    n = len(text)
    for m in _SPECIAL_RE.finditer(text):
        run = m.group(0)
        start, end = m.start(), m.end()
        before = text[start - 1] if start > 0 else ""
        after = text[end] if end < n else ""

        tags = [c for c in run if 0xE0000 <= ord(c) <= 0xE007F]
        if tags:
            # Emoji subdivision flags (e.g. England, Scotland) use tag characters after U+1F3F4.
            if before == "\U0001F3F4" and run.endswith("\U000E007F"):
                pass
            else:
                hidden = decode_tags(run)
                issues.append(UnicodeIssue(
                    "UNI-001", Severity.CRITICAL, "Hidden text in invisible Unicode tag characters",
                    "This text is invisible to people but readable by AI models. "
                    "It is a known way to smuggle instructions past a human reviewer.",
                    start, hidden or None))
                continue

        vs = [c for c in run if 0xFE00 <= ord(c) <= 0xFE0F or 0xE0100 <= ord(c) <= 0xE01EF]
        if vs:
            legit = (len(run) == 1 and run in "\ufe0e\ufe0f" and (_is_emojiish(before) or before))
            if len(vs) >= 6:
                data = decode_variation_selectors(run)
                decoded = data.decode("utf-8", "replace") if _printable_ratio(data) > 0.8 else None
                issues.append(UnicodeIssue(
                    "UNI-002", Severity.CRITICAL if decoded else Severity.HIGH,
                    "Data hidden in Unicode variation selectors",
                    "A long run of invisible variation selectors can encode hidden bytes "
                    "(\"emoji smuggling\"). People do not see it, models and programs can read it.",
                    start, decoded))
                continue
            if any(0xE0100 <= ord(c) <= 0xE01EF for c in vs) and not legit:
                issues.append(UnicodeIssue(
                    "UNI-002", Severity.MEDIUM, "Unusual invisible variation selector",
                    "Supplementary variation selectors are rarely used in normal text.", start))
                continue

        bidi = [c for c in run if c in _BIDI_STRONG]
        if bidi:
            sev = Severity.HIGH if is_code else Severity.MEDIUM
            issues.append(UnicodeIssue(
                "UNI-003", sev, "Text-direction control characters (bidi)",
                "These characters can make text or code display differently from how it is "
                "actually read or executed (\"Trojan Source\").", start))
            continue

        marks = [c for c in run if c in _BIDI_MARKS]
        if marks and len(marks) == len(run):
            if _is_rtl(before) or _is_rtl(after):
                continue
            issues.append(UnicodeIssue(
                "UNI-003", Severity.MEDIUM if is_code else Severity.LOW,
                "Invisible direction mark outside right-to-left text",
                "Direction marks are normal in Arabic or Hebrew text but unusual here.", start))
            continue

        if all(c in "\u2028\u2029" for c in run):
            if is_code:
                issues.append(UnicodeIssue(
                    "UNI-005", Severity.LOW, "Unicode line separator in code",
                    "Some tools treat this as a line break and others do not, which can hide code.",
                    start))
            continue

        zws = [c for c in run if c in _ZW_CHARS or c == "\xad" or 0x206A <= ord(c) <= 0x206F
               or 0xFFF9 <= ord(c) <= 0xFFFB or 0x1D173 <= ord(c) <= 0x1D17A]
        if not zws:
            continue
        if start == 0 and run == "\ufeff":
            continue  # byte-order mark
        if run in ("\u200d", "\u200d\ufe0f") and (_is_emojiish(before) or _is_emojiish(after)):
            continue  # emoji ZWJ sequence
        if run in ("\u200c", "\u200d") and (_is_joining_script(before) or _is_joining_script(after)):
            continue  # Persian / Indic shaping
        if run == "\xad" and not is_code:
            if before.isalpha() and after.isalpha():
                issues.append(UnicodeIssue(
                    "UNI-004", Severity.LOW, "Soft hyphen inside a word",
                    "Soft hyphens are invisible and can break up keywords.", start))
            continue
        if len(run) >= 16:
            hidden = decode_zero_width_bits(run)
            issues.append(UnicodeIssue(
                "UNI-004", Severity.CRITICAL if hidden else Severity.HIGH,
                "Long run of invisible zero-width characters",
                "Many invisible characters in a row are a known way to hide encoded data or "
                "instructions in text that looks normal.", start, hidden))
            continue
        inside_word = (before.isalnum() or before == "_") and (after.isalnum() or after == "_")
        if inside_word:
            issues.append(UnicodeIssue(
                "UNI-004", Severity.MEDIUM, "Invisible character inside a word",
                "An invisible character splits a word. This defeats simple keyword checks and "
                "can make a command or name look different from what runs.", start))
        else:
            issues.append(UnicodeIssue(
                "UNI-004", Severity.LOW, "Invisible zero-width character",
                "An invisible character that serves no visible purpose here.", start))

    # Homoglyphs: words mixing Latin with Cyrillic/Greek/Armenian look-alikes.
    for m in _NONLATIN_WORD_RE.finditer(text):
        word = m.group(0)
        if len(word) < 2:
            continue
        scripts = {_script_of(c) for c in word if c.isalpha()}
        mapped = word.translate(str.maketrans(CONFUSABLES))
        if "latin" in scripts and len(scripts) > 1:
            sensitive = mapped.lower() in SENSITIVE_WORDS
            sev = Severity.HIGH if (is_code or sensitive) else Severity.MEDIUM
            issues.append(UnicodeIssue(
                "UNI-006", sev, "Look-alike letters mixed into a word (homoglyphs)",
                "This word mixes Latin letters with look-alike letters from another alphabet "
                "(it reads as '%s'). This is used to fake names, links or commands." % mapped,
                m.start(), mapped))
        elif scripts and scripts <= {"cyrillic", "greek", "armenian", "cherokee"}:
            if all(c in CONFUSABLES for c in word) and mapped.isascii():
                if is_code or mapped.lower() in SENSITIVE_WORDS:
                    issues.append(UnicodeIssue(
                        "UNI-006", Severity.HIGH, "Word made entirely of look-alike letters",
                        "This word looks like '%s' but uses letters from another alphabet." % mapped,
                        m.start(), mapped))

    if is_code:
        for m in _STYLED_RE.finditer(text):
            styled = m.group(0)
            norm = unicodedata.normalize("NFKC", styled)
            if norm != styled and any(c.isalnum() for c in norm):
                issues.append(UnicodeIssue(
                    "UNI-007", Severity.MEDIUM, "Styled look-alike letters in code",
                    "Full-width or mathematical letters turn into normal letters when normalised "
                    "(Python does this for names), so code can hide what it calls.",
                    m.start(), norm))
    return issues
