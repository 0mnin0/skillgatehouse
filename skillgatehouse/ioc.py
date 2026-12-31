"""Indicators of compromise from replaceable JSON files (never from the scanned target).

Indicators marked context_only are shown as supporting evidence but never decide a result
on their own (e.g. shared cloud IPs, decoy program hashes, generic file names).
"""

from __future__ import annotations

import json
import os
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

DEFAULT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "iocs.json")
MAX_IOC_FILE_BYTES = 32 * 1024 * 1024

_DOMAIN_IN_TEXT_RE = re.compile(r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.I)
_IP_RE = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
_GH_REPO_RE = re.compile(r"github(?:usercontent)?\.com[/:]([\w.-]{1,39})/([\w.-]{1,100})", re.I)
_GH_ACCOUNT_RE = re.compile(r"(?:github\.com/|@)([\w-]{1,39})", re.I)


def refang(text: str) -> str:
    t = text.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[dot]", ".").replace("(dot)", ".")
    t = re.sub(r"\bhxxp(s?)", r"http\1", t, flags=re.I)
    t = t.replace("[:]", ":").replace("[://]", "://")
    return t


class IocMatch:
    __slots__ = ("kind", "value", "campaign", "campaign_name", "note", "context_only", "confidence", "line")

    def __init__(self, kind, value, campaign, campaign_name, note, context_only, confidence, line=None):
        self.kind = kind
        self.value = value
        self.campaign = campaign
        self.campaign_name = campaign_name
        self.note = note
        self.context_only = context_only
        self.confidence = confidence
        self.line = line


class IocDb:
    def __init__(self):
        self.sha256: Dict[str, Tuple] = {}
        self.domains: Dict[str, Tuple] = {}
        self.ips: Dict[str, Tuple] = {}
        self.urls: Dict[str, Tuple] = {}
        self.repos: Dict[str, Tuple] = {}
        self.accounts: Dict[str, Tuple] = {}
        self.packages: Dict[Tuple[str, str], Tuple] = {}
        self.package_versions: Dict[Tuple[str, str], Set[str]] = {}
        self.filenames: Dict[str, Tuple] = {}
        self.strings: List[Tuple[str, Tuple]] = []
        self.domain_patterns: List[Tuple[re.Pattern, Tuple]] = []
        self.sources: List[str] = []
        self.errors: List[str] = []

    @property
    def size(self) -> int:
        return (len(self.sha256) + len(self.domains) + len(self.ips) + len(self.urls) + len(self.repos) + len(self.accounts)
                + len(self.packages) + len(self.filenames) + len(self.strings) + len(self.domain_patterns))

    def load(self, path: str):
        try:
            st = os.stat(path)
            if st.st_size > MAX_IOC_FILE_BYTES:
                self.errors.append("%s: file too large" % path)
                return
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError, RecursionError) as e:
            self.errors.append("%s: %s" % (path, str(e)[:100]))
            return
        if not isinstance(data, dict) or not isinstance(data.get("campaigns"), list):
            self.errors.append("%s: missing 'campaigns' list" % path)
            return
        self.sources.append(path)
        for c in data["campaigns"]:
            if isinstance(c, dict):
                self._load_campaign(c)

    def _load_campaign(self, c: dict):
        cid = str(c.get("id", "unknown"))[:80]
        cname = str(c.get("name", cid))[:120]
        conf = str(c.get("confidence", "unknown"))[:20]
        ind = c.get("indicators") if isinstance(c.get("indicators"), dict) else {}

        def meta(e, ctx=False):
            note = e.get("note", "") if isinstance(e, dict) else ""
            co = bool(e.get("context_only")) if isinstance(e, dict) else False
            own = str(e.get("confidence") or conf)[:20] if isinstance(e, dict) else conf  # a value can be less certain than its campaign
            return (cid, cname, str(note)[:200], co or ctx, own)

        def entries(key):
            v = ind.get(key)
            if not isinstance(v, list):
                return []
            return [(e.get("value") if isinstance(e, dict) else e, e) for e in v if (isinstance(e, dict) and isinstance(e.get("value"), str)) or isinstance(e, str)]

        def compact(key):
            """Long lists: plain strings, or groups {"values": [...], "source": ..., "confidence": ..., "note": ...}."""
            lst = ind.get(key) if isinstance(ind.get(key), list) else []
            yield [e.lower() for e in lst if isinstance(e, str)], (cid, cname, "", False, conf)
            for e in lst:
                if isinstance(e, dict) and isinstance(e.get("values"), list):
                    yield [v.lower() for v in e["values"] if isinstance(v, str)], meta(e)

        for values, m in compact("sha256_compact"):
            self.sha256.update(dict.fromkeys(values, m))
        for values, m in compact("github_repos_compact"):
            self.repos.update(dict.fromkeys(values, m))
        for v, e in entries("sha256"):
            self.sha256[v.lower()] = meta(e)
        for v, e in entries("sha256_context"):
            self.sha256[v.lower()] = meta(e, True)
        for v, e in entries("domains"):
            self.domains[refang(v).lower().strip(".")] = meta(e)
        for v, e in entries("ips"):
            self.ips[refang(v)] = meta(e)
        for v, e in entries("urls"):
            self.urls[refang(v).lower().rstrip("/")] = meta(e)
        for v, e in entries("github_repos"):
            self.repos[v.lower()] = meta(e)
        for v, e in entries("github_accounts"):
            self.accounts[v.lower()] = meta(e)
        for v, e in entries("filenames"):
            self.filenames[v.lower()] = meta(e)
        for v, e in entries("strings"):
            if len(v) >= 6:
                self.strings.append((v, meta(e)))
        for v, e in entries("domain_patterns"):
            try:
                if len(v) <= 300:
                    self.domain_patterns.append((re.compile(v, re.I), meta(e)))
            except re.error:
                self.errors.append("bad domain pattern in %s" % cid)
        pk = ind.get("packages")
        if isinstance(pk, dict):
            for eco, lst in pk.items():
                if not isinstance(lst, list):
                    continue
                for e in lst:
                    if isinstance(e, dict) and isinstance(e.get("value"), str):
                        key = (str(eco).lower(), e["value"].lower())
                        self.packages[key] = meta(e)
                        vs = e.get("versions")
                        if isinstance(vs, list):
                            self.package_versions[key] = {str(x) for x in vs}

    # ------------------------------------------------------------------ matching
    def _m(self, kind, value, meta, line=None) -> IocMatch:
        cid, cname, note, co, conf = meta
        return IocMatch(kind, value, cid, cname, note, co, conf, line)

    def match_hash(self, sha256: str) -> Optional[IocMatch]:
        meta = self.sha256.get(sha256.lower())
        return self._m("sha256", sha256, meta) if meta else None

    def match_filename(self, name: str) -> Optional[IocMatch]:
        meta = self.filenames.get(name.lower())
        return self._m("filename", name, meta) if meta else None

    def match_package(self, eco: str, spec: str, line=None) -> Optional[IocMatch]:
        name, _, ver = spec.rpartition("@") if spec.count("@") > (1 if spec.startswith("@") else 0) else (spec, "", "")
        name = name or spec
        for sep in ("==", ">=", "<=", "~=", "!="):
            if sep in spec:
                name, ver = spec.split(sep, 1)
        key = (eco.lower(), name.lower().strip())
        meta = self.packages.get(key)
        if not meta:
            return None
        vers = self.package_versions.get(key)
        if vers and ver and ver.strip() not in vers:
            return None
        return self._m("package", "%s:%s" % key + ("@" + ver if ver else ""), meta, line)

    def match_text(self, text: str, line_of=None, limit: int = 50) -> List[IocMatch]:
        out: List[IocMatch] = []
        if not text:
            return out
        t = refang(text) if ("[.]" in text or "hxxp" in text.lower() or "(.)" in text) else text
        low = t.lower()
        seen = set()

        def push(kind, value, meta, pos):
            if (kind, value) in seen or len(out) >= limit:
                return
            seen.add((kind, value))
            out.append(self._m(kind, value, meta, line_of(pos) if line_of else None))

        if self.urls:
            for u, meta in self.urls.items():
                p = low.find(u)
                if p >= 0:
                    push("url", u, meta, p)
        for m in _DOMAIN_IN_TEXT_RE.finditer(low):
            d = m.group(1).strip(".")
            if len(d) > 253:  # longer than any real host name: only its last labels can be one
                d = d[-253:].split(".", 1)[-1]
            parts = d.split(".")
            for k in range(len(parts) - 1):
                cand = ".".join(parts[k:])
                meta = self.domains.get(cand)
                if meta:
                    push("domain", cand, meta, m.start())
                    break
            for rx, meta in self.domain_patterns:
                if rx.search(d):
                    push("domain", d, meta, m.start())
                    break
        if self.ips:
            for m in _IP_RE.finditer(t):
                meta = self.ips.get(m.group(1))
                if meta:
                    push("ip", m.group(1), meta, m.start())
        if self.repos or self.accounts:
            for m in _GH_REPO_RE.finditer(t):
                owner, repo = m.group(1).lower(), re.sub(r"\.git$", "", m.group(2).lower())
                meta = self.repos.get(owner + "/" + repo)
                if meta:
                    push("github_repo", owner + "/" + repo, meta, m.start())
                elif owner in self.accounts:
                    push("github_account", owner, self.accounts[owner], m.start())
        for s, meta in self.strings:
            p = t.find(s)
            if p >= 0:
                push("string", s, meta, p)
        return out

    def match_repo(self, owner_repo: str) -> Optional[IocMatch]:
        meta = self.repos.get(owner_repo.lower())
        if meta:
            return self._m("github_repo", owner_repo, meta)
        owner = owner_repo.split("/")[0].lower()
        meta = self.accounts.get(owner)
        return self._m("github_account", owner, meta) if meta else None


_default_db: Optional[IocDb] = None  # the bundled list is read once per process; nobody changes a loaded list


def load_db(extra_files: Iterable[str] = (), use_default: bool = True) -> IocDb:
    global _default_db
    extra = list(extra_files)
    if use_default and not extra:
        if _default_db is None:
            db = IocDb()
            if os.path.exists(DEFAULT_FILE):
                db.load(DEFAULT_FILE)
            _default_db = db
        return _default_db
    db = IocDb()
    if use_default and os.path.exists(DEFAULT_FILE):
        db.load(DEFAULT_FILE)
    for p in extra:
        db.load(p)
    return db
