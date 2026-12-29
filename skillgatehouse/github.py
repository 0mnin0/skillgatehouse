"""Minimal, optional GitHub client.

* Only used when the user passes --online.
* Talks only to api.github.com and raw.githubusercontent.com over HTTPS; redirects elsewhere are refused.
* Unauthenticated by default. A token is used only if the user names an environment variable
  with --github-token-env; the scanner never looks for tokens on its own.
* Every downloaded file is checked against the git blob SHA-1 from the tree listing, so the
  content is exactly what the pinned commit contains.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import TOOL_NAME, __version__

ALLOWED_HOSTS = {"api.github.com", "raw.githubusercontent.com", "codeload.github.com"}
API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
TIMEOUT = 20
_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})")
_SHA_RE = re.compile(r"[0-9a-f]{40}")

Fetcher = Callable[[str, Dict[str, str], int], Tuple[int, bytes]]


class GitHubError(Exception):
    pass


class _NoForeignRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urllib.parse.urlparse(newurl).hostname or ""
        if urllib.parse.urlparse(newurl).scheme != "https" or host not in ALLOWED_HOSTS:
            raise GitHubError("refused redirect to %s" % host)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_fetch(url: str, headers: Dict[str, str], limit: int) -> Tuple[int, bytes]:
    p = urllib.parse.urlparse(url)
    if p.scheme != "https" or p.hostname not in ALLOWED_HOSTS:
        raise GitHubError("refused host %s" % p.hostname)
    opener = urllib.request.build_opener(_NoForeignRedirect())
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            data = resp.read(limit + 1)
            if len(data) > limit:
                raise GitHubError("response too large: %s" % url)
            return resp.status, data
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        raise GitHubError("network error: %s" % getattr(e, "reason", e))


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()  # nosec - git object id, not for security


def check_name(s: str) -> str:
    if not _NAME_RE.fullmatch(s or "") or ".." in s:
        raise GitHubError("invalid GitHub name: %r" % s)
    return s


def check_path(p: str) -> str:
    p = (p or "").strip("/")
    if not p:
        return ""
    parts = p.split("/")
    if any(x in ("", ".", "..") for x in parts) or "\\" in p or "\0" in p:
        raise GitHubError("invalid path inside repository: %r" % p)
    return p


class GitHub:
    def __init__(self, token_env: Optional[str] = None, fetcher: Optional[Fetcher] = None):
        self.fetch = fetcher or _default_fetch
        self.token = None
        if token_env:
            # Only the variable the user explicitly named is read.
            self.token = os.environ.get(token_env) or None
        self.downloaded = 0

    def _headers(self, api: bool) -> Dict[str, str]:
        h = {"User-Agent": "%s/%s" % (TOOL_NAME, __version__)}
        if api:
            h["Accept"] = "application/vnd.github+json"
            h["X-GitHub-Api-Version"] = "2022-11-28"
        if self.token and api:
            h["Authorization"] = "Bearer " + self.token
        return h

    def api(self, path: str) -> Any:
        status, data = self.fetch(API + path, self._headers(True), MAX_JSON_BYTES)
        if status == 404:
            raise GitHubError("not found: %s" % path)
        if status in (403, 429):
            raise GitHubError("GitHub refused the request (rate limit without token?): %s" % path)
        if status != 200:
            raise GitHubError("GitHub returned HTTP %d for %s" % (status, path))
        try:
            return json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise GitHubError("invalid JSON from GitHub")

    def repo(self, owner: str, repo: str) -> Dict[str, Any]:
        return self.api("/repos/%s/%s" % (check_name(owner), check_name(repo)))

    def user(self, login: str) -> Dict[str, Any]:
        return self.api("/users/%s" % check_name(login))

    def resolve_commit(self, owner: str, repo: str, ref: Optional[str]) -> str:
        if ref and _SHA_RE.fullmatch(ref):
            # GitHub serves any commit of the whole fork network under the parent's name. Accept a commit id only if
            # it is part of the named repository's default branch, so "owner/repo@<sha>" cannot point at a fork's code.
            default = self.repo(owner, repo).get("default_branch") or "main"
            if not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", default) or ".." in default:
                raise GitHubError("unexpected default branch name")
            d = self.api("/repos/%s/%s/compare/%s...%s" % (check_name(owner), check_name(repo),
                                                           urllib.parse.quote(default, safe=""), ref.lower()))
            if not isinstance(d, dict) or d.get("status") not in ("behind", "identical"):
                raise GitHubError("commit %s is not on the default branch of %s/%s; pass a branch or tag name instead"
                                  % (ref[:12], owner, repo))
            return ref.lower()
        if not ref:
            ref = self.repo(owner, repo).get("default_branch") or "main"
        if not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", ref) or ".." in ref:
            raise GitHubError("invalid ref: %r" % ref)
        d = self.api("/repos/%s/%s/commits/%s" % (check_name(owner), check_name(repo), urllib.parse.quote(ref, safe="")))
        sha = d.get("sha", "") if isinstance(d, dict) else ""
        if not _SHA_RE.fullmatch(sha):
            raise GitHubError("could not resolve %s" % ref)
        return sha

    def commits_for(self, owner: str, repo: str, commit: str, path: str) -> List[Dict[str, Any]]:
        """Up to 100 commits that touched a file, newest first, seen from the given commit."""
        d = self.api("/repos/%s/%s/commits?sha=%s&path=%s&per_page=100" % (check_name(owner), check_name(repo), commit,
                                                                           urllib.parse.quote(check_path(path), safe="")))
        return [e for e in d if isinstance(e, dict) and _SHA_RE.fullmatch(str(e.get("sha")))] if isinstance(d, list) else []

    def tree(self, owner: str, repo: str, commit: str) -> List[Dict[str, Any]]:
        d = self.api("/repos/%s/%s/git/trees/%s?recursive=1" % (check_name(owner), check_name(repo), commit))
        if d.get("truncated"):
            raise GitHubError("repository tree too large to list completely")
        return [e for e in d.get("tree", []) if isinstance(e, dict)]

    def raw(self, owner: str, repo: str, commit: str, path: str, expect_blob_sha: str) -> bytes:
        url = "%s/%s/%s/%s/%s" % (RAW, check_name(owner), check_name(repo), commit,
                                  "/".join(urllib.parse.quote(x) for x in check_path(path).split("/")))
        status, data = self.fetch(url, self._headers(False), MAX_FILE_BYTES)
        if status != 200:
            raise GitHubError("could not download %s (HTTP %d)" % (path, status))
        self.downloaded += len(data)
        if self.downloaded > MAX_TOTAL_BYTES:
            raise GitHubError("download limit reached")
        if git_blob_sha1(data) != expect_blob_sha:
            raise GitHubError("content of %s does not match the commit (possible tampering)" % path)
        return data


class Source:
    """A parsed install source."""

    def __init__(self, kind: str, path: str = "", owner: str = "", repo: str = "", ref: Optional[str] = None, subpath: str = ""):
        self.kind = kind
        self.path = path
        self.owner = owner
        self.repo = repo
        self.ref = ref
        self.subpath = subpath

    def describe(self) -> str:
        if self.kind == "local":
            return self.path
        return "github:%s/%s%s%s" % (self.owner, self.repo, ("/" + self.subpath) if self.subpath else "", ("@" + self.ref) if self.ref else "")

    def to_dict(self, commit: Optional[str] = None) -> Dict[str, Any]:
        if self.kind == "local":
            return {"type": "local", "path": os.path.abspath(self.path)}
        d = {"type": "github", "owner": self.owner, "repo": self.repo, "path": self.subpath}
        if commit:
            d["commit"] = commit
        if self.ref:
            d["ref"] = self.ref
        return d


def parse_source(s: str) -> Source:
    m = re.match(r"^github:([^/@\s]+)/([^/@\s]+)(?:/([^@\s]*))?(?:@(\S+))?\Z", s)
    if m:
        return Source("github", owner=check_name(m.group(1)), repo=check_name(m.group(2).removesuffix(".git") if hasattr(str, "removesuffix") else re.sub(r"\.git$", "", m.group(2))),
                      subpath=check_path(m.group(3) or ""), ref=m.group(4))
    m = re.match(r"^https://github\.com/([^/\s]+)/([^/\s]+?)(?:\.git)?(?:/(?:tree|blob)/([^/\s]+)(?:/(\S*))?)?/?\Z", s)
    if m:
        return Source("github", owner=check_name(m.group(1)), repo=check_name(m.group(2)), ref=m.group(3), subpath=check_path(m.group(4) or ""))
    return Source("local", path=s)
