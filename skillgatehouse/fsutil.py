"""File system helpers shared by the scanner, the lockfile and the installer.

Two Windows details matter for safety:

* ``os.DirEntry.stat()`` is built from the directory listing there and reports ``st_ino`` and ``st_dev`` as 0.
  The identity of a listed file therefore comes from ``os.lstat()``, which opens the file and reports real values.
* Directory junctions and other reparse points that redirect to another path are links, although
  ``stat.S_ISLNK()`` is false for them. They are recognised by the name-surrogate bit of their reparse tag.

``os.open`` has no ``O_NOFOLLOW`` on Windows, so a file is compared with what was listed after it is opened.
"""

from __future__ import annotations

import os
import stat

O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
O_BINARY = getattr(os, "O_BINARY", 0)

# IsReparseTagNameSurrogate(): set for symbolic links, junctions (mount points) and other tags that stand for another path.
_REPARSE_NAME_SURROGATE = 0x20000000


class FileChanged(OSError):
    """The file that was opened is not the file that was listed (swapped, replaced by a link, or changed)."""

    def __init__(self, msg: str = "file changed while scanning"):
        super().__init__(msg)
        self.strerror = msg


def is_link(st) -> bool:
    """True for symbolic links and, on Windows, for junctions and other path-redirecting reparse points."""
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool((getattr(st, "st_reparse_tag", 0) or 0) & _REPARSE_NAME_SURROGATE)


def has_identity(st) -> bool:
    return bool(st.st_ino or st.st_dev)


def same_file(listed, opened) -> bool:
    """Is `opened` (stat of what was opened, or of the path again) still the regular file that was `listed`?

    When the file system reports a file identity (inode and device), that identity must match. Some file systems
    report 0 for both. Then size and modification time must match instead: weaker, but never "anything goes"."""
    if not stat.S_ISREG(opened.st_mode):
        return False
    if has_identity(listed) and has_identity(opened):
        return (listed.st_ino, listed.st_dev) == (opened.st_ino, opened.st_dev)
    return listed.st_size == opened.st_size and listed.st_mtime_ns == opened.st_mtime_ns


def open_listed(path: str, listed, extra_flags: int = 0) -> int:
    """Open a regular file read-only without following a final link, and check that it is the file that was listed.

    Raises FileChanged if it is not. On Windows, where os.open follows links, the name is checked again after
    opening, so a link put in place between listing and opening is noticed."""
    fd = os.open(path, os.O_RDONLY | O_NOFOLLOW | O_BINARY | extra_flags)
    try:
        if not same_file(listed, os.fstat(fd)):
            raise FileChanged()
        if not O_NOFOLLOW:
            now = os.lstat(path)
            if is_link(now) or not same_file(listed, now):
                raise FileChanged()
        return fd
    except BaseException:
        os.close(fd)
        raise


def link_target_inside(root: str, absdir: str, target: str) -> bool:
    """Does a link target (as read with os.readlink) stay inside root? Compared without case on Windows."""
    if target.startswith("\\\\?\\") or target.startswith("\\??\\"):
        target = target[4:]
    resolved = os.path.normcase(os.path.normpath(os.path.join(absdir, target)))
    base = os.path.normcase(root).rstrip("\\/")
    return resolved == base or resolved.startswith(base + os.sep)
