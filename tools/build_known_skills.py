"""Build skillgatehouse/data/known_skills.json from local clones of official skill repositories.

Usage: python3 tools/build_known_skills.py OWNER/REPO=/path/to/clone [...]
Reads files only; records the git blob SHA-1 of every file of every skill folder (a folder with SKILL.md).
"""

import hashlib
import json
import os
import subprocess  # only to ask git for the commit id of the local clone
import sys
import time


def blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def main(argv):
    out = {"schema": 1, "updated": time.strftime("%Y-%m-%d"), "about": "Official skills used to recognise copies and modified forks. "
           "Replaceable data; regenerate with tools/build_known_skills.py.", "skills": []}
    for spec in argv:
        repo, path = spec.split("=", 1)
        commit = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        for dirpath, dirnames, filenames in os.walk(path):
            dirnames[:] = sorted(d for d in dirnames if d != ".git")
            if "SKILL.md" not in filenames:
                continue
            rel_dir = os.path.relpath(dirpath, path).replace(os.sep, "/")
            files = {}
            for dp, dn, fn in os.walk(dirpath):
                dn[:] = sorted(d for d in dn if d != ".git")
                for f in sorted(fn):
                    p = os.path.join(dp, f)
                    if os.path.islink(p) or not os.path.isfile(p):
                        continue
                    with open(p, "rb") as fh:
                        files[os.path.relpath(p, dirpath).replace(os.sep, "/")] = blob_sha1(fh.read())
            name = None
            with open(os.path.join(dirpath, "SKILL.md"), encoding="utf-8", errors="replace") as fh:
                for line in fh.read().split("\n")[1:40]:
                    if line.startswith("name:"):
                        name = line.split(":", 1)[1].strip().strip("'\"")
                        break
            out["skills"].append({"name": name or os.path.basename(dirpath), "repo": repo, "path": rel_dir, "commit": commit, "files": files})
    json.dump(out, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv[1:])
