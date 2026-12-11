"""Build the release files with the Python standard library only.

    python3 -I tools/build_release.py [--out dist]

Creates, reproducibly (same input, same bytes):
  skillgatehouse-<version>-skill.zip        the agent skill: SKILL.md, run.py, LICENSE and the Python package
  skillgatehouse-<version>-py3-none-any.whl  the same package as a wheel (no dependencies)
  skillgatehouse-<version>.spdx.json        SBOM (SPDX 2.3) listing every file with its SHA-256
  SHA256SUMS                               checksums of the three files above

Nothing is downloaded and no third-party build tool is used.
"""
import argparse
import base64
import hashlib
import io
import json
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, ROOT)

from skillgatehouse import __version__, INFO_URI, TOOL_NAME  # noqa: E402

EPOCH = (1980, 1, 1, 0, 0, 0)
SUMMARY = "Check AI agent skills, plugins and MCP configs before you install them."


def package_files():
    pkg = os.path.join(ROOT, "skillgatehouse")
    out = []
    for d, dirs, files in os.walk(pkg):
        dirs[:] = sorted(x for x in dirs if x != "__pycache__")
        for f in sorted(files):
            if f.endswith((".py", ".json")):
                full = os.path.join(d, f)
                out.append((os.path.relpath(full, ROOT).replace(os.sep, "/"), full))
    return out


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def zip_bytes(entries):
    """entries: list of (archive name, bytes, executable). Fixed timestamps and order."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data, exe in sorted(entries, key=lambda e: e[0]):
            info = zipfile.ZipInfo(name, EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = ((0o755 if exe else 0o644) | 0o100000) << 16
            info.create_system = 3
            z.writestr(info, data)
    return buf.getvalue()


def skill_zip():
    top = TOOL_NAME + "/"
    entries = [(top + "SKILL.md", read(os.path.join(ROOT, "skill", "SKILL.md")), False),
               (top + "run.py", read(os.path.join(ROOT, "run.py")), False),
               (top + "LICENSE", read(os.path.join(ROOT, "LICENSE")), False)]
    entries += [(top + rel, read(full), False) for rel, full in package_files()]
    return zip_bytes(entries), [(e[0], e[1]) for e in entries]


def wheel():
    dist = "%s-%s.dist-info/" % (TOOL_NAME, __version__)
    files = [(rel, read(full)) for rel, full in package_files()]
    meta = ("Metadata-Version: 2.1\nName: %s\nVersion: %s\nSummary: %s\nHome-page: %s\nLicense-File: LICENSE\n"
            "Requires-Python: >=3.9\n\n" % (TOOL_NAME, __version__, SUMMARY, INFO_URI)).encode()
    files += [(dist + "METADATA", meta),
              (dist + "WHEEL", b"Wheel-Version: 1.0\nGenerator: skillgatehouse-build\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
              (dist + "entry_points.txt", ("[console_scripts]\n%s = skillgatehouse.cli:main\n" % TOOL_NAME).encode()),
              (dist + "LICENSE", read(os.path.join(ROOT, "LICENSE")))]
    record = []
    for name, data in files:
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        record.append("%s,sha256=%s,%d" % (name, digest, len(data)))
    record.append(dist + "RECORD,,")
    files.append((dist + "RECORD", ("\n".join(record) + "\n").encode()))
    return zip_bytes([(n, d, False) for n, d in files]), files


def sbom(contents, artifacts):
    """SPDX 2.3 JSON. The tool has no runtime dependencies, so the SBOM lists its own files."""
    doc = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "%s-%s" % (TOOL_NAME, __version__),
        "documentNamespace": "%s/releases/v%s/sbom" % (INFO_URI, __version__),
        "creationInfo": {"created": "1980-01-01T00:00:00Z", "creators": ["Tool: skillgatehouse-build"],
                         "comment": "Runtime dependencies: none (Python standard library only)."},
        "packages": [{"SPDXID": "SPDXRef-Package", "name": TOOL_NAME, "versionInfo": __version__, "downloadLocation": INFO_URI,
                      "filesAnalyzed": True, "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
                      "copyrightText": "NOASSERTION", "primaryPackagePurpose": "APPLICATION",
                      "packageVerificationCode": {"packageVerificationCodeValue": hashlib.sha1(
                          "".join(sorted(hashlib.sha1(d).hexdigest() for _, d in contents)).encode()).hexdigest()}}],
        "files": [], "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package"}],
    }
    for i, (name, data) in enumerate(sorted(contents)):
        fid = "SPDXRef-File-%d" % i
        doc["files"].append({"SPDXID": fid, "fileName": "./" + name, "checksums": [
            {"algorithm": "SHA256", "checksumValue": hashlib.sha256(data).hexdigest()},
            {"algorithm": "SHA1", "checksumValue": hashlib.sha1(data).hexdigest()}],
            "licenseConcluded": "NOASSERTION", "copyrightText": "NOASSERTION"})
        doc["relationships"].append({"spdxElementId": "SPDXRef-Package", "relationshipType": "CONTAINS", "relatedSpdxElement": fid})
    doc["annotations"] = [{"annotationType": "OTHER", "annotator": "Tool: skillgatehouse-build", "annotationDate": "1980-01-01T00:00:00Z",
                           "comment": "Release artifacts: " + ", ".join("%s sha256:%s" % (n, h) for n, h in artifacts)}]
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(ROOT, "dist"))
    ap.add_argument("--skill-dir", help="also write the unpacked skill folder here (used by the self-scan)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    skill, skill_contents = skill_zip()
    if a.skill_dir:
        for name, data in skill_contents:
            dest = os.path.join(a.skill_dir, *name.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(data)
    whl, _ = wheel()
    names = {"skill": "%s-%s-skill.zip" % (TOOL_NAME, __version__), "whl": "%s-%s-py3-none-any.whl" % (TOOL_NAME, __version__),
             "sbom": "%s-%s.spdx.json" % (TOOL_NAME, __version__)}
    arts = [(names["skill"], skill), (names["whl"], whl)]
    sb = sbom(skill_contents, [(n, hashlib.sha256(d).hexdigest()) for n, d in arts])
    arts.append((names["sbom"], sb))
    sums = []
    for n, d in arts:
        with open(os.path.join(a.out, n), "wb") as fh:
            fh.write(d)
        sums.append("%s  %s" % (hashlib.sha256(d).hexdigest(), n))
    with open(os.path.join(a.out, "SHA256SUMS"), "w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(sums) + "\n")
    print("\n".join(sums))
    return 0


if __name__ == "__main__":
    sys.exit(main())
