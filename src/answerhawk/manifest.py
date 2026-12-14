"""Evidence manifest: SHA-256 of every report file, and a check that none has changed since.

Every report folder gets manifest.json listing each file with its size and SHA-256, plus one
hash of the manifest itself. Keep that one hash somewhere else (a change ticket, an email):

    answerhawk verify answerhawk-report            # files still match manifest.json?
    answerhawk verify answerhawk-report --hash 3f9c...   # and the manifest is the one you kept?

This is tamper-evident, not tamper-proof: someone who can rewrite the folder can rewrite the
manifest too, which is why the kept hash matters. The gateway's audit log (AnswerHawk Pro) has
its own hash chain; this covers report files.
"""
from __future__ import annotations

import hashlib
import json
import os

NAME = "manifest.json"


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def _files(folder: str) -> list[str]:
    out = []
    for root, dirs, names in os.walk(folder):
        dirs.sort()
        for n in sorted(names):
            p = os.path.join(root, n)
            rel = os.path.relpath(p, folder).replace(os.sep, "/")
            if rel != NAME and not os.path.islink(p):
                out.append(rel)
    return out


def manifest_hash(m: dict) -> str:
    body = json.dumps({k: m[k] for k in ("tool", "files")}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def write(folder: str, version: str = "") -> str:
    m = {"tool": "AnswerHawk", "version": version,
         "files": [{"path": r, "bytes": os.path.getsize(os.path.join(folder, r)),
                    "sha256": _sha(os.path.join(folder, r))} for r in _files(folder)]}
    m["manifest_sha256"] = manifest_hash(m)
    p = os.path.join(folder, NAME)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(m, f, indent=2)
    return m["manifest_sha256"]


def verify(folder: str, expected: str | None = None) -> tuple[bool, list[str]]:
    """(ok, problems). Checks every listed file, flags files added since, and the kept hash."""
    p = os.path.join(folder, NAME)
    if not os.path.exists(p):
        return False, [f"no {NAME} in {folder}"]
    try:
        with open(p, encoding="utf-8") as f:
            m = json.load(f)
        files = m["files"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        return False, [f"{NAME} cannot be read: {e}"]
    problems = []
    if manifest_hash(m) != m.get("manifest_sha256"):
        problems.append(f"{NAME} was edited: its own hash does not match")
    if expected and expected.strip().lower() != str(m.get("manifest_sha256")).lower():
        problems.append("the manifest is not the one whose hash you kept")
    listed = set()
    for e in files:
        rel = str(e.get("path", ""))
        listed.add(rel)
        fp = os.path.normpath(os.path.join(folder, rel))
        if rel.startswith(("/", "..")) or not fp.startswith(os.path.normpath(folder)):
            problems.append(f"{rel}: path outside the folder")
            continue
        if not os.path.exists(fp):
            problems.append(f"{rel}: missing")
        elif _sha(fp) != e.get("sha256"):
            problems.append(f"{rel}: changed since the report was written")
    for rel in _files(folder):
        if rel not in listed:
            problems.append(f"{rel}: added after the report was written")
    return not problems, problems
