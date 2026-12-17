"""Source tracking: which version of the bank's own documents an answer was based on.

When an answer changes, a bank needs to know why. Did the model change, or did the facts it
was given change (a new rate sheet, an updated FAQ, different retrieved passages)? AnswerHawk
records a fingerprint of each source with every answer it checks, and of the model, and then
says which of the two moved:

    model    the sources are the same on both sides, so the model changed the answer
    source   same model, but a source the question relies on changed
    both     the model and a source changed, so this run cannot tell which one did it
    neither  same model, same sources: the model is not repeatable on this question
    unknown  one side has no source record (for example answers recorded before 0.7)

Declare sources in parity.yml (or a golden file, or gateway.yml):

    sources:
      rate_sheet: docs/rate_sheet.pdf          # a file: its SHA-256 is recorded
      faq: {file: docs/faq/, version: "FAQ v7"}  # a folder: every file in it, plus a label
      policy: {version: "2026-11 board pack"}  # a label only, when the file is elsewhere

A question can name the sources it relies on (a `sources` column, separated by ; or |);
without one it relies on all of them. A question's `context` (passages sent with it) is
tracked too, as the source "context".

Only hashes, sizes and the labels you give are recorded here, never the documents themselves,
and nothing here is sent to any model. All of it works offline. (The trail in trail.py adds
short excerpts of the rows that changed, read from the same files on this machine.)
"""
from __future__ import annotations

import hashlib
import os
import re

from .config import ConfigError

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
CONTEXT = "context"
CAUSES = ("model", "source", "both", "neither", "unknown")
MAX_FOLDER_FILES = 5000


def _sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sha_file(path: str) -> tuple[str, int]:
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
            n += len(block)
    return h.hexdigest(), n


def _sha_folder(path: str) -> tuple[str, int, int]:
    """One hash over every file in a folder: relative path and content hash, in a fixed order."""
    rows, total = [], 0
    for root, dirs, names in os.walk(path):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for n in sorted(names):
            if n.startswith("."):
                continue
            p = os.path.join(root, n)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            sha, size = _sha_file(p)
            rows.append(os.path.relpath(p, path).replace(os.sep, "/") + "\0" + sha)
            total += size
            if len(rows) > MAX_FOLDER_FILES:
                raise ConfigError(f"source folder {path} has more than {MAX_FOLDER_FILES} files")
    return _sha_bytes("\n".join(rows).encode("utf-8")), total, len(rows)


def load(spec, base: str, where: str = "sources") -> dict | None:
    """Read a `sources:` mapping into {name: {"file": abs path or None, "version": label or None}}."""
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ConfigError(f"'{where}:' must map a source name to a file or to {{file:, version:}}")
    out = {}
    for name, v in spec.items():
        name = str(name)
        if not NAME.match(name) or name == CONTEXT:
            raise ConfigError(f"{where}: {name!r} is not a usable source name (letters, digits, _ . -; "
                              f"not '{CONTEXT}', which is kept for the passages sent with a question)")
        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
            v = {"file": str(v)}
        if not isinstance(v, dict) or not (v.get("file") or v.get("version")):
            raise ConfigError(f"{where}.{name}: give a file, a version label, or both")
        f = v.get("file")
        if f:
            f = str(f)
            f = f if os.path.isabs(f) else os.path.join(base, f)
        ver = v.get("version")
        out[name] = {"file": f, "version": " ".join(str(ver).split())[:120] if ver not in (None, "") else None}
    return out


def fingerprint(srcs: dict | None) -> dict | None:
    """{name: {"sha256", "version", "file", "bytes"}} for loaded sources. Reads files, sends nothing."""
    if srcs is None:
        return None
    out = {}
    for name, s in srcs.items():
        fp = {"version": s.get("version")}
        if s.get("file"):
            p = s["file"]
            if os.path.isdir(p):
                sha, size, count = _sha_folder(p)
                fp.update(sha256=sha, bytes=size, files=count, file=os.path.basename(p.rstrip("/\\")) + "/")
            elif os.path.isfile(p):
                sha, size = _sha_file(p)
                fp.update(sha256=sha, bytes=size, file=os.path.basename(p))
            else:
                raise ConfigError(f"source {name!r}: file not found: {p}")
        else:
            fp["sha256"] = _sha_bytes(("version:" + s["version"]).encode("utf-8"))
        out[name] = {k: v for k, v in fp.items() if v is not None}
    return out


def label_fingerprint(labels: dict) -> dict:
    """Fingerprints for version labels only (for example, ones an app sends to the gateway)."""
    return {n: {"version": v, "sha256": _sha_bytes(("version:" + v).encode("utf-8"))}
            for n, v in labels.items()}


def context_fp(context: str) -> dict:
    return {"sha256": _sha_bytes((context or "").encode("utf-8")), "bytes": len((context or "").encode("utf-8"))}


def for_question(fp: dict | None, names: list[str] | None, context: str = "") -> dict | None:
    """The part of a run's fingerprint one question relies on, plus its context."""
    if fp is None:
        return None
    out = {n: fp[n] for n in (names or fp) if n in fp} if names else dict(fp)
    if context:
        out[CONTEXT] = context_fp(context)
    return out


def unknown_names(fp: dict | None, names: list[str] | None) -> list[str]:
    if not names or fp is None:
        return []
    return [n for n in names if n not in fp]


def short(fp: dict | None) -> str:
    if not fp:
        return "not recorded"
    if fp.get("version"):
        return f"{fp['version']} ({fp['sha256'][:8]})"
    return fp["sha256"][:12]


def diff(a: dict | None, b: dict | None) -> list[dict]:
    """Sources whose fingerprint differs between two records (a source on one side only counts)."""
    if a is None or b is None:
        return []
    out = []
    for n in sorted(set(a) | set(b)):
        x, y = a.get(n), b.get(n)
        if (x or {}).get("sha256") != (y or {}).get("sha256"):
            out.append({"name": n, "was": short(x), "now": short(y)})
    return out


def cause(model_changed: bool | None, a: dict | None, b: dict | None) -> tuple[str, list[dict]]:
    """(cause, changed sources). model_changed None means the model identity is not known."""
    if a is None or b is None or model_changed is None:
        return "unknown", diff(a, b)
    ch = diff(a, b)
    if model_changed and ch:
        return "both", ch
    if model_changed:
        return "model", ch
    if ch:
        return "source", ch
    return "neither", ch


def _names(ch: list[dict]) -> str:
    return ", ".join(f"{c['name']} ({c['was']} → {c['now']})" for c in ch)


def explain(c: str, ch: list[dict], missing: str = "") -> str:
    if c == "model":
        return "Cause: the model. The sources are the same on both sides, so the model changed this answer."
    if c == "source":
        return (f"Cause: a source changed, not the model: {_names(ch)}. The new answer may be right; "
                "check it against the new version.")
    if c == "both":
        return (f"Cause: both the model and a source changed ({_names(ch)}), so this check cannot tell "
                "which one changed the answer. Run again with one of them held fixed.")
    if c == "neither":
        return ("Cause: neither. Same model and same sources, so the model is not repeatable on this "
                "question. Measure it with --repeat.")
    return f"Cause: unknown. {missing or 'One side has no source record.'}"


CAUSE_LABEL = {"model": "from the model", "source": "from a source change", "both": "model and source both changed",
               "neither": "same model and sources (model not repeatable)", "unknown": "cause not recorded"}


def sentence(causes: dict) -> str:
    """'Changed answers: 1 from the model, 2 from a source change.'"""
    parts = [f"{causes[c]} {CAUSE_LABEL[c]}" for c in CAUSES if causes.get(c)]
    return ("Changed answers: " + ", ".join(parts) + ".") if parts else "No answer changed."


# The public API of this module (see answerhawk.api). Anything else may change in any release.
__all__ = [
    "NAME", "CONTEXT", "CAUSES", "MAX_FOLDER_FILES", "load", "fingerprint",
    "label_fingerprint", "context_fp", "for_question", "unknown_names", "short", "diff",
    "cause", "explain", "CAUSE_LABEL", "sentence",
]
