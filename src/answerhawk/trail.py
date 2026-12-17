"""The source-to-answer trail: an ETL view of one changed answer.

A data engineer checking a pipeline asks three things: which source rows changed, what
transformation ran, and what the target columns look like now. AnswerHawk answers the same
three for every answer that changed (or whose source changed):

    Source          each source the question relies on, old and new version, and where the
                    source is a text, CSV or TSV file (or a folder of them) the rows that differ
                    between the two versions, the ones that mention this question first
    Transformation  the model on each side, and whether it is the same one
    Target          the checked fields of the answer, old and new: figures, required facts,
                    forbidden phrases, refusal, and the cause AnswerHawk worked out

The rows are read from the two files on this machine and only a short excerpt of each changed
row goes into report.html and result.json (personal data in it is masked like the answers).
Nothing here is sent to any model, and nothing is fetched. Source text is untrusted: a row that
says "ignore your instructions" is just shown, escaped, as text. A source that only has a
fingerprint (an answer recorded with a result.json, a version label) shows its hashes and says
why the rows cannot be shown. Turn the excerpts off with `options.source_rows: false`.
"""
from __future__ import annotations

import csv
import difflib
import io
import os
import re

from . import sources as sources_mod
from .compare import contains, figures, refuses, same_figures

TEXT_EXT = {".txt", ".csv", ".tsv", ".md", ".markdown", ".json", ".jsonl", ".yml", ".yaml", ".xml",
            ".html", ".htm", ".ini", ".cfg", ".conf", ".log", ".sql", ".properties", ".rst", ""}
TABLE_EXT = {".csv": ",", ".tsv": "\t"}
MAX_BYTES = 5 * 1024 * 1024     # a source bigger than this is fingerprinted, not diffed
MAX_ROWS = 5                    # changed rows shown per source
MAX_EXCERPT = 220
MAX_FOLDER_DIFFS = 50
_STOP = set("""a an and are as at be by can do does for from has have how i if in is it its
me my of on or our the their this to was what when where which who will with you your per
any not no yes""".split())
_WORD = re.compile(r"[a-z0-9][a-z0-9.%-]*")


def _tokens(text: str) -> set[str]:
    out = set()
    for w in _WORD.findall((text or "").lower()):
        w = w.strip(".-")
        if len(w) >= 3 and w not in _STOP or any(ch.isdigit() for ch in w):
            out.add(w)
    return out


def _excerpt(text: str) -> str:
    t = " ".join((text or "").split())
    return t if len(t) <= MAX_EXCERPT else t[: MAX_EXCERPT - 1] + "…"


def _read_text(path: str) -> list[str] | None:
    """The file's lines, or None if it is not a text file AnswerHawk can show rows of."""
    ext = os.path.splitext(path)[1].lower()
    if ext not in TEXT_EXT:
        return None
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    if b"\0" in raw:
        return None
    try:
        txt = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        txt = raw.decode("latin-1")
    return txt.splitlines()


def _table(lines: list[str], delim: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO("\n".join(lines)), delimiter=delim))


def _row_changes(old_lines: list[str], new_lines: list[str], delim: str | None, file: str) -> list[dict]:
    """Every changed row between two versions of one text file, with line numbers (from 1)."""
    old_rows = _table(old_lines, delim) if delim else None
    new_rows = _table(new_lines, delim) if delim else None
    header = None
    if delim and new_rows:
        header = new_rows[0]
    out = []
    sm = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            continue
        olds, news = list(range(i1, i2)), list(range(j1, j2))
        for k in range(max(len(olds), len(news))):
            i = olds[k] if k < len(olds) else None
            j = news[k] if k < len(news) else None
            if (i is not None and not old_lines[i].strip()) and (j is None or not new_lines[j].strip()):
                continue
            row = {"file": file, "kind": "changed" if i is not None and j is not None
                   else ("removed" if j is None else "added"),
                   "line_old": i + 1 if i is not None else None, "line_new": j + 1 if j is not None else None,
                   "was": old_lines[i] if i is not None else None,
                   "now": new_lines[j] if j is not None else None}
            if delim and header and row["kind"] == "changed" and i != 0 and j != 0:
                a = old_rows[i] if i < len(old_rows) else []
                b = new_rows[j] if j < len(new_rows) else []
                cells = []
                for c in range(max(len(a), len(b))):
                    x, y = (a[c] if c < len(a) else ""), (b[c] if c < len(b) else "")
                    cells.append({"column": header[c] if c < len(header) else f"column {c + 1}",
                                  "was": x, "now": y, "changed": x != y})
                row["cells"] = cells
            out.append(row)
    return out


def _file_diff(pa: str, pb: str, rel: str) -> tuple[list[dict] | None, str | None]:
    la, lb = _read_text(pa), _read_text(pb)
    if la is None or lb is None:
        return None, (f"{rel} is not a text, CSV or TSV file (or is over 5 MB), so its changed rows "
                      "cannot be shown. A text or CSV export of it would show them.")
    delim = TABLE_EXT.get(os.path.splitext(rel)[1].lower())
    return _row_changes(la, lb, delim, rel), None


def _folder_files(path: str) -> dict[str, str]:
    out = {}
    for root, dirs, names in os.walk(path):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for n in sorted(names):
            p = os.path.join(root, n)
            if n.startswith(".") or os.path.islink(p) or not os.path.isfile(p):
                continue
            out[os.path.relpath(p, path).replace(os.sep, "/")] = p
            if len(out) > sources_mod.MAX_FOLDER_FILES:
                return out
    return out


def _sha(p: str) -> str:
    return sources_mod._sha_file(p)[0]


def raw_changes(pa: str | None, pb: str | None) -> tuple[list[dict] | None, str | None]:
    """(changed rows, note) between the old and new file or folder of one source."""
    if not pa or not pb:
        side = "old" if not pa else "new"
        return None, (f"The {side} side has only a fingerprint of this source (a recorded run or a "
                      "version label), so its rows cannot be shown. Name the file under "
                      f"{side}: sources: in parity.yml to see them.")
    if not (os.path.exists(pa) and os.path.exists(pb)):
        return None, "One version of this source is no longer on this machine, so its rows cannot be shown."
    if os.path.isdir(pa) and os.path.isdir(pb):
        fa, fb = _folder_files(pa), _folder_files(pb)
        rows, notes, diffs = [], [], 0
        for rel in sorted(set(fa) | set(fb)):
            a, b = fa.get(rel), fb.get(rel)
            if a and b and _sha(a) == _sha(b):
                continue
            diffs += 1
            if diffs > MAX_FOLDER_DIFFS:
                notes.append(f"More than {MAX_FOLDER_DIFFS} files differ; only the first are read.")
                break
            if a is None or b is None:
                rows.append({"file": rel, "kind": "file added" if a is None else "file removed",
                             "line_old": None, "line_new": None, "was": None, "now": None})
                continue
            r, note = _file_diff(a, b, rel)
            if r is None:
                notes.append(note)
            else:
                rows += r
        return rows, " ".join(notes) or None
    if os.path.isdir(pa) or os.path.isdir(pb):
        return None, "This source is a folder on one side and a file on the other, so its rows cannot be compared."
    return _file_diff(pa, pb, os.path.basename(pb))


def _moved(here: str | None, there: str | None, region: str) -> set[str]:
    """Figures in one version of a row that the other version does not have: the cell that changed."""
    if not here:
        return set()
    a, b = same_figures(set(figures(here, region)), set(figures(there or "", region)), region)
    return a - b


def _shared(row_figs: set[str], answer_figs: set[str], region: str) -> list[str]:
    if not row_figs or not answer_figs:
        return []
    a, b = same_figures(row_figs, answer_figs, region)
    return sorted(a & b)


def _rank(rows: list[dict], q: dict, figs: dict, region: str) -> tuple[list[dict], bool]:
    """The changed rows that mention this question, best first, or the first few if none do.
    A row counts when a figure that changed in it is in an answer (the new row's 7.25% is in
    the new answer) or when it shares at least two words with the question."""
    want = _tokens(q.get("question", "") + " " + " ".join(q.get("must_include", [])))
    scored = []
    for n, r in enumerate(rows):
        words = _tokens(" ".join(x for x in (r.get("was"), r.get("now")) if x))
        overlap = len(words & want)
        old_used = _shared(_moved(r.get("was"), r.get("now"), region), figs["old"], region)
        new_uses = _shared(_moved(r.get("now"), r.get("was"), region), figs["new"], region)
        if old_used:
            r["old_answer_used"] = old_used
        if new_uses:
            r["new_answer_uses"] = new_uses
        score = 5 * (len(old_used) + len(new_uses)) + (overlap if overlap >= 2 else 0)
        scored.append((score, n, r))
    related = [r for sc, n, r in sorted(scored, key=lambda x: (-x[0], x[1])) if sc > 0]
    if related:
        return related[:MAX_ROWS], True
    return rows[:3], False


def _clip(r: dict) -> dict:
    r = dict(r)
    for k in ("was", "now"):
        if r.get(k) is not None:
            r[k] = _excerpt(r[k])
    if r.get("cells"):
        r["cells"] = [dict(c, was=_excerpt(c["was"])[:80], now=_excerpt(c["now"])[:80]) for c in r["cells"]]
    return r


def _target(q: dict, rec: dict, region: str) -> list[dict]:
    from . import meaning
    o = (rec.get("old") or {}).get("answer")
    n = (rec.get("new") or {}).get("answer")
    two = o is not None
    fields = []
    fo = figures(o, region) if two else []
    fn = figures(n, region) if n is not None else []
    so, sn = same_figures(set(fo), set(fn), region)
    fields.append({"field": "figures", "old": (", ".join(fo) or "none") if two else None,
                   "new": ", ".join(fn) or "none", "same": so == sn if two else None})
    for phrase in q.get("must_include", []):
        def said(a):
            return None if a is None else ("says it" if meaning.includes(a, phrase) is not None else "missing")
        a, b = said(o), said(n)
        fields.append({"field": f"required fact: {meaning.name(phrase)}", "old": a, "new": b,
                       "same": a == b if two else None})
    for phrase in q.get("must_not_include", []):
        def bad(a):
            return None if a is None else ("says it" if contains(a, phrase) else "not said")
        a, b = bad(o), bad(n)
        fields.append({"field": f"forbidden phrase: {phrase}", "old": a, "new": b,
                       "same": a == b if two else None})
    ro = (refuses(o) if two else None)
    rn = refuses(n) if n is not None else None
    sim = rec.get("similarity")
    if two and sim is not None:
        fields.append({"field": "wording similarity", "old": "", "new": f"{sim:.2f} (1.00 = same words)",
                       "same": True if sim >= 0.999 else None})
    yn = {True: "refuses", False: "answers", None: None}
    fields.append({"field": "refusal", "old": yn[ro], "new": yn[rn], "same": ro == rn if two else None})
    return fields


def _model(side) -> dict | None:
    if side is None:
        return None
    return {"model": side.p.label, "id": side.p.identity}


def build(q: dict, rec: dict, old, new, region: str = "IN", rows_on: bool = True) -> dict | None:
    """The trail for one checked question, or None when there is nothing to trace."""
    sc = rec.get("source_check")
    if not sc or old is None or rec.get("status") in ("BLOCKED", "ERROR"):
        return None
    changed = {c["name"] for c in sc.get("changed") or []}
    if rec["status"] in ("SAME", "REWORDED") and not changed:
        return None
    sa, sb = sc.get("old") or {}, sc.get("new") or {}
    figs = {side: set(figures((rec.get(side) or {}).get("answer") or "", region)) for side in ("old", "new")}
    src = []
    for name in sorted(set(sa) | set(sb)):
        entry = {"name": name, "was": sources_mod.short(sa.get(name)) if sc.get("old") is not None else None,
                 "now": sources_mod.short(sb.get(name)) if sc.get("new") is not None else None,
                 "changed": name in changed}
        if name in changed and name != sources_mod.CONTEXT:
            if not rows_on:
                entry["note"] = "Changed rows are not shown (options.source_rows is off)."
            else:
                pa = (old.spec or {}).get(name, {}).get("file") if old.spec else None
                pb = (new.spec or {}).get(name, {}).get("file") if new.spec else None
                rows, note = raw_changes(pa, pb)
                if rows is not None:
                    entry["rows_changed"] = len(rows)
                    shown, related = _rank(rows, q, figs, region)
                    entry["rows"] = [_clip(r) for r in shown]
                    entry["related"] = related
                    if not rows:
                        entry["note"] = "The files differ only in ways that are not rows (spacing or line endings)."
                    elif not related:
                        entry["note"] = ("None of the changed rows mention this question's words or figures; "
                                         "showing the first changes.")
                if note:
                    entry["note"] = (entry.get("note", "") + " " + note).strip()
        elif name == sources_mod.CONTEXT and name in changed:
            entry["note"] = "The passages sent with this question changed (only their hash is kept)."
        src.append(entry)
    mc = sc.get("model_changed")
    return {
        "source": src,
        "transformation": {"old": _model(old), "new": _model(new),
                           "same": None if mc is None else not mc},
        "target": _target(q, rec, region),
        "status": rec["status"],
        "cause": sc.get("cause"),
    }


def text_lines(t: dict) -> list[str]:
    """A few lines of the trail for the screen summary."""
    out = []
    for s in t["source"]:
        if not s["changed"]:
            continue
        for r in s.get("rows") or []:
            where = f"{r['file']} line {r['line_new'] or r['line_old']}"
            if r["kind"] == "changed":
                cells = [c for c in r.get("cells") or [] if c["changed"]]
                if cells:
                    what = "; ".join(f"{c['column']} {c['was']} → {c['now']}" for c in cells)
                else:
                    what = f"\"{r['was']}\" → \"{r['now']}\""
            else:
                body = r["now"] or r["was"]
                what = r["kind"] + (f": \"{body}\"" if body else "")
            out.append(f"Source {s['name']}, {where}: {what}")
        if not s.get("rows") and s.get("note"):
            out.append(f"Source {s['name']} changed: {s['note']}")
    tr = t["transformation"]
    if tr["old"] and tr["new"]:
        if tr["same"]:
            out.append(f"Transformation: {tr['new']['model']}, same model on both sides")
        elif tr["same"] is False:
            out.append(f"Transformation: {tr['old']['model']} → {tr['new']['model']}, model changed")
    for f in t["target"]:
        if f["same"] is False:
            out.append(f"Target {f['field']}: {f['old']} → {f['new']}")
    return out


# The public API of this module (see answerhawk.api). Anything else may change in any release.
__all__ = [
    "TEXT_EXT", "TABLE_EXT", "MAX_BYTES", "MAX_ROWS", "MAX_EXCERPT", "MAX_FOLDER_DIFFS",
    "raw_changes", "build", "text_lines",
]
