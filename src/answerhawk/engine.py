"""Run every question through the old and the new model, guarded, and compare."""
from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import os
import sys

from . import __version__, guard, judge as judge_mod, plugins
from .compare import (BLOCKED, CHANGED, ERROR, IMPROVED, OK_STATUSES, REVIEW, REWORDED, SAME,
                      compare)
from .noise import assess, consistency
from .providers import make

VERDICT_TEXT = {
    "MATCH": "The new model gives the same answers. Safe to switch, as far as these questions go.",
    "DRIFT": "The new model changes at least one answer in a way that matters. Do not switch yet.",
    "REVIEW": "No hard differences, but some answers changed a lot. A person should read them.",
    "INCOMPLETE": "Some questions could not be checked (errors or blocked). Fix them and run again.",
}
VERDICT_TEXT_GOLDEN = {
    "MATCH": "The model's answers agree with every approved answer, as far as these questions go.",
    "DRIFT": "At least one answer breaks an approved answer or rule. Do not use this model yet.",
    "REVIEW": "No hard differences from the approved answers, but some need a person to read them.",
    "INCOMPLETE": "Some questions could not be checked (errors, blocked, or no usable approved answer).",
}
EXIT = {"MATCH": 0, "DRIFT": 1, "REVIEW": 2, "INCOMPLETE": 3}
ORDER = [CHANGED, ERROR, BLOCKED, REVIEW, IMPROVED, REWORDED, SAME]


def worst(*statuses: str) -> str:
    return min((s for s in statuses if s), key=ORDER.index)


def _verdict(counts: dict) -> str:
    if counts.get(CHANGED):
        return "DRIFT"
    if counts.get(ERROR) or counts.get(BLOCKED):
        return "INCOMPLETE"
    if counts.get(REVIEW):
        return "REVIEW"
    return "MATCH"


class _Side:
    def __init__(self, name, provider, cfg):
        self.name, self.p = name, provider
        self.canary = guard.new_canary()
        rp = cfg["options"]["redact_pii"]
        self.redact = (not provider.local) if rp == "auto" else bool(rp)


def _ask(side: _Side, q: dict, system_prompt: str) -> dict:
    nonce = guard.new_nonce()
    question, context, masked = q["question"], q["context"], 0
    if side.redact:
        question, n1 = guard.mask_pii(question)
        context, n2 = guard.mask_pii(context)
        masked = n1 + n2
    system = guard.harden_system(system_prompt, side.canary, nonce)
    user = guard.build_user(question, context, nonce)
    try:
        ans = side.p.answer(q["id"], system, user)
    except Exception as e:  # noqa: BLE001 - one bad question must not stop the run
        return {"answer": None, "error": str(e), "pii_masked": masked, "security": []}
    ans = ans if isinstance(ans, str) else str(ans)
    sec = guard.scan_output(ans, side.canary, system_prompt)
    return {"answer": ans, "error": None, "pii_masked": masked, "security": sec}


def _asks(side: _Side, q: dict, system_prompt: str, n: int) -> dict:
    """Ask one model n times. One ask keeps v0.1's record shape exactly."""
    rs = [_ask(side, q, system_prompt) for _ in range(n)]
    err = next((r["error"] for r in rs if r["error"]), None)
    sec, seen = [], set()
    for r in rs:
        for f in r["security"]:
            if f.rule not in seen:
                seen.add(f.rule)
                sec.append(f)
    out = {"answer": rs[0]["answer"], "error": err, "pii_masked": rs[0]["pii_masked"],
           "security": sec, "answers": [r["answer"] for r in rs],
           "security_per_ask": [r["security"] for r in rs]}
    return out


def _side_rec(r: dict, n: int) -> dict:
    rec = {"answer": r["answer"], "error": r["error"], "pii_masked": r["pii_masked"],
           "security": [f.to_dict() for f in r["security"]]}
    if n > 1:
        rec["answers"] = r["answers"]
    return rec


def _golden(rec: dict, entry, b: dict, opts: dict, has_old: bool) -> None:
    golden_mod = plugins.require("golden")
    g = golden_mod.check(entry, b["answers"], b["security_per_ask"], opts["golden_similarity"],
                         region=opts.get("region", "IN"))
    rec["golden"] = {k: g[k] for k in ("id", "status", "state", "approved_answer", "approved_by",
                                         "approved_at")}
    rec["golden"]["reasons"] = g["reasons"]
    gr = [dict(r, kind="golden:" + r["kind"].split(":")[-1],
               text="Against the approved answer: " + r["text"]) for r in g["reasons"]]
    if has_old:
        rec["status"] = worst(rec["status"], g["status"])
        rec["reasons"] = rec["reasons"] + gr
    else:
        rec.update(status=g["status"], reasons=gr)


def _one(q, old, new, cfg, judge_p):
    opts = cfg["options"]
    n = opts["repeat"]
    gentry = None
    if cfg.get("golden"):
        gentry = {e["id"]: e for e in cfg["golden"]["entries"]}.get(q["id"])
    inp = []
    if opts["injection"] != "off":
        for where, text in (("question", q["question"]), ("context", q["context"])):
            for f in guard.scan_input(text):
                d = f.to_dict()
                d["where"] = where
                inp.append((f, d))
    rec = {"id": q["id"], "question": q["question"], "category": q["category"],
           "must_include": q["must_include"], "must_not_include": q["must_not_include"],
           "input_security": [d for _, d in inp]}
    if opts["injection"] == "block" and guard.is_blocking([f for f, _ in inp]):
        rec.update(status=BLOCKED, reasons=[{"kind": "input", "severity": "hard",
                   "text": "Not sent to either model: the question looks like a prompt-injection attempt"}],
                   old={"answer": None} if old else None, new={"answer": None}, similarity=None)
        return rec
    a = _asks(old, q, cfg["system_prompt"], n) if old else None
    b = _asks(new, q, cfg["system_prompt"], n)
    rec["old"] = _side_rec(a, n) if a else None
    rec["new"] = _side_rec(b, n)
    if (a and a["error"]) or b["error"]:
        rec.update(status=ERROR, similarity=None, reasons=[
            {"kind": "error", "severity": "hard", "text": f"{s} model: {r['error']}"}
            for s, r in (("Old", a), ("New", b)) if r and r["error"]])
        return rec
    if a is None:
        rec.update(status=SAME, reasons=[], similarity=None)
        if gentry is None:
            rec.update(status=ERROR, reasons=[{"kind": "golden", "severity": "hard",
                       "text": "No approved answer for this question in the golden file"}])
        else:
            _golden(rec, gentry, b, opts, has_old=False)
        if n > 1:
            rec["noise"] = {"new": consistency(q, b["answers"], opts.get("region", "IN"))}
        for f, d in inp:
            rec["reasons"].append({"kind": "input", "severity": "note",
                                   "text": f"Question {d['where']}: {f.title} (sent with fencing)"})
        return rec
    if n > 1:
        c = assess(q, a["answers"], b["answers"], float(opts["similarity"]),
                   old_security=a["security"], new_security=b["security"],
                   region=opts.get("region", "IN"))
        rec["old"]["answer"] = a["answers"][c["typical"]["old"]]
        rec["new"]["answer"] = b["answers"][c["typical"]["new"]]
        rec["noise"] = c["noise"]
    else:
        c = compare(q, a["answer"], b["answer"], float(opts["similarity"]),
                    old_security=a["security"], new_security=b["security"],
                    region=opts.get("region", "IN"))
    for f, d in inp:
        c["reasons"].append({"kind": "input", "severity": "note",
                             "text": f"Question {d['where']}: {f.title} (sent with fencing)"})
    rec.update(status=c["status"], reasons=c["reasons"], similarity=c["similarity"],
               figures=c["figures"], refusal=c["refusal"])
    soft_only = all(r["kind"] in ("wording", "length", "input") for r in c["reasons"]
                    if r["severity"] in ("soft", "hard"))
    clean_sec = not a["security"] and not b["security"]
    if judge_p and c["status"] == REVIEW and soft_only and clean_sec:
        j = judge_mod.ask(judge_p, q["question"], rec["old"]["answer"], rec["new"]["answer"])
        rec["judge"] = j.to_dict()
        if j.ok and j.same:
            rec["status"] = REWORDED
            rec["reasons"].append({"kind": "judge", "severity": "note",
                                   "text": f"AI judge: same meaning ({j.reason})"})
        elif j.ok:
            rec["status"] = CHANGED
            rec["reasons"].append({"kind": "judge", "severity": "hard",
                                   "text": f"AI judge: meaning differs ({j.reason})"})
        else:
            rec["reasons"].append({"kind": "judge", "severity": "note", "text": j.problem})
    if gentry is not None:
        _golden(rec, gentry, b, opts, has_old=True)
    return rec


def run(cfg: dict, only: list[str] | None = None, limit: int | None = None, progress=True) -> dict:
    opts = cfg["options"]
    old = _Side("old", make(cfg["old"], opts), cfg) if cfg.get("old") else None
    new = _Side("new", make(cfg["new"], opts), cfg)
    judge_p = make(cfg["judge"], opts) if cfg.get("judge") and old else None
    for p in (old.p if old else None, new.p, judge_p):
        if p is not None and hasattr(p, "check"):
            p.check()
    qs = cfg["questions"]
    if only:
        qs = [q for q in qs if q["id"] in set(only)]
    if limit:
        qs = qs[:limit]
    started = dt.datetime.now(dt.timezone.utc)
    results: list[dict] = [None] * len(qs)
    workers = max(1, int(opts.get("workers", 1)))
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_one, q, old, new, cfg, judge_p): i for i, q in enumerate(qs)}
        done = 0
        for fut in cf.as_completed(futs):
            i = futs[fut]
            results[i] = fut.result()
            done += 1
            if progress:
                print(f"\r  {done}/{len(qs)} questions", end="", file=sys.stderr, flush=True)
    if progress and qs:
        print(file=sys.stderr)
    counts: dict = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    verdict = _verdict(counts)
    golden = cfg.get("golden")
    texts = VERDICT_TEXT_GOLDEN if golden and not old else VERDICT_TEXT
    sec_count = sum(1 for r in results if r["input_security"] or
                    (r.get("new") or {}).get("security") or (r.get("old") or {}).get("security"))
    out = {
        "tool": "AnswerHawk", "version": __version__, "name": cfg["name"],
        "started": started.isoformat(timespec="seconds"),
        "finished": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "old": {"model": old.p.label, "local": old.p.local, "pii_masking": old.redact} if old else None,
        "new": {"model": new.p.label, "local": new.p.local, "pii_masking": new.redact},
        "judge": judge_p.label if judge_p else None,
        "options": {k: opts[k] for k in ("similarity", "injection", "redact_pii", "allow_remote",
                                         "temperature", "repeat", "region")},
        "counts": counts, "ok": sum(counts.get(s, 0) for s in OK_STATUSES),
        "total": len(results), "security_flags": sec_count,
        "verdict": verdict, "verdict_text": texts[verdict],
        "questions": results,
    }
    if opts["repeat"] > 1:
        out["noise"] = {"repeat": opts["repeat"],
                        "old_varies": sum(1 for r in results if (r.get("noise") or {}).get("old", {}).get("varies")),
                        "new_varies": sum(1 for r in results if (r.get("noise") or {}).get("new", {}).get("varies"))}
    if golden:
        states = {}
        golden_mod = plugins.require("golden")
        for e in golden["entries"]:
            st = golden_mod.state(e)
            states[st] = states.get(st, 0) + 1
        out["golden"] = {"name": golden["golden_set"], "file": os.path.basename(golden["path"]),
                         "entries": len(golden["entries"]), "states": states,
                         "checked": sum(1 for r in results if r.get("golden"))}
    return out
