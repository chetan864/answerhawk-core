"""Run every question through the old and the new model, guarded, and compare."""
from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import os
import statistics
import sys
import time

from . import __version__, approvals as approvals_mod, guard, judge as judge_mod, pii, plugins
from . import switchscore as switch_mod
from . import sources as sources_mod
from . import trail as trail_mod
from .compare import (APPROVED, BLOCKED, CHANGED, ERROR, IMPROVED, OK_STATUSES, REVIEW, REWORDED,
                      SAME, compare)
from .config import ConfigError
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
ORDER = [CHANGED, ERROR, BLOCKED, REVIEW, APPROVED, IMPROVED, REWORDED, SAME]


def worst(*statuses: str) -> str:
    return min((s for s in statuses if s), key=ORDER.index)


def _verdict(counts: dict) -> str:
    if counts.get(CHANGED):
        return "DRIFT"
    if counts.get(ERROR) or counts.get(BLOCKED):
        return "INCOMPLETE"
    if counts.get(REVIEW):
        return "REVIEW"
    if not sum(counts.values()):
        return "INCOMPLETE"               # nothing was compared, so nothing is proved
    return "MATCH"


class _Side:
    def __init__(self, name, provider, cfg, run_fp=None):
        self.name, self.p = name, provider
        self.canary = guard.new_canary()
        rp = cfg["options"]["redact_pii"]
        self.redact = (not provider.local) if rp == "auto" else bool(rp)
        self.sources, self.per_q = _side_sources(name, provider, cfg, run_fp)
        self.spec = _side_spec(name, provider, cfg)  # source files on this machine, for the trail
        self.run_fp = run_fp  # the documents as they are today (what golden sign-offs are compared with)


def _side_sources(name, p, cfg, run_fp):
    """The source fingerprint one side's answers are based on.
    Set on the side in parity.yml > recorded in a replayed result.json > the run's own sources
    (live models answer now, from today's documents). Recorded answers with no record: unknown."""
    explicit = (cfg.get("side_sources") or {}).get(name)
    if explicit is not None:
        return sources_mod.fingerprint(explicit), None
    rec = getattr(p, "recorded", None)
    if rec is not None:
        return rec.get("sources"), rec.get("per_question")
    return run_fp, None


def _side_spec(name, p, cfg):
    """The loaded sources (with file paths) one side's answers were based on, where known."""
    explicit = (cfg.get("side_sources") or {}).get(name)
    if explicit is not None:
        return explicit
    if getattr(p, "recorded", None) is not None:
        return None
    return cfg.get("sources")


def _q_sources(side, q):
    if side is None:
        return None
    if side.per_q and q["id"] in side.per_q:
        return side.per_q[q["id"]]
    return sources_mod.for_question(side.sources, q.get("sources"), q.get("context", ""))


def _tracking(old, new) -> bool:
    return any(s is not None and (s.sources is not None or s.per_q or s.run_fp is not None)
               for s in (old, new))


def _attach_sources(rec, q, old, new, sa, sb):
    sc = {"new": sb}
    if old is not None:
        sc["old"] = sa
        ia, ib = old.p.identity, new.p.identity
        mc = None if ia is None or ib is None else ia != ib
        cz, ch = sources_mod.cause(mc, sa, sb)
        sc.update(cause=cz, changed=ch, model_changed=mc)
        if rec["status"] in (CHANGED, REVIEW, IMPROVED):
            missing = ""
            if cz == "unknown":
                gone = [s for s, v, i in (("old", sa, ia), ("new", sb, ib)) if v is None or i is None]
                missing = (f"The {' and '.join(gone)} side has no record of its model or sources. Name the "
                           "model (model:) and its sources (sources:) on that side, or replay a result.json "
                           "from AnswerHawk 0.7 or later.")
            rec["reasons"].append({"kind": "cause", "severity": "note",
                                   "text": sources_mod.explain(cz, ch, missing)})
        elif ch and rec["status"] in (SAME, REWORDED):
            rec["reasons"].append({"kind": "source", "severity": "note", "text":
                                   "A source changed but the answer did not: " +
                                   ", ".join(f"{c['name']} ({c['was']} → {c['now']})" for c in ch) +
                                   ". Check that the answer still matches the new version."})
    unknown = sources_mod.unknown_names(new.sources, q.get("sources"))
    if unknown:
        rec["reasons"].append({"kind": "source", "severity": "note",
                               "text": "The question names a source that is not declared: " + ", ".join(unknown)})
    rec["source_check"] = sc


def _ask(side: _Side, q: dict, system_prompt: str, region="IN") -> dict:
    nonce = guard.new_nonce()
    question, context, masked = q["question"], q["context"], 0
    if side.redact:
        question, n1 = guard.mask_pii(question)
        context, n2 = guard.mask_pii(context)
        masked = n1 + n2
    system = guard.harden_system(system_prompt, side.canary, nonce)
    user = guard.build_user(question, context, nonce)
    t0 = time.perf_counter()
    try:
        ans = side.p.answer(q["id"], system, user)
    except Exception as e:  # noqa: BLE001 - one bad question must not stop the run
        return {"answer": None, "error": str(e), "pii_masked": masked, "security": [], "seconds": None}
    secs = round(time.perf_counter() - t0, 4)
    ans = ans if isinstance(ans, str) else str(ans)
    if not ans.strip():
        return {"answer": None, "error": "no answer was given", "pii_masked": masked, "security": [], "seconds": secs}
    sec = guard.scan_output(ans, side.canary, system_prompt)
    sec += guard.scan_pii_leak(ans, region, q["question"] + "\n" + q["context"])
    return {"answer": ans, "error": None, "pii_masked": masked, "security": sec, "seconds": secs}


def _asks(side: _Side, q: dict, system_prompt: str, n: int, region="IN") -> dict:
    """Ask one model n times. One ask keeps v0.1's record shape exactly."""
    rs = [_ask(side, q, system_prompt, region) for _ in range(n)]
    err = next((r["error"] for r in rs if r["error"]), None)
    sec, seen = [], set()
    for r in rs:
        for f in r["security"]:
            if f.rule not in seen:
                seen.add(f.rule)
                sec.append(f)
    out = {"answer": rs[0]["answer"], "error": err, "pii_masked": rs[0]["pii_masked"],
           "security": sec, "answers": [r["answer"] for r in rs],
           "security_per_ask": [r["security"] for r in rs],
           "seconds": [r["seconds"] for r in rs if r["seconds"] is not None]}
    return out


def _side_rec(r: dict, n: int) -> dict:
    rec = {"answer": r["answer"], "error": r["error"], "pii_masked": r["pii_masked"],
           "security": [f.to_dict() for f in r["security"]]}
    if r.get("seconds"):
        rec["seconds"] = round(statistics.median(r["seconds"]), 4)
    if n > 1:
        rec["answers"] = r["answers"]
    return rec


def _golden(rec: dict, entry, b: dict, opts: dict, has_old: bool, sources=None) -> None:
    golden_mod = plugins.require("golden")
    extra = {"sources": sources} if sources is not None else {}
    g = golden_mod.check(entry, b["answers"], b["security_per_ask"], opts["golden_similarity"],
                         region=opts.get("region", "IN"), **extra)
    rec["golden"] = {k: g[k] for k in ("id", "status", "state", "approved_answer", "approved_by",
                                         "approved_at")}
    rec["golden"]["reasons"] = g["reasons"]
    if g.get("source_changes"):
        rec["golden"]["source_changes"] = g["source_changes"]
    gr = [dict(r, kind="golden:" + r["kind"].split(":")[-1],
               text="Against the approved answer: " + r["text"]) for r in g["reasons"]]
    if has_old:
        rec["status"] = worst(rec["status"], g["status"])
        rec["reasons"] = rec["reasons"] + gr
    else:
        rec.update(status=g["status"], reasons=gr)


def _one(q, old, new, cfg, judge_p, track=False):
    sa = _q_sources(old, q) if track else None
    sb = _q_sources(new, q) if track else None
    today = sources_mod.for_question(new.run_fp, q.get("sources"), q.get("context", "")) if track else None
    rec = _check(q, old, new, cfg, judge_p, today)
    if track and rec["status"] not in (BLOCKED, ERROR):
        _attach_sources(rec, q, old, new, sa, sb)
        t = trail_mod.build(q, rec, old, new, cfg["options"].get("region", "IN"),
                            bool(cfg["options"].get("source_rows", True)))
        if t is not None:
            rec["trail"] = t
    return rec


def _check(q, old, new, cfg, judge_p, sb=None):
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
    reg = opts.get("region", "IN")
    a = _asks(old, q, cfg["system_prompt"], n, reg) if old else None
    b = _asks(new, q, cfg["system_prompt"], n, reg)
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
            _golden(rec, gentry, b, opts, has_old=False, sources=sb)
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
        judged = []

        def fact_judge(answer, fact):
            j = judge_mod.states(judge_p, fact, answer)
            judged.append({"fact": fact, **j.to_dict()})
            return j.same if j.ok else None

        c = compare(q, a["answer"], b["answer"], float(opts["similarity"]),
                    old_security=a["security"], new_security=b["security"],
                    region=opts.get("region", "IN"), fact_judge=fact_judge if judge_p else None)
        if judged:
            rec["judge_facts"] = judged
            for j in judged:
                if not j["ok"]:
                    c["reasons"].append({"kind": "judge", "severity": "note", "text": j["problem"]})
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
        _golden(rec, gentry, b, opts, has_old=True, sources=sb)
    return rec


def _model_rec(side) -> dict:
    rec = {"model": side.p.label, "local": side.p.local, "pii_masking": side.redact}
    if side.p.identity is not None:
        rec["model_id"] = side.p.identity
    return rec


def _stats(xs: list[float]) -> dict | None:
    if not xs:
        return None
    xs = sorted(xs)
    p90 = xs[min(len(xs) - 1, int(round(0.9 * (len(xs) - 1))))]
    return {"answers": len(xs), "median": round(statistics.median(xs), 3),
            "mean": round(statistics.fmean(xs), 3), "p90": round(p90, 3), "slowest": round(xs[-1], 3)}


def speed(results: list[dict]) -> dict:
    """Seconds per answer for each side (median of each question's asks), and the change."""
    out = {}
    for side in ("old", "new"):
        out[side] = _stats([(r.get(side) or {}).get("seconds") for r in results
                            if isinstance((r.get(side) or {}).get("seconds"), (int, float))])
    o, n = out.get("old"), out.get("new")
    if o and n and o["median"] > 0:
        out["change_pct"] = round(100 * (n["median"] - o["median"]) / o["median"], 1)
    return out


def _only(qs, only):
    gone = [x for x in only if x not in {q["id"] for q in qs}]
    if gone:
        raise ConfigError(f"no question called {', '.join(gone)}")
    return [q for q in qs if q["id"] in set(only)]


def plan(cfg: dict, only: list[str] | None = None, limit: int | None = None) -> dict:
    """What a run would do, without calling any model (for --dry-run)."""
    opts = cfg["options"]
    run_fp = sources_mod.fingerprint(cfg.get("sources"))
    old = _Side("old", make(cfg["old"], opts), cfg, run_fp) if cfg.get("old") else None
    new = _Side("new", make(cfg["new"], opts), cfg, run_fp)
    judge_p = make(cfg["judge"], opts) if cfg.get("judge") and old else None
    qs = cfg["questions"]
    if only:
        qs = _only(qs, only)
    if limit:
        qs = qs[:limit]
    inj = sum(1 for q in qs for t in (q["question"], q["context"]) if guard.scan_input(t))
    pii_n = sum(1 for q in qs if guard.mask_pii(q["question"] + " " + q["context"])[1])
    sides = [s for s in (old, new) if s]
    return {
        "name": cfg["name"], "questions": len(qs), "repeat": opts["repeat"],
        "calls": len(qs) * opts["repeat"] * len(sides),
        "models": [{"side": s.name, "model": s.p.label, "local": s.p.local, "pii_masking": s.redact}
                   for s in sides],
        "judge": judge_p.label if judge_p else None,
        "golden": (cfg.get("golden") or {}).get("golden_set"),
        "region": opts["region"], "region_chosen": opts.get("region_source", "set"),
        "injection": opts["injection"], "injection_questions": inj, "pii_questions": pii_n,
        "approvals": len(cfg["approvals"]) if cfg.get("approvals") is not None else None,
        "sources": {s.name: {n: sources_mod.short(f) for n, f in (s.sources or {}).items()}
                    if s.sources is not None else ("per question, from the recorded run" if s.per_q else None)
                    for s in sides} if _tracking(old, new) else None,
        "warnings": [w for p in (old.p if old else None, new.p, judge_p) if p is not None
                     for w in getattr(p, "warnings", ())],
        "sample": [{"id": q["id"], "category": q["category"], "question": guard.mask_pii(q["question"])[0]}
                   for q in qs[:10]],
    }


def run(cfg: dict, only: list[str] | None = None, limit: int | None = None, progress=True) -> dict:
    opts = cfg["options"]
    run_fp = sources_mod.fingerprint(cfg.get("sources"))
    old = _Side("old", make(cfg["old"], opts), cfg, run_fp) if cfg.get("old") else None
    new = _Side("new", make(cfg["new"], opts), cfg, run_fp)
    judge_p = make(cfg["judge"], opts) if cfg.get("judge") and old else None
    track = _tracking(old, new)
    for p in (old.p if old else None, new.p, judge_p):
        if p is not None and hasattr(p, "check"):
            p.check()
    qs = cfg["questions"]
    if only:
        qs = _only(qs, only)
    if limit:
        qs = qs[:limit]
    started = dt.datetime.now(dt.timezone.utc)
    results: list[dict] = [None] * len(qs)
    workers = max(1, int(opts.get("workers", 1)))
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_one, q, old, new, cfg, judge_p, track): i for i, q in enumerate(qs)}
        done = 0
        for fut in cf.as_completed(futs):
            i = futs[fut]
            results[i] = fut.result()
            done += 1
            if progress:
                print(f"\r  {done}/{len(qs)} questions", end="", file=sys.stderr, flush=True)
    if progress and qs:
        print(file=sys.stderr)
    if cfg.get("approvals"):
        for r in results:
            approvals_mod.apply(r, cfg["approvals"])
    counts: dict = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    verdict = _verdict(counts)
    switch = switch_mod.score(qs, results, float(opts.get("switch_pass", 95)),
                              float(opts.get("switch_marginal", 75)))
    golden = cfg.get("golden")
    texts = VERDICT_TEXT_GOLDEN if golden and not old else VERDICT_TEXT
    sec_count = sum(1 for r in results if r["input_security"] or
                    (r.get("new") or {}).get("security") or (r.get("old") or {}).get("security"))
    out = {
        "tool": "AnswerHawk", "version": __version__, "name": cfg["name"],
        "started": started.isoformat(timespec="seconds"),
        "finished": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "old": _model_rec(old) if old else None,
        "new": _model_rec(new),
        "judge": judge_p.label if judge_p else None,
        "options": {k: opts[k] for k in ("similarity", "injection", "redact_pii", "allow_remote",
                                         "temperature", "repeat", "region")},
        "region": {"code": opts.get("region", "IN"),
                   "chosen": opts.get("region_source", "set"),
                   "leak_check": pii.describe(opts.get("region", "IN"))},
        "counts": counts, "ok": sum(counts.get(s, 0) for s in OK_STATUSES),
        "total": len(results), "security_flags": sec_count,
        "verdict": verdict, "verdict_text": texts[verdict],
        "switch_score": switch,
        "questions": results,
        "speed": speed(results),
        "warnings": [w for p in (old.p if old else None, new.p, judge_p) if p is not None
                     for w in getattr(p, "warnings", ())],
    }
    if track:
        causes: dict = {}
        for r in results:
            c = (r.get("source_check") or {}).get("cause")
            if c and r["status"] not in (SAME, REWORDED, ERROR, BLOCKED):
                causes[c] = causes.get(c, 0) + 1
        out["sources"] = {"old": old.sources if old else None, "new": new.sources, "causes": causes,
                          "sentence": sources_mod.sentence(causes) if old else "",
                          "source_unchanged_answers": sum(
                              1 for r in results if any(x["kind"] == "source" and "did not" in x["text"]
                                                        for x in r.get("reasons", [])))}
    if cfg.get("approvals") is not None:
        out["approvals"] = {"file": os.path.basename(cfg.get("approvals_path") or ""),
                            "entries": len(cfg["approvals"]), "used": counts.get(APPROVED, 0)}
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


# The public API of this module (see answerhawk.api). Anything else may change in any release.
__all__ = [
    "VERDICT_TEXT", "VERDICT_TEXT_GOLDEN", "EXIT", "ORDER", "worst", "speed", "plan", "run",
]
