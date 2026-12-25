"""Switch score: one number from 0 to 100 for "is the new model safe to switch to?".

This is how Google and Netflix judge a new release with Kayenta, their open automated canary
analysis tool: every metric of the new version is checked against the old one, the results
are weighted into a score from 0 to 100, and the score falls into success (promote),
marginal (a person decides) or failure (roll back). A metric marked critical fails the whole
canary on its own. Here each question is a metric.

  pass (SAME, REWORDED, IMPROVED, APPROVED)   full weight
  REVIEW                                      half weight
  CHANGED                                     nothing
  ERROR, BLOCKED                              left out of the score, and named, because
                                              nothing was proved either way

The verdict (MATCH, DRIFT, REVIEW, INCOMPLETE) and exit codes are not changed by this.
"""
from __future__ import annotations

from .compare import BLOCKED, CHANGED, ERROR, OK_STATUSES, REVIEW

PASS, MARGINAL, FAIL, NONE = "PASS", "MARGINAL", "FAIL", "NOT SCORED"
TEXT = {
    PASS: "Score is above the pass line: switch when you are ready.",
    MARGINAL: "Score is between the lines: a person should read the flagged answers and decide.",
    FAIL: "Score is below the line, or a critical question changed: keep the old model.",
    NONE: "No question could be scored (all errors or blocked).",
}


def _credit(status: str) -> float | None:
    if status in OK_STATUSES:
        return 1.0
    if status == REVIEW:
        return 0.5
    if status == CHANGED:
        return 0.0
    return None                     # ERROR, BLOCKED: not scored


def score(questions: list[dict], results: list[dict], pass_at: float = 95.0,
          marginal_at: float = 75.0) -> dict:
    by_id = {q["id"]: q for q in questions}
    got = total = 0.0
    critical_failed, unscored = [], []
    for r in results:
        q = by_id.get(r["id"], {})
        w = float(q.get("weight", 1.0) or 0.0)
        c = _credit(r["status"])
        if c is None:
            unscored.append(r["id"])
            continue
        got += w * c
        total += w
        if q.get("critical") and r["status"] == CHANGED:
            critical_failed.append(r["id"])
    if total <= 0:
        return {"score": None, "result": NONE, "text": TEXT[NONE], "pass_at": pass_at,
                "marginal_at": marginal_at, "critical_failed": [], "not_scored": unscored}
    s = round(100.0 * got / total, 1)
    result = FAIL if critical_failed or s < marginal_at else PASS if s >= pass_at else MARGINAL
    return {"score": s, "result": result, "text": TEXT[result], "pass_at": pass_at,
            "marginal_at": marginal_at, "critical_failed": critical_failed, "not_scored": unscored}


def line(c: dict | None) -> str:
    if not c:
        return ""
    if c["score"] is None:
        return f"🐤 Switch score: not scored. {c['text']}"
    extra = ""
    if c["critical_failed"]:
        extra = f" Critical question(s) changed: {', '.join(c['critical_failed'])}."
    if c["not_scored"]:
        extra += f" Not scored: {', '.join(c['not_scored'][:5])}{' ...' if len(c['not_scored']) > 5 else ''}."
    return (f"🚦 Switch score {c['score']:g}/100: {c['result']} (pass at {c['pass_at']:g}, "
            f"marginal at {c['marginal_at']:g}). {c['text']}{extra}")


__all__ = ["score", "line", "PASS", "MARGINAL", "FAIL", "NONE"]
