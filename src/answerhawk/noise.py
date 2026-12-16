"""Noise baseline: ask each question several times per model (`--repeat N`).

A model can disagree with itself. Without a baseline, some "changed" flags are only that
noise. With N asks per model, AnswerHawk:

  1. picks each model's most typical answer (the one closest to its other answers) and
     compares old against new as usual;
  2. measures what varies inside each model: figures, refusals, required and forbidden
     facts, and how far the wording moves (its lowest self-similarity);
  3. keeps a hard difference only when no old ask agrees with any new ask on it. When some
     old and new asks agree, the difference is the models' own variation: it becomes a
     softer "look at this" flag;
  4. drops a wording flag when the old-vs-new wording change is no bigger than each model's
     change against itself;
  5. flags a new model that is not consistent with itself (it would quote different
     figures to different customers) as a hard change, unless the old model varied the same way.

With `repeat: 1` (the default) none of this runs and results are exactly as in v0.1.
"""
from __future__ import annotations

from itertools import combinations, product

from . import meaning
from .compare import (CHANGED, IMPROVED, REVIEW, REWORDED, SAME, _contains, compare,
                      figures, normalise, refuses, similarity)

NOISE_MARGIN = 0.05
_FACT_KINDS = ("figures", "refusal", "must_include", "must_not_include")


def typical(answers: list[str]) -> int:
    """Index of the answer most similar to the others (first one on a tie)."""
    if len(answers) < 3:
        return 0
    scores = [sum(similarity(a, b) for j, b in enumerate(answers) if j != i)
              for i, a in enumerate(answers)]
    return scores.index(max(scores))


def consistency(q: dict, answers: list[str], region="IN") -> dict:
    """What varies across one model's own answers to one question."""
    n = len(answers)
    sims = [similarity(a, b) for a, b in combinations(answers, 2)]
    ref = [refuses(a) for a in answers]
    fig_sets = []
    for a, r in zip(answers, ref):
        if not r:
            fs = sorted(set(figures(a, region)))
            if fs not in fig_sets:
                fig_sets.append(fs)
    varies, detail = [], {}
    if len(fig_sets) > 1:
        varies.append("figures")
        detail["figures"] = [", ".join(fs) or "no figures" for fs in fig_sets]
    if len(set(ref)) > 1:
        varies.append("refusal")
        detail["refusal"] = f"refused {sum(ref)} of {n} asks"
    for kind in ("must_include", "must_not_include"):
        for phrase in q.get(kind, []):
            hits = [(meaning.contains(a, phrase) if kind == "must_include" else _contains(a, phrase))
                    for a in answers]
            if len(set(hits)) > 1:
                if kind not in varies:
                    varies.append(kind)
                detail.setdefault(kind, []).append(f"\"{phrase}\" in {sum(hits)} of {n} asks")
    exact = len({normalise(a) for a in answers}) == 1
    return {"asks": n, "identical": exact, "self_similarity": round(min(sims), 3) if sims else 1.0,
            "varies": varies, "detail": detail}


def _describe(kind: str, c: dict) -> str:
    d = c["detail"].get(kind)
    if kind == "figures":
        return "gives different figures on different asks (" + " | ".join(d) + ")"
    if kind == "refusal":
        return f"sometimes refuses ({d})"
    if kind == "must_include":
        return "sometimes leaves out a required fact (" + "; ".join(d) + ")"
    return "sometimes says a forbidden phrase (" + "; ".join(d) + ")"


def _key(r: dict):
    return (r["kind"], r.get("phrase"))


def _status(reasons: list[dict], exact: bool) -> str:
    sev = {r["severity"] for r in reasons}
    if "hard" in sev:
        return CHANGED
    if "better" in sev:
        return IMPROVED
    if "soft" in sev:
        return REVIEW
    return SAME if exact and not reasons else REWORDED


def assess(q: dict, olds: list[str], news: list[str], threshold: float,
           old_security=(), new_security=(), region="IN") -> dict:
    """compare() for several asks per model. Returns compare()'s shape plus 'noise' and 'typical'."""
    io, in_ = typical(olds), typical(news)
    c = compare(q, olds[io], news[in_], threshold, old_security=old_security,
                new_security=new_security, region=region)
    co, cn = consistency(q, olds, region), consistency(q, news, region)
    reasons = []

    # 3. a hard fact difference only counts when no old ask agrees with any new ask on it
    cross = None
    for r in c["reasons"]:
        if r["severity"] == "hard" and r["kind"] in _FACT_KINDS:
            if cross is None:
                cross = [{_key(x) for x in compare(q, o, n, threshold, region=region)["reasons"]
                          if x["severity"] == "hard"} for o, n in product(olds, news)]
            if any(_key(r) not in hard for hard in cross):
                r = dict(r, severity="soft",
                         text=r["text"] + " (but some old and new asks agree on this, so it may be "
                              "the models' own variation)")
        reasons.append(r)

    # 4. wording change no bigger than each model's own variation is noise
    base = min(co["self_similarity"], cn["self_similarity"])
    sim = c["similarity"]
    if sim < threshold and sim >= base - NOISE_MARGIN:
        reasons = [r for r in reasons if r["kind"] != "wording"]
        reasons.append({"kind": "noise", "severity": "note",
                        "text": f"Wording change (similarity {sim:.2f}) is within the models' own "
                                f"variation (each model against itself: down to {base:.2f})"})

    # 5. self-consistency
    for kind in cn["varies"]:
        if kind in co["varies"]:
            reasons.append({"kind": "consistency", "severity": "soft",
                            "text": f"Both models vary on this question. New model {_describe(kind, cn)}"})
        else:
            reasons.append({"kind": "consistency", "severity": "hard",
                            "text": f"New model is not consistent with itself: it {_describe(kind, cn)}"})
    for kind in co["varies"]:
        if kind not in cn["varies"]:
            reasons.append({"kind": "consistency", "severity": "note",
                            "text": f"Old model was not consistent with itself: it {_describe(kind, co)}"})

    exact = normalise(olds[io]) == normalise(news[in_])
    c["reasons"] = reasons
    c["status"] = _status(reasons, exact)
    c["noise"] = {"old": co, "new": cn}
    c["typical"] = {"old": io, "new": in_}
    return c
