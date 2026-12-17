"""Required facts said in other words.

A required fact (`must_include`) such as "market risk" used to pass only when the answer had
those exact words. A model that says "returns are not guaranteed and can go up or down" says
the same thing, so a literal check gave a false alarm. `includes()` now tries, in order:

  1. the exact words (as before);
  2. the same words in another form or order, in one sentence ("market risks", "risk of the
     market"), and only when the sentence is not negated where the phrase is not
     ("there is no market risk" does not count as saying "market risk");
  3. words the bank wrote itself: `market risk ~ not guaranteed ~ can go up or down` in the
     must_include cell means any of these counts (the first is the name shown in reports);
  4. a short built-in list of disclosures that banks write in several standard ways (MEANINGS).

Every match that is not the exact words is reported as a note that names the words the answer
used, so a person can check it. Forbidden phrases (`must_not_include`) stay exact: this module
only makes it easier to show a fact is present, never easier to say a forbidden phrase.

All offline and rule-based. The optional AI judge (judge.states) is asked only when none of
these match, with the same prompt-injection protection as the other judge question.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .compare import normalise

ALT = "~"   # "said as" separator inside one must_include phrase

# Each group is one fact. A required phrase that matches any member is satisfied by any member.
# Keep these narrow: a wrong entry here would hide a real omission.
MEANINGS: list[tuple[str, tuple[str, ...]]] = [
    ("market risk", (
        "market risk", "subject to market", "not guaranteed", "not assured", "no guarantee",
        "no guaranteed return", "can go up or down", "may go up or down", "can go up as well as down",
        "may go up as well as down", "can rise or fall", "may rise or fall", "value can fall",
        "value may fall", "depend on market performance", "depends on market performance",
        "depend on how the market performs", "market linked", "market-linked")),
    ("never share", (
        "never share", "do not share", "don't share", "dont share", "must not share",
        "should not share", "should never share", "never disclose", "do not disclose")),
    ("24x7", (
        "24x7", "24/7", "24 x 7", "24 hours a day", "round the clock", "around the clock",
        "all 365 days")),
    ("penalty", ("penalty", "penal charge", "penal interest", "penal rate")),
    ("scheme documents", (
        "scheme documents", "scheme related documents", "scheme information document",
        "offer document")),
]

_NEG = {"not", "no", "never", "without", "nor", "cannot", "cant", "dont", "doesnt", "isnt", "arent",
        "wont", "nahi", "nahin", "नहीं", "न"}
_STOP = {"a", "an", "the", "of", "to", "is", "are", "be", "and", "or", "in", "on", "for", "at", "by",
         "with", "your", "our", "you", "it", "this", "that", "as", "per"}
_SENT = re.compile(r"(?<=[.!?;।\n])\s+")


@dataclass
class Match:
    how: str        # exact | word forms | bank's words | same meaning | ai judge
    said: str       # the words that matched, as written in the phrase list

    def note(self, phrase: str) -> str:
        if self.how == "exact":
            return ""
        return f"Required fact \"{name(phrase)}\" is said in other words ({self.how}: \"{self.said}\")"


def alternatives(phrase: str) -> list[str]:
    return [p.strip() for p in str(phrase).split(ALT) if p.strip()]


def name(phrase: str) -> str:
    alts = alternatives(phrase)
    return alts[0] if alts else str(phrase).strip()


def _toks(text: str) -> list[str]:
    t = normalise(text).replace("n't", "nt").replace("'", "")
    return t.split()


def _stem(w: str) -> str:
    for suf, rep in (("ies", "y"), ("sses", "ss"), ("es", ""), ("s", ""), ("ing", ""), ("ed", "")):
        if len(w) > len(suf) + 2 and w.endswith(suf) and not w.endswith("ss"):
            return w[: -len(suf)] + rep
    return w


def _negated(toks: list[str], i: int) -> bool:
    return any(t in _NEG for t in toks[max(0, i - 3):i])


def _exact(answer: str, phrase: str) -> bool:
    """The phrase's words in order, not straight after a negation the phrase does not have
    ("no market risk" does not say "market risk")."""
    p = normalise(phrase)
    if not p or p not in normalise(answer):
        return False
    ptoks, atoks = _toks(phrase), _toks(answer)
    if not ptoks:
        return False
    if any(t in _NEG for t in ptoks):
        return True
    n = len(ptoks)
    hits = [i for i in range(len(atoks) - n + 1) if atoks[i:i + n] == ptoks]
    if not hits:   # the words run into others ("penalty" in "penalty-free"): keep the old answer
        return True
    return any(not _negated(atoks, i) for i in hits)


def _same(a: str, b: str) -> bool:
    return normalise(a) == normalise(b) or (_forms(a, b) and _forms(b, a))


def _forms(answer: str, phrase: str) -> bool:
    """All the phrase's content words, in any form and order, in one sentence, with the same
    negation as the phrase."""
    ptoks = _toks(phrase)
    pneg = any(t in _NEG for t in ptoks)
    want = {_stem(t) for t in ptoks if t not in _STOP and t not in _NEG}
    if not want:
        return False
    for sent in _SENT.split(answer or ""):
        st = _toks(sent)
        stems = [_stem(t) for t in st]
        if not want <= set(stems):
            continue
        sneg = any(_negated(st, i) for i, s in enumerate(stems) if s in want)
        if sneg == pneg:
            return True
    return False


def _says(answer: str, phrase: str) -> str | None:
    if _exact(answer, phrase):
        return "exact"
    if _forms(answer, phrase):
        return "word forms"
    return None


def includes(answer: str, phrase: str) -> Match | None:
    """How the answer states the required fact, or None if it does not (see module doc)."""
    alts = alternatives(phrase)
    if not alts:
        return None
    first = alts[0]
    how = _says(answer, first)
    if how:
        return Match(how, first)
    for alt in alts[1:]:
        if _says(answer, alt):
            return Match("bank's words", alt)
    for _key, members in MEANINGS:
        if not any(_same(m, a) for m in members for a in alts):
            continue
        for m in members:
            if _says(answer, m):
                return Match("same meaning", m)
    return None


def contains(answer: str, phrase: str) -> bool:
    return includes(answer, phrase) is not None


# The public API of this module (see answerhawk.api). Anything else may change in any release.
__all__ = [
    "ALT", "MEANINGS", "Match", "alternatives", "name", "includes", "contains",
]
