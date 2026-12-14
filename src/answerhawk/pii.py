"""Personal data: country formats AnswerHawk masks, and the ones it flags when an answer leaks them.

Two jobs, two rules:

* Masking (before text leaves the machine, and in every log and report) always looks for every
  format below, whatever the region. Hiding a lookalike by mistake costs little; letting a
  real ID through costs a lot. Numbers with check digits are masked only when the check
  digits are right, so ordinary amounts, dates and reference numbers stay readable.
* Leak check (on a model's answers) flags national ID numbers, card numbers and account
  numbers the question did not contain. The region decides which countries' formats count,
  to keep false alarms down; global counts them all. Email addresses and phone numbers are
  not flagged in answers, because banks' own help lines and addresses appear there all the time.

A finding names the kind of data, never the value. Raw values are never stored.

Formats (country, label):
  all      email, payment card (Luhn), IBAN (ISO 13616 mod-97), international phone
  India    PAN, Aadhaar (Verhoeff check digit), UPI ID (name@bank), Indian mobile number
  US       Social Security number (with dashes; ranges the SSA never issues are ignored)
  UK       National Insurance number
  EU       IBAN and cards (above); national ID formats differ by country and are not covered
  SG       NRIC / FIN (check letter verified for S, T, F and G; M series by format only)
  UAE      Emirates ID (784-YYYY-NNNNNNN-C), UAE mobile number
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import regions

# ------------------------------------------------------------------ check digits

_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
       [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
       [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
       [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
       [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
       [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff(d: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(d)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def luhn(d: str) -> bool:
    total, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
        alt = not alt
    return total % 10 == 0


def iban_ok(s: str) -> bool:
    s = re.sub(r"\s", "", s).upper()
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    try:
        return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1
    except ValueError:
        return False


_NRIC_W = (2, 7, 6, 5, 4, 3, 2)
_NRIC_TABLE = {"S": (0, "JZIHGFEDCBA"), "T": (4, "JZIHGFEDCBA"),
               "F": (0, "XWUTRQPNMLK"), "G": (4, "XWUTRQPNMLK")}


def nric_ok(s: str) -> bool:
    s = s.upper()
    if s[0] == "M":          # newer FIN series: format only (check letter not verified here)
        return True
    off, table = _NRIC_TABLE[s[0]]
    total = off + sum(int(c) * w for c, w in zip(s[1:8], _NRIC_W))
    return table[total % 11] == s[8]


_NINO_BAD_PREFIX = {"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"}


def nino_ok(s: str) -> bool:
    s = re.sub(r"\s", "", s).upper()
    return s[:2] not in _NINO_BAD_PREFIX


# ------------------------------------------------------------------ formats


@dataclass(frozen=True)
class Kind:
    label: str            # [LABEL] in masked text
    name: str             # plain words for findings
    country: str          # "ALL" or a region code
    rx: re.Pattern
    check: object = None  # function(matched text) -> bool
    leak: bool = True     # flag it when an answer contains it


def _digits(f):
    return lambda s: f(re.sub(r"\D", "", s))


_D = r"(?<![\w-])"       # not glued to a word or another number
_E = r"(?![\w-])"

KINDS = [
    Kind("EMAIL", "email address", "ALL",
         re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
         leak=False),
    Kind("UPI", "UPI ID", "IN",
         re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._-]{1,63}@[A-Za-z][A-Za-z]{1,30}(?![\w.@-])")),
    Kind("PAN", "PAN number", "IN", re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b")),
    Kind("EMIRATES_ID", "Emirates ID number", "AE",
         re.compile(_D + r"784-?\d{4}-?\d{7}-?\d" + _E)),
    Kind("NRIC", "NRIC/FIN number", "SG", re.compile(r"\b[STFGM]\d{7}[A-Z]\b", re.I), nric_ok),
    Kind("NINO", "National Insurance number", "UK",
         re.compile(r"\b(?![DFIQUV])[A-Z](?![DFIOQUV])[A-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b"), nino_ok),
    Kind("CARD", "payment card number", "ALL",
         re.compile(_D + r"(?:\d[ -]?){12,18}\d" + _E), _digits(lambda d: 13 <= len(d) <= 19 and luhn(d))),
    Kind("AADHAAR", "Aadhaar number", "IN", re.compile(_D + r"[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}" + _E),
         _digits(lambda d: len(d) == 12 and verhoeff(d))),
    Kind("SSN", "Social Security number", "US",
         re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")),
    Kind("IBAN", "IBAN (bank account number)", "ALL",
         re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"), iban_ok),
    Kind("PHONE", "phone number", "ALL",
         re.compile(r"(?<![\w+])(?:\+91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)"          # India mobile
                    r"|(?<![\w+])(?:\+971[ -]?|0)5\d[ -]?\d{3}[ -]?\d{4}(?!\d)"       # UAE mobile
                    r"|(?<!\w)\+\d{1,3}[ -]?\(?\d{1,4}\)?(?:[ -]?\d{2,4}){2,4}(?!\d)"),  # international
         leak=False),
]
BY_LABEL = {k.label: k for k in KINDS}


def _matches(text: str, kinds):
    """(start, end, kind) for every valid match, earlier kinds winning overlaps."""
    taken: list[tuple[int, int, Kind]] = []
    for k in kinds:
        for m in k.rx.finditer(text):
            if k.check and not k.check(m.group(0)):
                continue
            a, b = m.span()
            if any(a < y and x < b for x, y, _ in taken):
                continue
            taken.append((a, b, k))
    return sorted(taken, key=lambda t: t[0])


def mask(text: str) -> tuple[str, int]:
    """Mask personal data in every format above, whatever the region. Returns (text, count)."""
    if not text:
        return text or "", 0
    found = _matches(text, KINDS)
    out, last = [], 0
    for a, b, k in found:
        out.append(text[last:a])
        out.append(f"[{k.label}]")
        last = b
    out.append(text[last:])
    return "".join(out), len(found)


def leak_kinds(region) -> list[Kind]:
    cs = regions.countries(region)
    return [k for k in KINDS if k.leak and (k.country == "ALL" or k.country in cs)]


def find(text: str, region="GLOBAL") -> list[tuple[str, int]]:
    """[(label, count)] of leak-type personal data in text for this region."""
    counts: dict[str, int] = {}
    for _, _, k in _matches(text or "", leak_kinds(region)):
        counts[k.label] = counts.get(k.label, 0) + 1
    return sorted(counts.items())


def leaked(answer: str, region="GLOBAL", given: str = "") -> list[str]:
    """Plain names of the personal-data kinds in `answer` that were not in `given` (the question
    and reference text). Values are compared, never returned."""
    seen = {re.sub(r"[\s-]", "", (given or "")[a:b]).upper()
            for a, b, _ in _matches(given or "", leak_kinds(region))}
    names = []
    for a, b, k in _matches(answer or "", leak_kinds(region)):
        if re.sub(r"[\s-]", "", answer[a:b]).upper() in seen:
            continue
        if k.name not in names:
            names.append(k.name)
    return names


def describe(region) -> list[str]:
    """What the leak check looks for in this region, in plain words."""
    return [k.name for k in leak_kinds(region)]
