"""Region settings: how dates, amounts and numbers are written where the bank's customers are.

A region changes four things when AnswerHawk reads figures out of an answer:
  date order   - whether 04/05/2027 is 4 May (day first) or 5 April (month first, US)
  currency     - which currency a bare amount is taken to be in, and what "$" means
  number style - Indian grouping (1,00,000), western (100,000) or EU (1.000,50, decimal comma)
  lakh/crore   - whether amounts in lakh and crore are normal for customers there

Lakh and crore are always read correctly. In a region that does not expect them, a new answer
that starts writing amounts that way is flagged for a human look.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Region:
    code: str
    name: str
    date_order: str          # "dmy" or "mdy"
    currency: str | None     # ISO code for bare amounts, None = leave bare amounts alone
    dollar: str              # what a plain "$" means
    number_style: str        # "indian", "western" or "eu"
    lakh_crore: bool         # True if customers expect lakh/crore amounts
    indian_grouping_ok: bool # True if 1,00,000 is a normal way to write an amount


REGIONS = {
    "IN": Region("IN", "India", "dmy", "INR", "USD", "indian", True, True),
    "US": Region("US", "United States", "mdy", "USD", "USD", "western", False, False),
    "UK": Region("UK", "United Kingdom", "dmy", "GBP", "USD", "western", False, False),
    "EU": Region("EU", "Euro area", "dmy", "EUR", "USD", "eu", False, False),
    "SG": Region("SG", "Singapore", "dmy", "SGD", "SGD", "western", False, False),
    "GENERIC": Region("GENERIC", "Generic", "dmy", None, "USD", "western", True, True),
}
ALIASES = {"GB": "UK", "INDIA": "IN", "USA": "US", "EUROPE": "EU", "EUR": "EU", "SGP": "SG",
           "GLOBAL": "GENERIC", "OTHER": "GENERIC", "NONE": "GENERIC"}
DEFAULT = "IN"


class RegionError(ValueError):
    pass


def get(code: str | Region | None) -> Region:
    if isinstance(code, Region):
        return code
    key = str(code or DEFAULT).strip().upper()
    key = ALIASES.get(key, key)
    if key not in REGIONS:
        raise RegionError(f"unknown region {code!r}; use one of {', '.join(REGIONS)}")
    return REGIONS[key]
