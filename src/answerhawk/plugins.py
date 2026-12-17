"""Where the free AnswerHawk core meets AnswerHawk Pro, if it is installed.

The free core is the parity check: compare, the noise baseline, the input and output guards,
the reports. AnswerHawk Pro (a separate package, `answerhawk_pro`) adds golden answer sets
with sign-off, the live gateway with its tamper-evident audit log, enforce mode and the
compliance report and the dashboard, each behind a licence key. Without Pro every free command works as before,
and a Pro command says plainly that it is part of Pro.
"""
from __future__ import annotations

import importlib
import importlib.util

from .config import ConfigError

CORE_API = 3
PRO_COMMANDS = ("golden", "serve", "audit", "dashboard", "ask", "chat", "license")
WHAT = {
    "golden": "Golden answer sets with sign-off",
    "gateway": "The live gateway (answerhawk serve) and its audit log",
    "enforce": "Gateway enforce mode",
    "compliance_report": "The compliance report",
    "dashboard": "The dashboard with its Ask box, and opt-in AI chat",
}
FREE_NOTE = "The free parity check (answerhawk compare, demo, init, scan) works without it."


class ProRequired(ConfigError):
    """A Pro feature was asked for and AnswerHawk Pro is not installed or does not match."""


def _find():
    return importlib.util.find_spec("answerhawk_pro")


def pro():
    """The AnswerHawk Pro package, or None when it is not installed."""
    if _find() is None:
        return None
    mod = importlib.import_module("answerhawk_pro")
    if getattr(mod, "CORE_API", None) != CORE_API:
        raise ProRequired(f"AnswerHawk Pro {getattr(mod, '__version__', '?')} does not match this "
                          "AnswerHawk core. Install matching versions of answerhawk and answerhawk-pro.")
    return mod


def missing(what: str) -> str:
    return f"{what} is part of AnswerHawk Pro, which is not installed. {FREE_NOTE}"


def require(feature: str):
    """The Pro module for `feature`, after Pro's licence check. Raises ConfigError otherwise."""
    mod = pro()
    if mod is None:
        raise ProRequired(missing(WHAT.get(feature, feature)))
    return mod.feature(feature)
