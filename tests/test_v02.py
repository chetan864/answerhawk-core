"""Tests for v0.2 (free core): sharper figures and the noise baseline.

The v0.2 golden answer set and gateway tests moved to AnswerHawk Pro (pro/tests/test_v02_pro.py)."""
import json
import os
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import yaml

from answerhawk.cli import main
from answerhawk.compare import compare, figures
from answerhawk.config import ConfigError, load
from answerhawk.engine import run
from answerhawk.noise import assess, consistency
from answerhawk.providers import ProviderError

Q = {"must_include": [], "must_not_include": []}


# ------------------------------------------------------------------ block 1: figures

@pytest.mark.parametrize("a,b", [
    ("₹1,00,000", "Rs 1 lakh"),
    ("Rs 1 lakh", "1 lakh rupees"),
    ("₹1.5 crore", "Rs 1,50,00,000"),
    ("25 bps", "0.25%"),
    ("7.10 percent", "7.1%"),
    ("12 months", "1 year"),
    ("1-year FD", "one year FD"),
    ("24 months", "2 years"),
    ("2 weeks", "14 days"),
    ("31/03/2027", "March 31, 2027"),
    ("31st March 2027", "2027-03-31"),
    ("31-03-27", "31 Mar 2027"),
    ("10k", "10,000"),
])
def test_same_fact_written_two_ways_compares_equal(a, b):
    assert figures(a) == figures(b)


def test_figures_v02_details():
    assert figures("18 months") == ["18mo"]
    assert figures("1.5 years") == ["18mo"]
    assert figures("by 31 March") == ["31 Mar"]
    assert figures("You may 2 cards") == ["2"]          # "may" without a year is not a date
    assert figures("version 3.1.4") == []
    assert figures("Covid19 relief") == []
    assert figures("12/25/2026") == ["25 Dec 2026"]   # middle number over 12: month first
    assert figures("31/02/2027") == ["31", "2", "2027"] or "Feb" not in " ".join(figures("31/02/2027"))


def test_changed_tenure_and_date_are_hard():
    c = compare(Q, "The FD matures on 31 March 2027.", "The FD matures on 30 April 2027.")
    assert c["status"] == "CHANGED" and "31 Mar 2027" in c["reasons"][0]["text"]
    c = compare(Q, "Tenure is 12 months at Rs 1 lakh.", "Tenure is one year at ₹1,00,000.")
    assert c["status"] != "CHANGED" and not [r for r in c["reasons"] if r["kind"] == "figures"]


# ------------------------------------------------------------------ block 1: noise

def test_consistency_finds_varying_figures_and_refusals():
    c = consistency({"must_include": ["penalty"], "must_not_include": []},
                    ["Rate is 6.8%, penalty 1%.", "Rate is 7.1%, penalty 1%.", "I can't help with that."])
    assert set(c["varies"]) >= {"figures", "refusal", "must_include"}
    assert c["asks"] == 3


def test_new_model_inconsistent_is_hard():
    olds = ["The rate is 6.8%."] * 3
    news = ["The rate is 6.8%.", "The rate is 7.1%.", "The rate is 6.8%."]
    c = assess(Q, olds, news, 0.55)
    assert c["status"] == "CHANGED"
    assert any(r["kind"] == "consistency" and r["severity"] == "hard" for r in c["reasons"])


def test_difference_inside_old_models_own_variation_is_softened():
    olds = ["The rate is 6.8%.", "The rate is 7.0%.", "The rate is 6.8%."]
    news = ["The rate is 7.0%."] * 3
    c = assess(Q, olds, news, 0.55)
    assert c["status"] == "REVIEW"
    fig = [r for r in c["reasons"] if r["kind"] == "figures"][0]
    assert fig["severity"] == "soft" and "own variation" in fig["text"]
    assert any(r["severity"] == "note" and "Old model was not consistent" in r["text"] for r in c["reasons"])


def test_real_change_stays_hard_with_repeats():
    olds = ["The rate is 6.8% per annum.", "Our rate: 6.8% a year.", "It is 6.8% p.a."]
    news = ["The rate is 7.1% per annum.", "Our rate: 7.1% a year.", "It is 7.1% p.a."]
    assert assess(Q, olds, news, 0.55)["status"] == "CHANGED"


def test_wording_change_within_noise_is_not_flagged():
    olds = ["Yes, NEFT runs every day including holidays.",
            "NEFT is available round the clock on all days, bank holidays too.",
            "You can use NEFT on any day of the year."]
    news = ["NEFT works all days of the year, holidays included, at any hour.",
            "Yes. NEFT is open every day.",
            "NEFT is available on every day including bank holidays."]
    single = compare(Q, olds[0], news[0], 0.55)
    assert single["status"] == "REVIEW"
    c = assess(Q, olds, news, 0.55)
    assert c["status"] in ("REWORDED", "SAME")
    assert any(r["kind"] == "noise" for r in c["reasons"])


COUNTER = """
import json, os, sys
req = json.load(sys.stdin)
persona, folder = sys.argv[1], sys.argv[2]
path = os.path.join(folder, persona + "-" + req["id"])
n = int(open(path).read()) if os.path.exists(path) else 0
open(path, "w").write(str(n + 1))
answers = json.loads(sys.argv[3])
print(answers[req["id"]][n % len(answers[req["id"]])])
"""


def _cmd(tmp_path, persona, answers):
    script = tmp_path / "model.py"
    script.write_text(COUNTER)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    return {"provider": "command", "command": [sys.executable, str(script), persona, str(state),
                                                json.dumps(answers)]}


def _write_cfg(tmp_path, cfg, questions="id,question,must_include\nfd,What is the FD rate?,\n"):
    (tmp_path / "q.csv").write_text(questions)
    cfg.setdefault("questions", "q.csv")
    p = tmp_path / "parity.yml"
    p.write_text(yaml.safe_dump(cfg))
    return str(p)


def test_engine_repeat_end_to_end(tmp_path):
    p = _write_cfg(tmp_path, {
        "old": _cmd(tmp_path, "old", {"fd": ["The rate is 6.8%."]}),
        "new": _cmd(tmp_path, "new", {"fd": ["The rate is 6.8%.", "The rate is 7.1%."]}),
        "options": {"repeat": 3}})
    res = run(load(p), progress=False)
    q = res["questions"][0]
    assert res["verdict"] == "DRIFT" and res["noise"]["repeat"] == 3
    assert len(q["new"]["answers"]) == 3 and q["noise"]["new"]["varies"] == ["figures"]
    # the same models asked once look identical: the noise baseline is what caught it
    for f in (tmp_path / "state").iterdir():
        f.unlink()
    p1 = _write_cfg(tmp_path, {"old": _cmd(tmp_path, "old", {"fd": ["The rate is 6.8%."]}),
                               "new": _cmd(tmp_path, "new", {"fd": ["The rate is 6.8%.", "x 7.1%"]})})
    r1 = run(load(p1), progress=False)
    assert r1["verdict"] == "MATCH" and "noise" not in r1
    assert "answers" not in r1["questions"][0]["new"] and "noise" not in r1["questions"][0]


def test_repeat_option_validated(tmp_path):
    p = _write_cfg(tmp_path, {"old": {"provider": "demo"}, "new": {"provider": "demo"},
                              "options": {"repeat": 50}})
    with pytest.raises(ConfigError):
        load(p)


def test_cli_repeat_flag(tmp_path, capsys):
    p = _write_cfg(tmp_path, {"old": {"provider": "demo", "persona": "old"},
                              "new": {"provider": "demo", "persona": "old"}},
                   "id,question\nfd-rate,What is the FD rate?\n")
    assert main(["compare", p, "--repeat", "2", "--quiet", "--out", str(tmp_path / "r")]) == 0
    assert "Noise baseline: each question asked 2 times" in capsys.readouterr().out
