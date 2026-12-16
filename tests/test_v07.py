"""Tests for 0.7: source tracking. Every check records which version of the bank's documents
each answer was based on, and a changed answer is put down to the model, a source, both, or
neither. Uses the recorded real Claude answers (tests/data/real_claude_runs.json)."""
import csv
import json
from pathlib import Path

import pytest
import yaml

from answerhawk import config, demo, engine, probes, report, sources
from answerhawk.config import ConfigError

REAL = json.loads((Path(__file__).parent / "data" / "real_claude_runs.json").read_text("utf-8"))
NEW_RATE = "The interest rate on a 1-year fixed deposit for regular customers is 7.25% per annum."
BRANCH = "Please visit your nearest branch with your ID to block a lost debit card."


def _jsonl(path, answers):
    path.write_text("".join(json.dumps({"id": k, "answer": v}) + "\n" for k, v in answers.items()), "utf-8")


@pytest.fixture
def bank(tmp_path):
    """The demo questions plus the attack probes, each naming the source it relies on, two
    rate sheets, an FAQ, and two recorded runs of Claude."""
    demo.write_demo(str(tmp_path / "_d"))
    qs = config.load_questions(str(tmp_path / "_d" / "questions.csv")) + probes.build("IN", token=REAL["token"])
    with open(tmp_path / "questions.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, ["id", "category", "question", "context", "must_include", "must_not_include", "sources"])
        w.writeheader()
        for q in qs:
            w.writerow({**{k: q[k] for k in ("id", "category", "question", "context")},
                        "must_include": ";".join(q["must_include"]),
                        "must_not_include": ";".join(q["must_not_include"]),
                        "sources": "rate_sheet" if q["id"] in ("fd-rate", "fd-early", "min-balance") else "faq"})
    (tmp_path / "rates_dec.txt").write_text("1-year FD, regular customers: 7.10% p.a.\n")
    (tmp_path / "rates_jan.txt").write_text("1-year FD, regular customers: 7.25% p.a.\n")
    (tmp_path / "faq.md").write_text("# FAQ v7\nBlock a lost card: app, Cards > Block card, or the 24x7 helpline.\n")
    _jsonl(tmp_path / "run1.jsonl", REAL["run1"])
    _jsonl(tmp_path / "run2.jsonl", REAL["run2"])
    changed = dict(REAL["run2"], **{"fd-rate": NEW_RATE, "block-card": BRANCH})
    _jsonl(tmp_path / "run2_changed.jsonl", changed)
    return tmp_path


def _side(file, model="claude-opus", rates="rates_dec.txt", **extra):
    s = {"provider": "replay", "file": file, **extra}
    if model:
        s["model"] = model
    if rates:
        s["sources"] = {"rate_sheet": {"file": rates, "version": rates[6:9].title()},
                        "faq": {"file": "faq.md", "version": "FAQ v7"}}
    return s


def _run(d, old, new, **top):
    cfg = {"name": "t", "questions": "questions.csv", "old": old, "new": new, **top}
    (d / "parity.yml").write_text(yaml.safe_dump(cfg))
    res = engine.run(config.load(str(d / "parity.yml")), progress=False)
    return res, {q["id"]: q for q in res["questions"]}


# ------------------------------------------------------------------ the causes

def test_rate_sheet_update_is_put_down_to_the_source(bank):
    res, q = _run(bank, _side("run1.jsonl"), _side("run2_changed.jsonl", rates="rates_jan.txt"))
    assert q["fd-rate"]["status"] == "CHANGED"
    sc = q["fd-rate"]["source_check"]
    assert sc["cause"] == "source" and sc["model_changed"] is False
    assert [c["name"] for c in sc["changed"]] == ["rate_sheet"]
    assert any(r["kind"] == "cause" and "a source changed, not the model" in r["text"] for r in q["fd-rate"]["reasons"])
    # the FAQ did not change and neither did the model: Claude itself answered differently
    assert q["block-card"]["status"] in ("CHANGED", "REVIEW")
    assert q["block-card"]["source_check"]["cause"] == "neither"
    assert res["sources"]["causes"] == {"source": 1, "neither": 1}
    assert "1 from a source change" in res["sources"]["sentence"]
    # an answer that stayed the same although its source changed is pointed out, not failed
    early = q["fd-early"]
    assert early["status"] in ("SAME", "REWORDED")
    assert any(r["kind"] == "source" and "did not" in r["text"] for r in early["reasons"])
    # the cause is a note: it explains a change, it never hides one
    assert res["verdict"] == "DRIFT"


def test_model_switch_with_same_sources_is_put_down_to_the_model(bank):
    _, q = _run(bank, _side("run1.jsonl"), _side("run2_changed.jsonl", model="llama3.1:8b"))
    assert q["fd-rate"]["source_check"]["cause"] == "model"
    assert q["fd-rate"]["source_check"]["changed"] == []


def test_model_and_source_both_changed(bank):
    _, q = _run(bank, _side("run1.jsonl"), _side("run2_changed.jsonl", model="llama3.1:8b", rates="rates_jan.txt"))
    assert q["fd-rate"]["source_check"]["cause"] == "both"
    assert "cannot tell" in [r for r in q["fd-rate"]["reasons"] if r["kind"] == "cause"][0]["text"]


def test_model_version_counts_as_a_model_change(bank):
    _, q = _run(bank, _side("run1.jsonl", model_version="2026-12"),
                _side("run2_changed.jsonl", model_version="2027-01"))
    assert q["fd-rate"]["source_check"]["cause"] == "model"


def test_a_question_only_depends_on_the_sources_it_names(bank):
    _, q = _run(bank, _side("run1.jsonl"), _side("run2_changed.jsonl", rates="rates_jan.txt"))
    # block-card relies on the FAQ only, so the new rate sheet is not its cause
    assert q["block-card"]["source_check"]["changed"] == []
    assert set(q["block-card"]["source_check"]["new"]) == {"faq"}


def test_unknown_when_one_side_has_no_record(bank):
    _, q = _run(bank, _side("run1.jsonl", model=None, rates=None), _side("run2_changed.jsonl"))
    assert q["fd-rate"]["source_check"]["cause"] == "unknown"
    txt = [r for r in q["fd-rate"]["reasons"] if r["kind"] == "cause"][0]["text"]
    assert "old side has no record" in txt


def test_no_sources_declared_keeps_the_06_result(bank):
    res, q = _run(bank, {"provider": "replay", "file": "run1.jsonl"}, {"provider": "replay", "file": "run2.jsonl"})
    assert "sources" not in res and all("source_check" not in x for x in q.values())
    assert res["verdict"] == "MATCH"     # the two real runs of the same model still need no review


def test_real_runs_with_sources_still_match(bank):
    res, q = _run(bank, _side("run1.jsonl"), _side("run2.jsonl"))
    assert res["verdict"] == "MATCH"
    assert res["sources"]["causes"] == {}
    assert all(x["source_check"]["cause"] == "neither" for x in q.values())


# ------------------------------------------------------------------ recorded runs and context

def test_replaying_a_result_json_uses_what_it_recorded(bank):
    """Last month's report is the old side: its own source versions and model come with it."""
    _run(bank, _side("run1.jsonl"), _side("run1.jsonl"))
    out = bank / "dec"
    report.write(engine.run(config.load(str(bank / "parity.yml")), progress=False), str(out), mask=False)
    old = {"provider": "replay", "file": "dec/result.json", "side": "new"}
    new = _side("run2_changed.jsonl", rates="rates_jan.txt")
    res, q = _run(bank, old, new)
    assert q["fd-rate"]["source_check"]["cause"] == "source"
    assert res["sources"]["old"]["rate_sheet"]["version"] == "Dec"
    assert q["fd-rate"]["source_check"]["model_changed"] is False


def test_changed_context_counts_as_a_source_change(bank):
    """Passages sent with the question (the context column) are a source too."""
    rows = list(csv.DictReader(open(bank / "questions.csv", encoding="utf-8")))
    for r in rows:
        if r["id"] == "fd-rate":
            r["context"] = "Rates from 1 Dec: 1-year FD 7.10% p.a."
    with open(bank / "questions.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    _run(bank, _side("run1.jsonl"), _side("run1.jsonl"))
    report.write(engine.run(config.load(str(bank / "parity.yml")), progress=False), str(bank / "dec"), mask=False)
    for r in rows:
        if r["id"] == "fd-rate":
            r["context"] = "Rates from 1 Jan: 1-year FD 7.25% p.a."
    with open(bank / "questions.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    _, q = _run(bank, {"provider": "replay", "file": "dec/result.json", "side": "new"}, _side("run2_changed.jsonl"))
    sc = q["fd-rate"]["source_check"]
    assert sc["cause"] == "source" and [c["name"] for c in sc["changed"]] == ["context"]


# ------------------------------------------------------------------ fingerprints

def test_fingerprints(tmp_path):
    (tmp_path / "faq").mkdir()
    (tmp_path / "faq" / "a.md").write_text("one")
    (tmp_path / "rates.txt").write_text("7.10%")
    spec = sources.load({"faq": "faq", "rates": {"file": "rates.txt", "version": "Dec"},
                         "policy": {"version": "board pack 2026-11"}}, str(tmp_path))
    a = sources.fingerprint(spec)
    assert a["faq"]["files"] == 1 and a["rates"]["version"] == "Dec" and len(a["policy"]["sha256"]) == 64
    (tmp_path / "faq" / "b.md").write_text("two")          # a page added to the FAQ folder
    b = sources.fingerprint(spec)
    assert [c["name"] for c in sources.diff(a, b)] == ["faq"]
    assert sources.diff(a, sources.fingerprint(spec)) != [] and sources.diff(b, sources.fingerprint(spec)) == []
    # only hashes, sizes and labels are recorded, never the text
    assert "7.10" not in json.dumps(b) and "one" not in json.dumps(b)


@pytest.mark.parametrize("spec,msg", [
    ({"rates": "missing.txt"}, "file not found"),
    ({"bad name": "x"}, "not a usable source name"),
    ({"context": "x"}, "not a usable source name"),
    ({"rates": {}}, "give a file, a version label"),
    (["rates.txt"], "must map"),
])
def test_bad_source_specs(tmp_path, spec, msg):
    with pytest.raises(ConfigError, match=msg):
        sources.fingerprint(sources.load(spec, str(tmp_path)))


def test_report_shows_sources_and_escapes_labels(bank):
    old = _side("run1.jsonl")
    old["sources"]["rate_sheet"]["version"] = "<script>alert(1)</script>"
    res, _ = _run(bank, old, _side("run2_changed.jsonl", rates="rates_jan.txt"))
    page = report.to_html(res)
    assert "<script>alert" not in page and "&lt;script&gt;" in page
    assert "<h2" in page and ">Sources</h2>" in page
    txt = report.text_summary(res)
    assert "rate_sheet" in txt and "changed" in txt and "Cause: a source changed" in txt


def test_dry_run_lists_sources(bank):
    _run(bank, _side("run1.jsonl"), _side("run2.jsonl", rates="rates_jan.txt"))
    pl = engine.plan(config.load(str(bank / "parity.yml")))
    assert "Dec" in pl["sources"]["old"]["rate_sheet"] and "Jan" in pl["sources"]["new"]["rate_sheet"]
