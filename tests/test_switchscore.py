import json

import pytest

from answerhawk.switchscore import FAIL, MARGINAL, NONE, PASS, line, score
from answerhawk.cli import main
from answerhawk.config import ConfigError, load_questions


def Q(i, w=1.0, crit=False):
    return {"id": i, "weight": w, "critical": crit}


def R(i, s):
    return {"id": i, "status": s}


def test_all_same_passes():
    c = score([Q("a"), Q("b")], [R("a", "SAME"), R("b", "REWORDED")])
    assert c["score"] == 100 and c["result"] == PASS


def test_review_is_half_and_lands_marginal():
    qs = [Q(str(i)) for i in range(10)]
    rs = [R(str(i), "SAME") for i in range(8)] + [R("8", "REVIEW"), R("9", "REVIEW")]
    c = score(qs, rs)
    assert c["score"] == 90 and c["result"] == MARGINAL


def test_weights_count():
    c = score([Q("a", 9), Q("b", 1)], [R("a", "SAME"), R("b", "CHANGED")])
    assert c["score"] == 90


def test_critical_change_fails_even_with_high_score():
    qs = [Q(str(i)) for i in range(99)] + [Q("fd-rate", crit=True)]
    rs = [R(str(i), "SAME") for i in range(99)] + [R("fd-rate", "CHANGED")]
    c = score(qs, rs)
    assert c["score"] == 99 and c["result"] == FAIL and c["critical_failed"] == ["fd-rate"]
    assert "fd-rate" in line(c)


def test_errors_are_named_not_scored():
    c = score([Q("a"), Q("b")], [R("a", "SAME"), R("b", "ERROR")])
    assert c["score"] == 100 and c["not_scored"] == ["b"]
    assert score([Q("a")], [R("a", "BLOCKED")])["result"] == NONE


def test_csv_weight_and_critical(tmp_path):
    p = tmp_path / "q.csv"
    p.write_text("id,question,weight,critical\na,What is the FD rate?,5,yes\nb,Hours?,,\n")
    qs = load_questions(str(p))
    assert qs[0]["weight"] == 5 and qs[0]["critical"] and qs[1]["weight"] == 1 and not qs[1]["critical"]
    p.write_text("id,question,weight\na,x,lots\n")
    with pytest.raises(ConfigError):
        load_questions(str(p))


def test_demo_report_has_switch_score(tmp_path, capsys):
    main(["demo", "--dir", str(tmp_path / "d"), "--quiet"])
    out = capsys.readouterr().out
    res = json.load(open(tmp_path / "d" / "answerhawk-report" / "result.json"))
    assert res["switch_score"]["result"] in (PASS, MARGINAL, FAIL)
    assert "Switch score" in out
