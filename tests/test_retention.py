"""Retention and deletion: answerhawk purge (0.9)."""
import json
import os
import time

import yaml

from answerhawk import retention
from answerhawk.cli import main


def _report(tmp_path, out, days_old=0):
    """A real AnswerHawk report folder made by `answerhawk compare`, aged by days_old."""
    (tmp_path / "q.csv").write_text("id,question\nfd,What is the FD rate?\n")
    (tmp_path / "old.csv").write_text("id,answer\nfd,The FD rate is 6.8%.\n")
    (tmp_path / "new.csv").write_text("id,answer\nfd,The FD rate is 6.8%.\n")
    cfg = {"name": "t", "questions": "q.csv", "old": {"provider": "replay", "file": "old.csv"},
           "new": {"provider": "replay", "file": "new.csv"}}
    (tmp_path / "parity.yml").write_text(yaml.safe_dump(cfg))
    assert main(["compare", str(tmp_path / "parity.yml"), "--quiet", "--out", str(out)]) == 0
    t = time.time() - days_old * 86400
    for n in os.listdir(out):
        os.utime(out / n, (t, t))
    return out


def test_purge_lists_by_default_and_deletes_only_with_yes(tmp_path, capsys):
    reports = tmp_path / "reports"
    old = _report(tmp_path, reports / "2026-01-01", days_old=200)
    new = _report(tmp_path, reports / "2026-12-01", days_old=5)
    assert main(["purge", str(reports), "--older-than", "180"]) == 0
    out = capsys.readouterr().out
    assert "Would delete 1 report folder" in out and "2026-01-01" in out and "Nothing was deleted" in out
    assert (old / "result.json").exists()
    assert main(["purge", str(reports), "--older-than", "180", "--yes"]) == 0
    assert not old.exists() and (new / "result.json").exists() and (new / "manifest.json").exists()


def test_purge_keeps_files_it_did_not_write_and_the_root(tmp_path):
    reports = tmp_path / "reports"
    old = _report(tmp_path, reports / "a", days_old=400)
    (old / "my-notes.txt").write_text("keep me")
    (reports / "unrelated").mkdir()
    (reports / "unrelated" / "result.json").write_text(json.dumps({"tool": "SomethingElse"}))
    os.utime(reports / "unrelated" / "result.json", (0, 0))
    assert main(["purge", str(reports), "--older-than", "30", "--yes"]) == 0
    assert (old / "my-notes.txt").read_text() == "keep me" and not (old / "result.json").exists()
    assert (reports / "unrelated" / "result.json").exists() and reports.is_dir()


def test_purge_needs_a_period_and_reads_the_env_default(tmp_path, monkeypatch, capsys):
    reports = tmp_path / "reports"
    old = _report(tmp_path, reports / "a", days_old=100)
    assert main(["purge", str(reports)]) == 4
    assert "--older-than" in capsys.readouterr().out
    monkeypatch.setenv("ANSWERHAWK_RETENTION_DAYS", "90")
    assert main(["purge", str(reports), "--yes"]) == 0
    assert not old.exists()
    monkeypatch.setenv("ANSWERHAWK_RETENTION_DAYS", "soon")
    assert main(["purge", str(reports)]) == 4


def test_purge_never_follows_symlinks(tmp_path):
    outside = _report(tmp_path, tmp_path / "elsewhere" / "r", days_old=500)
    reports = tmp_path / "reports"
    reports.mkdir()
    try:
        os.symlink(outside.parent, reports / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        return
    assert main(["purge", str(reports), "--older-than", "1", "--yes"]) == 0
    assert (outside / "result.json").exists()


def test_purge_recognises_encrypted_report_copies(tmp_path):
    d = tmp_path / "reports" / "enc"
    d.mkdir(parents=True)
    head = retention.MAGIC + json.dumps({"label": "result.json", "key_id": "k"}).encode() + b"\n"
    (d / "result.json.enc").write_bytes(head + b"x" * 40)
    (d / "report.html.enc").write_bytes(retention.MAGIC + b'{"label": "report.html"}\n' + b"y")
    os.utime(d / "result.json.enc", (0, 0))
    os.utime(d / "report.html.enc", (0, 0))
    fake = tmp_path / "reports" / "fake"
    fake.mkdir()
    (fake / "result.json.enc").write_bytes(b"not ours")
    os.utime(fake / "result.json.enc", (0, 0))
    assert [os.path.basename(f.path) for f in retention.old(str(tmp_path / "reports"), 1)] == ["enc"]
