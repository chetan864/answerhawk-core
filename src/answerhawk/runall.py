"""Run many parity checks in one go and write one summary page.

    answerhawk run-all checks/ --out reports/

Every .yml / .yaml file under the folders given is looked at; a file counts as a check file
when it has 'new:' and either 'questions:' or 'golden:' (a gateway.yml, a CI workflow or any
other YAML is skipped and listed as skipped). Each check gets its own report folder, and the
summary page links them. The exit code is the worst verdict: a setup error (4), then DRIFT (1),
INCOMPLETE (3), REVIEW (2), MATCH (0).
"""
from __future__ import annotations

import html
import json
import os
import re
import time

import yaml

from . import __version__, manifest
from .config import ConfigError, load
from .engine import EXIT, run
from .providers import ProviderError
from .report import _private_write, private_dir, redact, speed_line, write

WORST = ["SETUP ERROR", "DRIFT", "INCOMPLETE", "REVIEW", "MATCH"]
CODE = dict(EXIT, **{"SETUP ERROR": 4})
ICON = {"MATCH": "✅", "DRIFT": "❌", "REVIEW": "🟡", "INCOMPLETE": "⚠️", "SETUP ERROR": "⛔"}


def find(paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "answerhawk-report")
                out += [os.path.join(root, n) for n in sorted(names) if n.endswith((".yml", ".yaml"))]
        else:
            out.append(p)
    return out


def is_check_file(path: str) -> tuple[bool, str]:
    try:
        with open(path, encoding="utf-8") as f:
            raw = yaml.safe_load(f)
    except (OSError, yaml.YAMLError) as e:
        return False, f"not readable YAML ({str(e).splitlines()[0]})"
    if not isinstance(raw, dict):
        return False, "not a mapping"
    if "listen" in raw or "upstream" in raw:
        return False, "a gateway file"
    if not isinstance(raw.get("new"), dict) or not (raw.get("questions") or raw.get("golden")):
        return False, "no 'new:' and 'questions:' (not a parity check)"
    return True, ""


def _slug(path: str, used: set) -> str:
    base = re.sub(r"[^A-Za-z0-9_.-]+", "-", os.path.splitext(os.path.basename(path))[0]).strip("-") or "check"
    s, i = base, 2
    while s in used:
        s, i = f"{base}-{i}", i + 1
    used.add(s)
    return s


def run_all(paths: list[str], out_dir: str, overrides: dict | None = None, mask: bool = True,
            progress: bool = True, notify=None) -> dict:
    private_dir(out_dir)
    rows, skipped, used = [], [], set()
    for path in find(paths):
        ok, why = is_check_file(path)
        if not ok:
            skipped.append({"file": path, "why": why})
            continue
        slug = _slug(path, used)
        row = {"file": path, "folder": slug}
        try:
            cfg = load(path, overrides)
            if progress:
                print(f"▶ {path}")
            res = run(cfg, progress=progress)
            write(res, os.path.join(out_dir, slug), mask=mask)
            row.update(name=res["name"], verdict=res["verdict"], total=res["total"], ok=res["ok"],
                       counts=res["counts"], security_flags=res["security_flags"],
                       old=(res.get("old") or {}).get("model"), new=res["new"]["model"],
                       region=res["options"]["region"], speed=speed_line(res.get("speed")),
                       warnings=res.get("warnings") or [])
            if notify:
                notify(res)
        except (ConfigError, ProviderError) as e:
            row.update(name=os.path.basename(path), verdict="SETUP ERROR", error=str(e))
        rows.append(row)
    worst = min((r["verdict"] for r in rows), key=WORST.index) if rows else "SETUP ERROR"
    summary = {"tool": "AnswerHawk", "version": __version__, "report": "run-all",
               "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "verdict": worst, "exit_code": CODE[worst] if rows else 4,
               "checks": rows, "skipped": skipped}
    _private_write(os.path.join(out_dir, "summary.json"), json.dumps(summary, indent=2, ensure_ascii=False))
    _private_write(os.path.join(out_dir, "summary.html"), to_html(summary))
    summary["manifest_sha256"] = manifest.write(out_dir, __version__)
    return summary


def _e(x) -> str:
    return html.escape(str(x if x is not None else ""), quote=True)


def text(summary: dict) -> str:
    out = [f"AnswerHawk run-all: {len(summary['checks'])} check(s), {len(summary['skipped'])} file(s) skipped"]
    for r in summary["checks"]:
        if r["verdict"] == "SETUP ERROR":
            out.append(f"  ⛔ {r['file']}: {r['error']}")
        else:
            c = r["counts"]
            out.append(f"  {ICON[r['verdict']]} {r['verdict']:10} {r['name']}  {r['ok']}/{r['total']} same facts"
                       + (f", {c.get('CHANGED', 0)} changed" if c.get("CHANGED") else "")
                       + (f", {c.get('REVIEW', 0)} to review" if c.get("REVIEW") else ""))
    for s in summary["skipped"]:
        out.append(f"  · skipped {s['file']}: {s['why']}")
    out.append(f"Overall: {ICON.get(summary['verdict'], '')} {summary['verdict']}")
    return "\n".join(out)


def to_html(summary: dict) -> str:
    rows = ""
    for r in summary["checks"]:
        if r["verdict"] == "SETUP ERROR":
            rows += (f"<tr><td>⛔ Setup error</td><td>{_e(r['name'])}<br><span class='m'>{_e(r['file'])}</span></td>"
                     f"<td colspan='4'>{_e(r['error'])}</td></tr>")
            continue
        c = r["counts"]
        rows += (f"<tr><td>{ICON[r['verdict']]} {_e(r['verdict'])}</td>"
                 f"<td><a href='{_e(r['folder'])}/report.html'>{_e(r['name'])}</a><br><span class='m'>{_e(r['file'])}</span></td>"
                 f"<td>{_e(r['old'] or 'approved answers')} → {_e(r['new'])}<br><span class='m'>region {_e(r['region'])}</span></td>"
                 f"<td>{r['ok']} of {r['total']}</td><td>{c.get('CHANGED', 0)} changed, {c.get('REVIEW', 0)} to review, "
                 f"{c.get('APPROVED', 0)} approved, {c.get('ERROR', 0) + c.get('BLOCKED', 0)} errors"
                 f"{', ' + str(r['security_flags']) + ' security' if r['security_flags'] else ''}</td>"
                 f"<td>{_e(r['speed'])}{''.join('<br>🔓 ' + _e(w) for w in r['warnings'])}</td></tr>")
    skipped = "".join(f"<li>{_e(s['file'])}: {_e(s['why'])}</li>" for s in summary["skipped"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AnswerHawk run-all</title><style>
body{{font:14px/1.5 system-ui,sans-serif;margin:0;background:#f6f7fb;color:#1d2433}}main{{max-width:1100px;margin:auto;padding:24px}}
table{{border-collapse:collapse;width:100%;background:#fff}}td,th{{border:1px solid #dde1ea;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f0f2f7}}.m{{color:#5b6475;font-size:12px}}</style></head><body><main>
<h1>AnswerHawk: {len(summary['checks'])} parity checks</h1>
<p class="m">Generated {_e(summary['generated'])} by AnswerHawk {_e(summary['version'])}.
Overall: <b>{ICON.get(summary['verdict'], '')} {_e(summary['verdict'])}</b> (exit code {summary['exit_code']}).</p>
<table><tr><th>Verdict</th><th>Check</th><th>Models</th><th>Same facts</th><th>Differences</th><th>Speed and warnings</th></tr>{rows}</table>
{('<h2 style="font-size:16px">Skipped files</h2><ul>' + skipped + '</ul>') if skipped else ''}
<p class="m">Every file here is listed with its SHA-256 in manifest.json: <code>answerhawk verify &lt;folder&gt;</code>.</p>
</main></body></html>
"""
