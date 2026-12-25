"""Outputs: screen summary, report.html (offline, no scripts, strict CSP) and result.json.

Model answers are untrusted text: everything is HTML-escaped and the page blocks scripts,
images and network loads, so an answer containing HTML or a tracking link cannot run or call
home when someone opens the report. Personal data is masked in report files by default.
"""
from __future__ import annotations

import copy
import html
import json
import os

from . import __version__, manifest, regions
from . import sources as sources_mod
from . import trail as trail_mod
from .compare import word_diff
from .engine import ORDER
from .guard import mask_pii

ICON = {"MATCH": "✅", "DRIFT": "❌", "REVIEW": "🟡", "INCOMPLETE": "⚠️"}
QICON = {"SAME": "✅", "REWORDED": "✅", "IMPROVED": "🟢", "REVIEW": "🟡", "CHANGED": "❌",
         "BLOCKED": "⛔", "ERROR": "⚠️", "APPROVED": "☑️"}
LABEL = {"SAME": "same", "REWORDED": "reworded, same facts", "IMPROVED": "improved",
         "APPROVED": "approved change",
         "REVIEW": "needs a human look", "CHANGED": "changed", "BLOCKED": "blocked (injection)",
         "ERROR": "error"}


def redact(res: dict) -> dict:
    """A copy of the result with personal data masked in questions, answers and snippets."""
    r = copy.deepcopy(res)
    for q in r["questions"]:
        q["question"] = mask_pii(q["question"])[0]
        for side in ("old", "new"):
            s = q.get(side) or {}
            if s.get("answer"):
                s["answer"] = mask_pii(s["answer"])[0]
            if s.get("answers"):
                s["answers"] = [mask_pii(a)[0] if a else a for a in s["answers"]]
        g = q.get("golden") or {}
        if g.get("approved_answer"):
            g["approved_answer"] = mask_pii(g["approved_answer"])[0]
        for x in g.get("reasons", []):
            x["text"] = mask_pii(x["text"])[0]
        for f in q.get("input_security", []) + (q.get("old") or {}).get("security", []) + \
                (q.get("new") or {}).get("security", []):
            f["snippet"] = mask_pii(f.get("snippet", ""))[0]
        for x in q.get("reasons", []):
            x["text"] = mask_pii(x["text"])[0]
        for src in (q.get("trail") or {}).get("source", []):
            for row in src.get("rows") or []:
                for k in ("was", "now"):
                    if row.get(k):
                        row[k] = mask_pii(row[k])[0]
                for c in row.get("cells") or []:
                    c["was"], c["now"] = mask_pii(c["was"])[0], mask_pii(c["now"])[0]
    r["redacted"] = True
    return r


def _short(t, n=90):
    t = " ".join((t or "").split())
    return t if len(t) <= n else t[: n - 1] + "…"


def text_summary(res: dict, show_all: bool = False) -> str:
    out = [f"AnswerHawk {res['version']}  ·  {res['name']}"]
    if res.get("old"):
        out.append(f"  old  {res['old']['model']}{'' if res['old']['local'] else '  (remote)'}")
    out.append(f"  new  {res['new']['model']}{'' if res['new']['local'] else '  (remote)'}")
    g = res.get("golden")
    if g:
        signed = g["states"].get("approved", 0)
        out.append(f"  golden  {g['name']} ({g['entries']} entries, {signed} signed off)")
    for line in source_lines(res):
        out.append("  " + line)
    out.append("")
    c = res["counts"]
    parts = [f"{QICON[s]} {c[s]} {LABEL[s]}" for s in reversed(ORDER) if c.get(s)]
    out.append(f"Questions: {res['total']}   " + "   ".join(parts))
    if res["security_flags"]:
        out.append(f"🛡  Security flags on {res['security_flags']} question(s): see report")
    nz = res.get("noise")
    if nz:
        who = "old varied on {}, new on {}".format(nz["old_varies"], nz["new_varies"]) if res.get("old") \
            else "new varied on {}".format(nz["new_varies"])
        out.append(f"🔁 Noise baseline: each question asked {nz['repeat']} times per model; {who} question(s)")
    from .switchscore import line as switch_line
    cl = switch_line(res.get("switch_score"))
    if cl:
        out.append(cl)
    sl = speed_line(res.get("speed"))
    if sl:
        out.append("⏱  " + sl)
    for w in res.get("warnings") or []:
        out.append("🔓 " + w)
    region = (res.get("options") or {}).get("region", "IN")
    chosen = (res.get("region") or {}).get("chosen", "set")
    if region != "IN" or chosen != "set":
        how = f" (chosen automatically: {chosen[6:]})" if chosen.startswith("auto: ") else ""
        out.append(f"🌐 Figures read for region {region}{how}")
    out.append("")
    for q in sorted(res["questions"], key=lambda q: ORDER.index(q["status"])):
        if q["status"] in ("SAME", "REWORDED", "APPROVED") and not show_all:
            continue
        out.append(f"{QICON[q['status']]} {q['id']}  {q['status']}  {_short(q['question'], 70)}")
        for r in q["reasons"]:
            if r["severity"] in ("hard", "soft", "better") or q["status"] in ("BLOCKED", "ERROR") \
                    or r["kind"] == "cause":
                out.append(f"      • {r['text']}")
        if q.get("trail") and q["status"] not in ("SAME", "REWORDED"):
            for line in trail_mod.text_lines(q["trail"]):
                out.append(f"      ↳ {line}")
        if q["status"] in ("CHANGED", "REVIEW") and (q.get("new") or {}).get("answer") is not None:
            if (q.get("old") or {}).get("answer") is not None:
                out.append(f"      old: {_short(q['old']['answer'])}")
            if (q.get("golden") or {}).get("approved_answer"):
                out.append(f"      approved: {_short(q['golden']['approved_answer'])}")
            out.append(f"      new: {_short(q['new']['answer'])}")
    out.append("")
    out.append(f"Verdict: {ICON[res['verdict']]} {res['verdict']}  {res['verdict_text']}")
    return "\n".join(out)


CSS = """
body{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;color:#1d2433;background:#f6f7fb}
main{max-width:1100px;margin:0 auto;padding:24px}
h1{margin:0 0 4px;font-size:24px} .muted{color:#5b6475;font-size:13px}
.verdict{padding:16px 20px;border-radius:10px;margin:16px 0;font-size:17px;font-weight:600}
.MATCH{background:#e7f7ec;border:1px solid #9bd3ac}.DRIFT{background:#fdeaea;border:1px solid #efa3a3}
.REVIEW{background:#fff6dc;border:1px solid #e9cf7c}.INCOMPLETE{background:#fff0e0;border:1px solid #f0b980}
.chips span{display:inline-block;background:#fff;border:1px solid #dde1ea;border-radius:20px;padding:3px 12px;margin:3px 6px 3px 0;font-size:13px}
.q{background:#fff;border:1px solid #dde1ea;border-radius:10px;margin:14px 0;padding:14px 18px}
.q h3{margin:0 0 6px;font-size:15px}.tag{font-size:12px;border-radius:6px;padding:2px 8px;margin-left:6px;font-weight:600}
.t-CHANGED{background:#fdeaea;color:#a12727}.t-REVIEW{background:#fff6dc;color:#8a6500}.t-IMPROVED{background:#e3f6ff;color:#0b5f8a}
.t-SAME,.t-REWORDED{background:#e7f7ec;color:#1f7a3d}.t-BLOCKED,.t-ERROR{background:#fff0e0;color:#9a4a00}
ul.r{margin:6px 0 10px 18px;padding:0}.r li{margin:2px 0}.hard{color:#a12727}.soft{color:#8a6500}.better{color:#0b5f8a}.note{color:#5b6475}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:12px}.ans{background:#f8f9fc;border:1px solid #e6e9f0;border-radius:8px;padding:10px;white-space:pre-wrap;word-break:break-word;font-size:14px}
.diff{background:#f8f9fc;border:1px solid #e6e9f0;border-radius:8px;padding:10px;font-size:14px;word-break:break-word}
del{background:#fbd5d5;text-decoration:line-through}ins{background:#cdeed6;text-decoration:none}
.sec{background:#fff7f7;border-left:3px solid #d55;padding:6px 10px;margin:6px 0;font-size:13px}
.trail{display:grid;grid-template-columns:1fr 24px 0.8fr 24px 1fr;gap:6px;align-items:stretch;margin:10px 0}
.stage{background:#f8f9fc;border:1px solid #e6e9f0;border-radius:8px;padding:10px;font-size:13px;min-width:0;overflow-x:auto}
.stage h4{margin:0 0 6px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#3956b6}
.arrow{align-self:center;text-align:center;color:#8a93a6;font-size:18px}
.stage table{border-collapse:collapse;width:100%;font-size:12px;background:#fff}.stage td,.stage th{border:1px solid #e1e5ee;padding:3px 5px;text-align:left;vertical-align:top}
.stage th{background:#eef1f8;font-weight:600}.cellch{background:#fff3c4;font-weight:600}.rowold td{color:#8a2b2b}.rowold td:first-child,.rownew td:first-child{color:#5b6475;white-space:nowrap}
.uses{display:inline-block;background:#e3f6ff;color:#0b5f8a;border-radius:6px;padding:1px 6px;margin:3px 3px 0 0;font-size:12px}
@media(max-width:900px){.trail{grid-template-columns:1fr}.arrow{transform:rotate(90deg)}}
details summary{cursor:pointer;color:#3956b6;font-size:13px;margin-top:6px}
@media(max-width:700px){.cols{grid-template-columns:1fr}main{padding:12px}}
"""


def source_lines(res: dict) -> list[str]:
    """'📄 rate_sheet: Rates Dec 2026 (0774a850) → Rates Jan 2027 (b5793c61), changed'."""
    src = res.get("sources")
    if not src:
        return []
    old, new = src.get("old"), src.get("new")
    lines = []
    for n in sorted(set(old or {}) | set(new or {})):
        a, b = (old or {}).get(n), (new or {}).get(n)
        if res.get("old"):
            if old is None:
                lines.append(f"📄 {n}: old side not recorded, new {sources_mod.short(b)}")
            elif (a or {}).get("sha256") == (b or {}).get("sha256"):
                lines.append(f"📄 {n}: {sources_mod.short(b)}, same on both sides")
            else:
                lines.append(f"📄 {n}: {sources_mod.short(a)} → {sources_mod.short(b)}, changed")
        else:
            lines.append(f"📄 {n}: {sources_mod.short(b)}")
    if new is None and old is None:
        lines.append("📄 Sources: per question, from the recorded runs")
    if src.get("sentence"):
        lines.append("📄 " + src["sentence"])
    return lines


def _sources_html(res: dict) -> str:
    src = res.get("sources")
    if not src:
        return ""
    old, new = src.get("old") or {}, src.get("new") or {}
    two = bool(res.get("old"))
    rows = ""
    for n in sorted(set(old) | set(new)):
        a, b = old.get(n), new.get(n)
        same = (a or {}).get("sha256") == (b or {}).get("sha256")
        cells = (f"<td>{_e(sources_mod.short(a))}</td>" if two else "") + f"<td>{_e(sources_mod.short(b))}</td>"
        state = ("same" if same else "<b>changed</b>") if two else ""
        rows += f"<tr><td>{_e(n)}</td>{cells}" + (f"<td>{state}</td>" if two else "") + "</tr>"
    head = "<tr><th>Source</th>" + ("<th>old side</th><th>new side</th><th></th>" if two else "<th>version</th>") + "</tr>"
    sent = f"<p>{_e(src.get('sentence'))}</p>" if src.get("sentence") else ""
    return (f'<h2 style="font-size:17px;margin-top:20px">Sources</h2>{sent}'
            '<table style="border-collapse:collapse;background:#fff" border="1" cellpadding="6">'
            f"{head}{rows}</table>"
            '<p class="muted">Each answer is tied to the version (SHA-256) of the documents it was based on, '
            "so a changed answer can be traced to a model change or a source change. Only hashes, "
            "labels and short excerpts of changed rows are kept, never whole documents.</p>")


def _e(x):
    return html.escape(str(x if x is not None else ""), quote=True)


def _repeats_html(q):
    rows = []
    for side in ("old", "new"):
        ans = (q.get(side) or {}).get("answers")
        if ans and len(ans) > 1:
            rows.append(f'<div class="muted" style="margin-top:8px">{side} model, every ask</div>'
                        + "".join(f'<div class="ans" style="margin:4px 0">{i}. {_e(a)}</div>'
                                  for i, a in enumerate(ans, 1)))
    return "".join(rows)


def _row_html(r):
    where = _e(r["file"]) + (f' line {r["line_new"] or r["line_old"]}' if (r.get("line_new") or r.get("line_old")) else "")
    uses = "".join(f'<span class="uses">old answer used {_e(f)}</span>' for f in r.get("old_answer_used") or []) + \
        "".join(f'<span class="uses">new answer uses {_e(f)}</span>' for f in r.get("new_answer_uses") or [])
    if r.get("cells"):
        head = "".join(f"<th>{_e(c['column'])}</th>" for c in r["cells"])
        def cells(k):
            return "".join(f'<td class="{"cellch" if c["changed"] else ""}">{_e(c[k])}</td>' for c in r["cells"])
        body = (f'<table><tr><th></th>{head}</tr><tr class="rowold"><td>old</td>{cells("was")}</tr>'
                f'<tr class="rownew"><td>new</td>{cells("now")}</tr></table>')
    elif r["kind"] == "changed":
        body = f'<div><del>{_e(r["was"])}</del></div><div><ins>{_e(r["now"])}</ins></div>'
    elif r["kind"] in ("added", "removed"):
        tag = "ins" if r["kind"] == "added" else "del"
        body = f'<div><{tag}>{_e(r["now"] if r["kind"] == "added" else r["was"])}</{tag}></div>'
    else:
        body = f"<div>{_e(r['kind'])}</div>"
    return f'<div style="margin:6px 0"><div class="muted">{where} · {_e(r["kind"])}</div>{body}{uses}</div>'


def _trail_html(t):
    src = []
    for s in t["source"]:
        state = "<b>changed</b>" if s["changed"] else "same"
        ver = (f'{_e(s["was"])} → {_e(s["now"])}' if s["changed"] and s.get("was") else _e(s.get("now") or s.get("was")))
        rows = "".join(_row_html(r) for r in s.get("rows") or [])
        more = ""
        if s.get("rows_changed") and s["rows_changed"] > len(s.get("rows") or []):
            more = f'<div class="muted">{s["rows_changed"]} rows changed in all; showing {len(s["rows"])}.</div>'
        note = f'<div class="muted">{_e(s["note"])}</div>' if s.get("note") else ""
        src.append(f'<div style="margin-bottom:8px"><b>{_e(s["name"])}</b> · {state}<div class="muted">{ver}</div>'
                   f"{rows}{more}{note}</div>")
    tr = t["transformation"]
    o, n = tr.get("old") or {}, tr.get("new") or {}
    if tr["same"] is True:
        model = f'<b>{_e(n.get("model"))}</b><div class="muted">same model on both sides</div>'
    elif tr["same"] is False:
        model = (f'<div class="muted">old</div><b>{_e(o.get("model"))}</b><div class="muted">new</div>'
                 f'<b>{_e(n.get("model"))}</b><div class="hard">model changed</div>')
    else:
        model = f'<b>{_e(n.get("model"))}</b><div class="muted">model identity not recorded on one side</div>'
    model += ('<p class="muted" style="margin:8px 0 0">The model reads the question and these sources, '
              "then writes the answer. Same instructions on both sides.</p>")
    rows = "".join(
        f'<tr><td>{_e(f["field"])}</td><td>{_e(f["old"])}</td><td class="{"cellch" if f["same"] is False else ""}">'
        f'{_e(f["new"])}</td><td>{"same" if f["same"] else ("<b>changed</b>" if f["same"] is False else "")}</td></tr>'
        for f in t["target"])
    target = (f"<table><tr><th>checked field</th><th>old</th><th>new</th><th></th></tr>{rows}</table>"
              f'<div class="muted" style="margin-top:6px">{_e(sources_mod.CAUSE_LABEL.get(t.get("cause"), ""))}</div>')
    return ('<div class="muted" style="margin-top:8px">Source to answer trail</div><div class="trail">'
            f'<div class="stage"><h4>1 · Source</h4>{"".join(src)}</div><div class="arrow">→</div>'
            f'<div class="stage"><h4>2 · Transformation</h4>{model}</div><div class="arrow">→</div>'
            f'<div class="stage"><h4>3 · Target</h4>{target}</div></div>')


def _q_html(q):
    st = q["status"]
    h = [f'<div class="q" id="{_e(q["id"])}"><h3>{QICON[st]} {_e(q["id"])} '
         f'<span class="tag t-{st}">{_e(LABEL[st])}</span>'
         + (f' <span class="muted">{_e(q["category"])}</span>' if q.get("category") else "")
         + f'</h3><div>{_e(q["question"])}</div>']
    if q.get("similarity") is not None:
        h.append(f'<div class="muted">wording similarity {q["similarity"]:.2f}</div>')
    if q.get("reasons"):
        h.append('<ul class="r">' + "".join(
            f'<li class="{_e(r["severity"])}">{"📄 " if r["kind"] in ("cause", "source") else ""}{_e(r["text"])}</li>'
            for r in q["reasons"]) + "</ul>")
    if q.get("trail"):
        h.append(_trail_html(q["trail"]))
    sec = [("question", f) for f in q.get("input_security", [])]
    for side in ("old", "new"):
        sec += [(f"{side} answer", f) for f in (q.get(side) or {}).get("security", [])]
    for where, f in sec:
        h.append(f'<div class="sec">🛡 <b>{_e(where)}</b>: {_e(f["title"])}'
                 + (f' — <code>{_e(f.get("snippet"))}</code>' if f.get("snippet") else "") + "</div>")
    nz = q.get("noise")
    if nz:
        for side in [x for x in ("old", "new") if x in nz]:
            c = nz[side]
            what = ", ".join(c["varies"]) if c["varies"] else "no fact varied"
            h.append(f'<div class="muted">🔁 {side} model over {c["asks"]} asks: {_e(what)}; '
                     f'lowest self-similarity {c["self_similarity"]:.2f}</div>')
    ap = q.get("approval")
    if ap:
        h.append(f'<div class="muted">☑️ Approved change ({_e(ap["was"])}): {_e(ap["why"])} · ticket '
                 f'{_e(ap["ticket"])} · by {_e(ap["by"])} · until {_e(ap["expires"])}</div>')
    g = q.get("golden")
    if g:
        who = (f'signed off by {_e(g["approved_by"])} at {_e(g["approved_at"])}' if g["state"] == "approved"
               else _e(g["state"]))
        h.append(f'<div class="muted">Approved answer: <span class="tag t-{_e(g["status"])}">'
                 f'{_e(LABEL.get(g["status"], g["status"]))}</span> · {who}</div>')
    o, n = (q.get("old") or {}).get("answer"), (q.get("new") or {}).get("answer")
    if o is None and g and g.get("approved_answer"):
        o = g["approved_answer"]
    left = "old" if (q.get("old") or {}).get("answer") is not None else "approved answer"
    if o is not None and n is not None:
        diff = "".join(
            f"<{'del' if op == '-' else 'ins'}>{_e(t)}</{'del' if op == '-' else 'ins'}> " if op != "="
            else _e(t) + " " for op, t in word_diff(o, n))
        open_ = " open" if st in ("CHANGED", "REVIEW", "IMPROVED", "APPROVED") else ""
        h.append(f'<details{open_}><summary>Answers</summary>'
                 f'<div class="cols"><div><div class="muted">{left}</div><div class="ans">{_e(o)}</div></div>'
                 f'<div><div class="muted">new</div><div class="ans">{_e(n)}</div></div></div>'
                 f'<div class="muted" style="margin-top:8px">word changes</div><div class="diff">{diff}</div>'
                 + _repeats_html(q) + "</details>")
    h.append("</div>")
    return "".join(h)


def speed_line(sp: dict | None) -> str:
    """'Speed: old 1.20 s, new 0.80 s per answer (median), 33% faster.'"""
    if not sp or not sp.get("new"):
        return ""
    o, n = sp.get("old"), sp["new"]
    if n["slowest"] < 0.01 and (not o or o["slowest"] < 0.01):
        return "Speed: answers came back instantly (replayed or demo models), so there is nothing to compare."
    if not o:
        return f"Speed: new model {n['median']:.2f} s per answer (median), slowest {n['slowest']:.2f} s."
    txt = f"Speed: old {o['median']:.2f} s, new {n['median']:.2f} s per answer (median)"
    ch = sp.get("change_pct")
    if ch is None:
        return txt + "."
    if abs(ch) < 5:
        return txt + ", about the same."
    return txt + f", {abs(ch):.0f}% {'slower' if ch > 0 else 'faster'}."


def _speed_html(sp: dict | None) -> str:
    if not sp or not sp.get("new"):
        return ""
    rows = "".join(
        f"<tr><td>{side}</td><td>{s['median']:.2f}</td><td>{s['mean']:.2f}</td><td>{s['p90']:.2f}</td>"
        f"<td>{s['slowest']:.2f}</td><td>{s['answers']}</td></tr>"
        for side, s in (("old", sp.get("old")), ("new", sp.get("new"))) if s)
    return (f'<h2 style="font-size:17px;margin-top:20px">Speed</h2><p>{_e(speed_line(sp))}</p>'
            '<table style="border-collapse:collapse;background:#fff" border="1" cellpadding="6">'
            "<tr><th>Model</th><th>Median s</th><th>Mean s</th><th>90% within s</th><th>Slowest s</th>"
            f"<th>Answers timed</th></tr>{rows}</table>"
            '<p class="muted">Seconds from sending a question to the full answer, measured on this machine. '
            "Replayed and demo models answer instantly, so time only live models.</p>")


def _region_line(opts: dict, info: dict | None = None) -> str:
    try:
        reg = regions.get(opts.get("region") or "IN")
    except regions.RegionError:
        return ""
    info = info or {}
    chosen = str(info.get("chosen") or "set")
    how = f" Chosen automatically from {_e(chosen[6:])}." if chosen.startswith("auto: ") else ""
    line = f"Figures read for region {_e(reg.code)} ({_e(reg.name)}).{how}"
    if info.get("leak_check"):
        line += " Answers are checked for leaked " + _e(", ".join(info["leak_check"])) + "."
    return line


def to_html(res: dict) -> str:
    c = res["counts"]
    chips = "".join(f"<span>{QICON[s]} {c[s]} {_e(LABEL[s])}</span>" for s in reversed(ORDER) if c.get(s))
    qs = sorted(res["questions"], key=lambda q: ORDER.index(q["status"]))
    opts = res["options"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AnswerHawk · {_e(res['name'])}</title><style>{CSS}</style></head>
<body><main>
<h1>AnswerHawk · {_e(res['name'])}</h1>
<div class="muted">{('old <b>' + _e(res['old']['model']) + '</b> → ') if res.get('old') else 'approved answers → '}new <b>{_e(res['new']['model'])}</b>
 · {res['total']} questions · {_e(res['finished'])} · AnswerHawk {_e(res['version'])}</div>
<div class="verdict {res['verdict']}">{ICON[res['verdict']]} {res['verdict']}: {_e(res['verdict_text'])}</div>
<div class="chips">{chips}{f'<span>🛡 {res["security_flags"]} with security flags</span>' if res['security_flags'] else ''}</div>
{''.join(f'<div class="sec">🔓 {_e(w)}</div>' for w in res.get("warnings") or [])}
<p class="muted">Checks: figures, refusals, required and forbidden facts, prompt-injection signs, wording
(similarity threshold {opts['similarity']}). Injection policy: {_e(opts['injection'])}.
{_region_line(opts, res.get("region"))}
{'Personal data masked in this report.' if res.get('redacted') else ''}
{'AI judge: ' + _e(res['judge']) + '.' if res.get('judge') else 'No AI judge used.'}
{('Each question asked ' + str(res['noise']['repeat']) + ' times per model to measure its own variation.') if res.get('noise') else ''}
{('Approved changes used: ' + str(res['approvals']['used']) + ' (from ' + _e(res['approvals']['file']) + ').') if res.get('approvals') else ''}
{('Golden answer set: ' + _e(res['golden']['name']) + ', ' + str(res['golden']['states'].get('approved', 0)) + ' of ' + str(res['golden']['entries']) + ' entries signed off.') if res.get('golden') else ''}</p>
{_sources_html(res)}
{_speed_html(res.get("speed"))}
{''.join(_q_html(q) for q in qs)}
<p class="muted">Files in this folder are listed with their SHA-256 in manifest.json. Check them with
<code>answerhawk verify &lt;folder&gt;</code>.</p>
</main></body></html>
"""


def private_dir(path: str):
    os.makedirs(path, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def private_write(path: str, text: str):
    """Write text to a file only its owner can read (mode 600)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


_private_write = private_write      # old private name, kept so older AnswerHawk Pro keeps working


def write(res: dict, out_dir: str, mask: bool = True) -> tuple[str, str]:
    private_dir(out_dir)
    data = redact(res) if mask else res
    hp, jp = os.path.join(out_dir, "report.html"), os.path.join(out_dir, "result.json")
    private_write(hp, to_html(data))
    private_write(jp, json.dumps(data, indent=2, ensure_ascii=False))
    manifest.write(out_dir, __version__)
    return hp, jp


# The public API of this module (see answerhawk.api). Anything else may change in any release.
__all__ = [
    "ICON", "QICON", "LABEL", "redact", "text_summary", "CSS", "source_lines", "speed_line",
    "to_html", "private_dir", "private_write", "write",
]
