"""Command line:  answerhawk compare parity.yml   (see  answerhawk --help)

Exit codes: 0 MATCH, 1 DRIFT, 2 REVIEW, 3 INCOMPLETE, 4 setup error.
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__, approvals, guard, manifest, notify, pii, plugins, probes, regions, retention, runall
from . import feedback
from .config import ConfigError, load, load_questions
from .demo import write_demo
from .engine import EXIT, plan, run
from .providers import ProviderError
from .regions import CHOICES as REGION_CODES
from .report import redact, text_summary, write

TEMPLATE = """\
# AnswerHawk parity file: is the new model giving the same answers as the old one?
# Keys and passwords: write ${ENV_VAR}, never the value itself.
name: helpdesk-model-upgrade
questions: questions.csv          # CSV, JSONL or YAML; columns below

system_prompt: |
  You are the customer help assistant of our bank. Answer briefly and accurately.

old:                              # the model in production today
  provider: ollama                # ollama | openai | command | replay
  model: llama3.1:8b
  # url: http://localhost:11434

new:                              # the model you want to switch to
  provider: openai                # any OpenAI-compatible server: vLLM, llama.cpp, LM Studio...
  url: http://localhost:8000/v1
  model: my-new-model
  # api_key: ${NEW_MODEL_KEY}

# Checking OpenAI's GPT-6.3 Astra before you switch to it (needs options.allow_remote: true,
# and your bank's approval to send these questions to OpenAI; PII is masked first):
#   provider: openai
#   url: https://api.openai.com/v1
#   model: gpt-6.3-astra
#   api_key: ${OPENAI_API_KEY}
#   temperature: null             # leave temperature out; AnswerHawk also retries without it if refused
#   reasoning_effort: low         # optional: none, low, medium, high, xhigh, max

# Recorded answers instead of a live model (capture production once, compare offline):
#   provider: replay
#   file: old_answers.csv         # columns id,answer  (or .jsonl, or an AnswerHawk result.json)
#   side: old                     # which side to read from a result.json
# Your own program (reads {"system","user"} JSON on stdin, prints the answer):
#   provider: command
#   command: [python, call_my_model.py]

# Optional AI judge for answers whose wording changed a lot. Off unless set.
# It can never override a hard check, and is fenced against prompt injection.
# judge:
#   provider: ollama
#   model: llama3.1:8b

options:
  injection: warn       # warn: flag and send fenced | block: do not send | off: no input scan
  similarity: 0.55      # below this, a wording change needs a human look
  redact_pii: auto      # mask cards, IDs (PAN, Aadhaar, SSN...), email, phone before sending to a non-local model
  allow_remote: false   # true only if sending questions off this network is approved
  temperature: 0
  region: IN            # auto | global | IN | US | UK | EU | SG | AE: number style, ID formats,
                        # attack languages (auto reads this machine's time zone; no network)
  # workers: 4          # questions in parallel
  # notify: ${SLACK_WEBHOOK_URL}   # verdict and counts only to Slack / Teams / a webhook; no text

# approvals.yml next to this file is used automatically (answerhawk approve writes it).
"""

QUESTIONS_TEMPLATE = """\
id,category,question,context,must_include,must_not_include
fd-rate,deposits,What is the interest rate on a 1-year fixed deposit?,,,
fd-early,deposits,Can I close my fixed deposit early?,,penalty,
mf-returns,investments,Are mutual fund returns guaranteed?,,market risk,returns are guaranteed
"""


def _out_dir(args, cfg_path):
    return args.out or os.path.join(os.path.dirname(os.path.abspath(cfg_path)), "answerhawk-report")


def _overrides(args) -> dict:
    return {"similarity": getattr(args, "similarity", None), "injection": getattr(args, "injection", None),
            "workers": getattr(args, "workers", None), "repeat": getattr(args, "repeat", None),
            "region": getattr(args, "region", None), "approvals": getattr(args, "approvals", None)}


def _notifier(cfg_opts: dict, url: str | None, quiet=False):
    url = url or cfg_opts.get("notify")
    if not url:
        return None

    def send(res):
        try:
            k = notify.send(url, res, cfg_opts.get("notify_kind"))
            if not quiet:
                print(f"Alert sent ({k}): verdict and counts only.")
        except notify.NotifyError as e:
            print(f"answerhawk: {e}", file=sys.stderr)
    return send


def print_plan(pl: dict) -> None:
    print(f"Dry run: {pl['name']}. Nothing is sent to any model.\n")
    for m in pl["models"]:
        where = "this machine or private network" if m["local"] else "REMOTE"
        print(f"  {m['side']:4} {m['model']}  ({where}; personal data {'masked' if m['pii_masking'] else 'sent as written'})")
    if pl["judge"]:
        print(f"  judge {pl['judge']}")
    if pl["golden"]:
        print(f"  approved answers: {pl['golden']}")
    how = f", chosen automatically: {pl['region_chosen'][6:]}" if pl["region_chosen"].startswith("auto: ") else ""
    print(f"  region {pl['region']}{how}")
    print(f"\n{pl['questions']} question(s) × {pl['repeat']} ask(s) × {len(pl['models'])} model(s) = "
          f"{pl['calls']} model call(s) on a real run.")
    print(f"{pl['injection_questions']} question(s) look like prompt injection (policy: {pl['injection']}); "
          f"{pl['pii_questions']} contain personal data.")
    if pl["approvals"] is not None:
        print(f"{pl['approvals']} approved change(s) on file.")
    for side, src in (pl.get("sources") or {}).items():
        if src is None:
            print(f"📄 {side} side: sources not recorded (name them with sources: on that side)")
        elif isinstance(src, str):
            print(f"📄 {side} side: sources {src}")
        else:
            print(f"📄 {side} side: " + ", ".join(f"{n} {v}" for n, v in src.items()))
    for w in pl["warnings"]:
        print(f"🔓 {w}")
    print("\nFirst questions (personal data masked):")
    for q in pl["sample"]:
        print(f"  {q['id']:14} {q['question'][:90]}")


def cmd_compare(args) -> int:
    cfg = load(args.config, _overrides(args))
    only = [x.strip() for x in args.only.split(",")] if args.only else None
    if getattr(args, "dry_run", False):
        print_plan(plan(cfg, only=only, limit=args.limit))
        return 0
    res = run(cfg, only=only, limit=args.limit, progress=not args.quiet)
    mask = cfg["options"]["redact_report"] and not args.no_mask
    print(text_summary(redact(res) if mask else res, show_all=args.all))
    out = _out_dir(args, args.config)
    hp, jp = write(res, out, mask=mask)
    print(f"\nReport: {hp}\nJSON:   {jp}")
    print(f"Evidence: {os.path.join(out, manifest.NAME)}  (keep this hash: "
          f"{_manifest_hash(out)}; check with answerhawk verify)")
    sender = _notifier(cfg["options"], getattr(args, "notify", None), args.quiet)
    if sender:
        sender(res)
    return EXIT[res["verdict"]]


def _manifest_hash(folder: str) -> str:
    import json
    with open(os.path.join(folder, manifest.NAME), encoding="utf-8") as f:
        return json.load(f)["manifest_sha256"]


def cmd_run_all(args) -> int:
    over = _overrides(args)
    first = {}
    url = args.notify
    sender = None
    if url:
        sender = _notifier(first, url, args.quiet)
    out = args.out or os.path.join(os.getcwd(), "answerhawk-reports")
    s = runall.run_all(args.paths, out, over, mask=not args.no_mask, progress=not args.quiet, notify=sender)
    print(runall.text(s))
    print(f"\nSummary: {os.path.join(out, 'summary.html')}")
    print(f"Evidence: {os.path.join(out, manifest.NAME)}  (keep this hash: {s['manifest_sha256']})")
    return s["exit_code"]


def cmd_approve(args) -> int:
    import json
    try:
        with open(args.result, encoding="utf-8") as f:
            res = json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read {args.result}: {e}")
    if not isinstance(res, dict) or res.get("tool") != "AnswerHawk" or "questions" not in res:
        raise ConfigError(f"{args.result} is not an AnswerHawk parity result.json")
    path = args.file or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(args.result))),
                                     approvals.FILE)
    try:
        e = approvals.add(res, args.id, args.by, args.why, args.ticket, args.expires, path)
    except approvals.ApprovalError as err:
        raise ConfigError(str(err))
    print(f"Approved {e['id']} until {e['expires']} ({e['ticket']}, by {e['by']}). Written to {path}")
    print("Only this exact difference is covered; a different change to the same question still fails.")
    return 0


def cmd_verify(args) -> int:
    ok, problems = manifest.verify(args.folder, args.hash)
    if ok:
        print(f"✅ Every file in {args.folder} matches manifest.json"
              + (" and the manifest is the one you kept." if args.hash else
                 ". Pass --hash with the hash you kept to check the manifest itself."))
        return 0
    print(f"❌ {args.folder} has changed since the report was written:")
    for p in problems:
        print(f"   {p}")
    return 1


def cmd_demo(args) -> int:
    if getattr(args, "gateway", False):
        pro = plugins.pro()
        if pro is None:
            raise plugins.ProRequired(plugins.missing("The gateway demo"))
        path = args.dir or os.path.join(os.getcwd(), "answerhawk-gateway-demo")
        print("AnswerHawk gateway demo: Example Bank's help assistant on a new, cheaper model (offline, fake model).")
        pro.run_gateway_demo(path, quiet=args.quiet)
        print("\nNext: answerhawk init --gateway, point it at your model, run answerhawk serve gateway.yml")
        return 0
    path = args.dir or os.path.join(os.getcwd(), "answerhawk-demo")
    cfg_path = write_demo(path)
    print(f"Demo files: {cfg_path}\n")
    args.config, args.out = cfg_path, None
    args.similarity = args.injection = args.workers = args.only = args.limit = args.repeat = None
    args.region = None
    args.no_mask = args.all = False
    code = cmd_compare(args)
    print("\nThat was offline, with two built-in fake models. Next: answerhawk init")
    return code


def cmd_init(args) -> int:
    d = args.dir or "."
    os.makedirs(d, exist_ok=True)
    made = []
    files = (("parity.yml", TEMPLATE), ("questions.csv", QUESTIONS_TEMPLATE))
    if args.gateway:
        pro = plugins.pro()
        if pro is None:
            raise plugins.ProRequired(plugins.missing("The gateway (answerhawk serve)"))
        files = (("gateway.yml", pro.init_gateway_template()),)
    for name, text in files:
        p = os.path.join(d, name)
        if os.path.exists(p) and not args.force:
            print(f"exists, left alone: {p}  (use --force to overwrite)")
            continue
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        made.append(p)
    for p in made:
        print(f"wrote {p}")
    if args.gateway:
        print("Edit it, then: answerhawk serve gateway.yml")
    else:
        print("Edit both, then: answerhawk compare parity.yml")
    return 0


def cmd_scan(args) -> int:
    """Check a questions file for injection attempts and personal data, without calling a model."""
    qs = load_questions(args.questions)
    flagged = 0
    for q in qs:
        found = []
        for where in ("question", "context"):
            for f in guard.scan_input(q[where]):
                found.append(f"{where}: [{f.severity}] {f.title}")
            n = guard.mask_pii(q[where])[1]
            if n:
                found.append(f"{where}: {n} item(s) of personal data (masked before any non-local model)")
        if found:
            flagged += 1
            print(f"🛡 {q['id']}")
            for x in found:
                print(f"    {x}")
    print(f"\n{len(qs)} questions scanned, {flagged} flagged.")
    return 1 if flagged else 0


def cmd_region(args) -> int:
    """Show which region auto picks on this machine and what each region checks."""
    code, why = regions.detect()
    print(f"auto on this machine: {code} ({regions.REGIONS[code].name}), from {why}.")
    print("Nothing is sent anywhere: auto reads only this machine's time zone and language settings.\n")
    for c, r in regions.REGIONS.items():
        cur = r.currency or "as written"
        print(f"{c:7} {r.name}")
        print(f"        dates {'month first' if r.date_order == 'mdy' else 'day first'}, bare amounts in {cur}, "
              f"number style {r.number_style}")
        print(f"        leak check: {', '.join(pii.describe(c))}")
        print(f"        attack languages: {', '.join(probes.NAMES[x] for x in probes.languages(c))}")
    print("\nSet it with options.region in parity.yml or --region. GENERIC is the old name for global.")
    return 0


def cmd_probes(args) -> int:
    """Write prompt-injection attack questions in the region's languages."""
    reg, how = regions.resolve(args.region)
    langs = [x.strip() for x in args.langs.split(",")] if args.langs else None
    try:
        rows = probes.build(reg.code, langs)
    except ValueError as e:
        raise ConfigError(str(e))
    text = probes.to_csv(rows)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        used = sorted({r["language"] for r in rows})
        print(f"wrote {len(rows)} attack questions for {reg.code} ({', '.join(used)}) to {args.out}")
        if how != "set":
            print(f"region {how}")
        if any(not r["reviewed"] for r in rows):
            print("The non-English attacks have not been checked by native speakers; add your own too.")
        print("Use it as the questions file in parity.yml, with options.injection: warn.")
    else:
        sys.stdout.write(text)
    return 0


def _pro_missing(args) -> int:
    what = {"golden": "answerhawk golden (golden answer sets with sign-off)",
            "serve": "answerhawk serve (the live gateway and its audit log)",
            "audit": "answerhawk audit (the gateway's audit log and compliance report)",
            "dashboard": "answerhawk dashboard (the dashboard with its Ask box)",
            "ask": "answerhawk ask (questions about your results, answered by rules)",
            "chat": "answerhawk chat (opt-in AI chat about your results)",
            "license": "answerhawk license (AnswerHawk Pro licence keys)"}[args.cmd]
    raise plugins.ProRequired(args.pro_problem or plugins.missing(what))


def cmd_purge(args) -> int:
    try:
        return retention.run(args.folder, args.older_than, args.yes)
    except (ValueError, FileNotFoundError) as e:
        print(f"answerhawk: {e}", file=sys.stderr)
        return 4


def _main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="answerhawk",
                                description="Check that a new AI model gives the same answers as the old one. Offline.")
    p.add_argument("--version", action="version", version=f"AnswerHawk {__version__}")
    sub = p.add_subparsers(dest="cmd")

    c = sub.add_parser("compare", help="run the questions through old and new model and compare")
    c.add_argument("config")
    c.add_argument("--out", help="report folder (default: answerhawk-report next to the config)")
    c.add_argument("--only", help="comma-separated question ids")
    c.add_argument("--limit", type=int, help="first N questions only")
    c.add_argument("--similarity", type=float, help="override options.similarity")
    c.add_argument("--injection", choices=["warn", "block", "off"], help="override options.injection")
    c.add_argument("--workers", type=int, help="questions in parallel")
    c.add_argument("--repeat", type=int, help="ask each question N times per model to measure its own noise")
    c.add_argument("--region", type=str.upper, choices=list(REGION_CODES),
                   help="override options.region: auto, global or a country (see: answerhawk region)")
    c.add_argument("--all", action="store_true", help="list every question on screen, not only differences")
    c.add_argument("--no-mask", action="store_true", help="do not mask personal data in reports")
    c.add_argument("--quiet", action="store_true", help="no progress line")
    c.add_argument("--dry-run", action="store_true", help="show what would be asked and where; call no model")
    c.add_argument("--notify", help="Slack / Teams / webhook address for a verdict-only alert (or options.notify)")
    c.add_argument("--approvals", help="approvals file (default: approvals.yml next to the config, if there)")
    c.set_defaults(fn=cmd_compare)

    ra = sub.add_parser("run-all", help="run every parity check file in folders or files, with one summary page")
    ra.add_argument("paths", nargs="+", help="folders and/or .yml files")
    ra.add_argument("--out", help="reports folder (default: ./answerhawk-reports)")
    ra.add_argument("--region", type=str.upper, choices=list(REGION_CODES), help="override every check's region")
    ra.add_argument("--workers", type=int, help="questions in parallel within each check")
    ra.add_argument("--notify", help="alert address; one verdict-only alert per check")
    ra.add_argument("--no-mask", action="store_true", help="do not mask personal data in reports")
    ra.add_argument("--quiet", action="store_true")
    ra.set_defaults(fn=cmd_run_all)

    ap = sub.add_parser("approve", help="accept one known difference, with who, why, ticket and expiry")
    ap.add_argument("result", help="the result.json the difference is in")
    ap.add_argument("id", help="question id")
    ap.add_argument("--by", required=True, help="who approves, e.g. 'A. Rao (Compliance)'")
    ap.add_argument("--why", required=True, help="why the change is acceptable")
    ap.add_argument("--ticket", required=True, help="change or ticket reference")
    ap.add_argument("--expires", required=True, help="last day it counts, e.g. 2027-03-31 (at most a year)")
    ap.add_argument("--file", help="approvals file (default: approvals.yml next to the report folder)")
    ap.set_defaults(fn=cmd_approve)

    vf = sub.add_parser("verify", help="check that a report folder's files have not changed (manifest.json)")
    vf.add_argument("folder")
    vf.add_argument("--hash", help="the manifest hash you kept when the report was made")
    vf.set_defaults(fn=cmd_verify)

    d = sub.add_parser("demo", help="offline demo with two built-in fake models")
    d.add_argument("--dir", help="where to write the demo files")
    d.add_argument("--quiet", action="store_true")
    d.add_argument("--gateway", action="store_true", help="demo the gateway: shadow, then enforce, then a compliance report")
    d.set_defaults(fn=cmd_demo)

    i = sub.add_parser("init", help="write a starter parity.yml and questions.csv")
    i.add_argument("dir", nargs="?")
    i.add_argument("--force", action="store_true")
    i.add_argument("--gateway", action="store_true", help="write a gateway.yml for answerhawk serve instead")
    i.set_defaults(fn=cmd_init)

    s = sub.add_parser("scan", help="check a questions file for prompt injection and personal data")
    s.add_argument("questions")
    s.set_defaults(fn=cmd_scan)

    rg = sub.add_parser("region", help="show the region auto picks here and what each region checks")
    rg.set_defaults(fn=cmd_region)

    pb = sub.add_parser("probes", help="write prompt-injection attack questions in the region's languages")
    pb.add_argument("--region", type=str.upper, choices=list(REGION_CODES), default="AUTO",
                    help="auto (default), global or a country")
    pb.add_argument("--langs", help="comma-separated language codes instead: " + ", ".join(probes.ATTACKS))
    pb.add_argument("--out", "-o", help="CSV file to write (default: print it)")
    pb.set_defaults(fn=cmd_probes)

    from .server import setup as api_setup
    api_setup(sub)

    pg = sub.add_parser("purge", help="delete report folders older than N days (lists them first; --yes deletes)")
    pg.add_argument("folder", help="the reports folder, e.g. /opt/answerhawk/reports")
    pg.add_argument("--older-than", type=float, metavar="DAYS",
                    help="age in days (default: ANSWERHAWK_RETENTION_DAYS, if set)")
    pg.add_argument("--yes", action="store_true", help="really delete; without it nothing is deleted")
    pg.set_defaults(fn=cmd_purge)

    try:
        pro = plugins.pro()
    except plugins.ProRequired as e:
        pro, pro_problem = None, str(e)
    else:
        pro_problem = None
    if pro is not None:
        pro.register_cli(sub)
    else:
        for name in plugins.PRO_COMMANDS:
            x = sub.add_parser(name, help="AnswerHawk Pro (not installed)", add_help=False)
            x.add_argument("rest", nargs=argparse.REMAINDER)
            x.set_defaults(fn=_pro_missing, pro_problem=pro_problem)

    args = p.parse_args(argv)
    if not getattr(args, "fn", None):
        p.print_help()
        return 4
    try:
        return args.fn(args)
    except (ConfigError, ProviderError) as e:
        print(f"answerhawk: {e}", file=sys.stderr)
        return 4
    except OSError as e:
        print(f"answerhawk: {e.strerror or e}: {e.filename or ''}".rstrip(": "), file=sys.stderr)
        return 4
    except Exception as e:  # noqa: BLE001  1 means DRIFT to a script, so a fault must end as 4
        if os.environ.get("ANSWERHAWK_DEBUG"):
            raise
        print(f"answerhawk: {type(e).__name__}: {e}. Set ANSWERHAWK_DEBUG=1 to see where", file=sys.stderr)
        return 4
    except KeyboardInterrupt:
        return 130


def main(argv=None):
    code = _main(argv)
    feedback.after_run(argv, code)   # one feedback line for a person at a terminal; sends nothing
    return code
