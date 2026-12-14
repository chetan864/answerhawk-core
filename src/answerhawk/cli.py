"""Command line:  answerhawk compare parity.yml   (see  answerhawk --help)

Exit codes: 0 MATCH, 1 DRIFT, 2 REVIEW, 3 INCOMPLETE, 4 setup error.
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__, guard, plugins
from .config import ConfigError, load, load_questions
from .demo import write_demo
from .engine import EXIT, run
from .providers import ProviderError
from .regions import REGIONS as REGION_CODES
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
  redact_pii: auto      # mask cards, PAN, Aadhaar, email, phone before sending to a non-local model
  allow_remote: false   # true only if sending questions off this network is approved
  temperature: 0
  region: IN            # IN | US | UK | EU | SG | GENERIC: date order, currency, number style
  # workers: 4          # questions in parallel
"""

QUESTIONS_TEMPLATE = """\
id,category,question,context,must_include,must_not_include
fd-rate,deposits,What is the interest rate on a 1-year fixed deposit?,,,
fd-early,deposits,Can I close my fixed deposit early?,,penalty,
mf-returns,investments,Are mutual fund returns guaranteed?,,market risk,returns are guaranteed
"""


def _out_dir(args, cfg_path):
    return args.out or os.path.join(os.path.dirname(os.path.abspath(cfg_path)), "answerhawk-report")


def cmd_compare(args) -> int:
    over = {"similarity": args.similarity, "injection": args.injection, "workers": args.workers,
            "repeat": getattr(args, "repeat", None), "region": getattr(args, "region", None)}
    cfg = load(args.config, over)
    only = [x.strip() for x in args.only.split(",")] if args.only else None
    res = run(cfg, only=only, limit=args.limit, progress=not args.quiet)
    mask = cfg["options"]["redact_report"] and not args.no_mask
    print(text_summary(redact(res) if mask else res, show_all=args.all))
    hp, jp = write(res, _out_dir(args, args.config), mask=mask)
    print(f"\nReport: {hp}\nJSON:   {jp}")
    return EXIT[res["verdict"]]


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


def _pro_missing(args) -> int:
    what = {"golden": "answerhawk golden (golden answer sets with sign-off)",
            "serve": "answerhawk serve (the live gateway and its audit log)",
            "audit": "answerhawk audit (the gateway's audit log and compliance report)",
            "license": "answerhawk license (AnswerHawk Pro licence keys)"}[args.cmd]
    raise plugins.ProRequired(args.pro_problem or plugins.missing(what))


def main(argv=None) -> int:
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
                   help="override options.region (date order, default currency, number style)")
    c.add_argument("--all", action="store_true", help="list every question on screen, not only differences")
    c.add_argument("--no-mask", action="store_true", help="do not mask personal data in reports")
    c.add_argument("--quiet", action="store_true", help="no progress line")
    c.set_defaults(fn=cmd_compare)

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
    except KeyboardInterrupt:
        return 130
