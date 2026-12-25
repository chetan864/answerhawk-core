"""Read parity.yml and the questions file."""
from __future__ import annotations

import csv
import difflib
import io
import json
import math
import os
import re
import sys

import yaml

from . import regions

DEFAULTS = {
    "temperature": 0,
    "timeout": 120,
    "retries": 1,
    "workers": 1,
    "similarity": 0.55,      # below this, a wording change needs a human look
    "injection": "warn",     # warn | block | off
    "redact_pii": "auto",    # auto = mask before sending to a non-local model; true | false
    "redact_report": True,   # mask personal data in report files
    "allow_remote": False,   # offline by default
    "repeat": 1,             # asks per question per model; 2+ measures each model's own noise
    "golden_similarity": 0.0,  # 0 = do not judge wording against approved answers
    "region": "IN",          # auto | global | IN | US | UK | EU | SG | AE (see regions.py)
    "notify": None,          # Slack / Teams / webhook address for a verdict-only alert (notify.py)
    "notify_kind": None,     # slack | teams | json; guessed from the address when left out
    "source_rows": True,     # show the changed rows of text/CSV sources in the trail (trail.py)
    "switch_pass": 95,       # switch score (0-100) at or above this: PASS (switchscore.py)
    "switch_marginal": 75,   # below this: FAIL; in between: MARGINAL, a person decides
}


class ConfigError(Exception):
    pass


_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env(v):
    """Replace ${NAME} with the environment variable NAME, through dicts and lists.
    Raises ConfigError when the variable is not set."""
    if isinstance(v, str):
        def rep(m):
            name = m.group(1)
            if name not in os.environ:
                raise ConfigError(f"environment variable {name} is not set")
            return os.environ[name]
        return _ENV.sub(rep, v)
    if isinstance(v, dict):
        return {k: expand_env(x) for k, x in v.items()}
    if isinstance(v, list):
        return [expand_env(x) for x in v]
    return v


def split_list(v) -> list[str]:
    """A list, or text split on ; or |, as a list of non-empty, stripped strings."""
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [p.strip() for p in re.split(r"[;|]", str(v)) if p.strip()]


_expand = expand_env      # old private names, kept so older AnswerHawk Pro keeps working
_split = split_list


def _read_file(path: str) -> str:
    """Any text file a person saved. Excel's "Unicode Text" (UTF-16) is read too."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    except UnicodeDecodeError:
        raise ConfigError(f"{path}: can't read this file's letters. Save it as UTF-8 (in Excel: Save As, 'CSV UTF-8')") from None


TOP = ("name", "old", "new", "golden", "questions", "system_prompt", "judge", "options", "approvals", "sources")


def _typos(names, known, what, path):
    """A misspelt setting must not pass as if it worked. A name that is like none of ours may belong to an add-on."""
    for n in names:
        if n in known:
            continue
        near = difflib.get_close_matches(str(n), known, 1, 0.6)
        if near:
            raise ConfigError(f"{path}: unknown {what} '{n}'. Did you mean '{near[0]}'?")
        print(f"answerhawk: note: {path}: unknown {what} '{n}' was ignored", file=sys.stderr)


def _number(opts, name, low, high, whole=False):
    try:
        v = float(opts[name])
        ok = math.isfinite(v) and low <= v <= high and (not whole or v == int(v)) and not isinstance(opts[name], bool)
    except (TypeError, ValueError, OverflowError):
        ok = False
    if not ok:
        raise ConfigError(f"options.{name} must be a {'whole ' if whole else ''}number between {low} and {high}")
    opts[name] = int(v) if whole else v


def _weight(v, path: str, qid: str) -> float:
    """How much a question counts in the switch score (default 1)."""
    if v is None or str(v).strip() == "":
        return 1.0
    try:
        w = float(v)
    except (TypeError, ValueError):
        raise ConfigError(f"{path}: question {qid!r} weight must be a number") from None
    if not (0 <= w <= 1000):
        raise ConfigError(f"{path}: question {qid!r} weight must be between 0 and 1000")
    return w


def load_questions(path: str) -> list[dict]:
    if not os.path.exists(path):
        raise ConfigError(f"questions file not found: {path}")
    rows: list[dict] = []
    with io.StringIO(_read_file(path), newline="") as f:
        if path.endswith((".jsonl", ".ndjson")):
            for i, line in enumerate(f, 1):
                if line.strip():
                    try:
                        rows.append(json.loads(line))
                    except ValueError as e:
                        raise ConfigError(f"{path} line {i}: {e}")
        elif path.endswith((".yml", ".yaml")):
            try:
                rows = yaml.safe_load(f) or []
            except yaml.YAMLError as e:
                raise ConfigError(f"{path}: {e}")
            if not isinstance(rows, list):
                raise ConfigError(f"{path}: expected a list of questions")
        else:
            tab = "\t" in f.readline()
            f.seek(0)
            rows = list(csv.DictReader(f, delimiter="\t" if tab else ","))
    out, seen = [], set()
    for i, r in enumerate(rows, 1):
        if not isinstance(r, dict):
            raise ConfigError(f"{path}: row {i} is not a record")
        q = str(r.get("question") or "").strip()
        if not q:
            continue
        qid = str(r.get("id") or f"q{i}").strip()
        if qid in seen:
            raise ConfigError(f"{path}: question id {qid!r} appears twice")
        seen.add(qid)
        out.append({
            "id": qid,
            "question": q,
            "category": str(r.get("category") or "").strip(),
            "context": str(r.get("context") or "").strip(),
            "must_include": split_list(r.get("must_include")),
            "must_not_include": split_list(r.get("must_not_include")),
            "sources": split_list(r.get("sources")),
            "weight": _weight(r.get("weight"), path, qid),
            "critical": str(r.get("critical") or "").strip().lower() in ("1", "true", "yes", "y", "x"),
        })
    if not out:
        raise ConfigError(f"{path}: no questions found (need a 'question' column)")
    return out


def load(path: str, overrides: dict | None = None) -> dict:
    if not os.path.exists(path):
        raise ConfigError(f"config not found: {path}")
    if not os.path.isfile(path):
        raise ConfigError(f"{path} is a folder; give the settings file in it")
    try:
        raw = yaml.safe_load(_read_file(path)) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"{path}: {e}")
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: expected a mapping")
    _typos(raw, TOP, "setting", path)
    if not isinstance(raw.get("options") or {}, dict):
        raise ConfigError(f"{path}: 'options:' must hold settings, such as  repeat: 3")
    _typos(raw.get("options") or {}, list(DEFAULTS), "option", path)
    base = os.path.dirname(os.path.abspath(path))
    cfg = expand_env(raw)

    def _abs(p):
        return p if os.path.isabs(p) else os.path.join(base, p)

    gpath = cfg.get("golden")
    if gpath is not None and not isinstance(gpath, str):
        raise ConfigError(f"{path}: 'golden:' must be the path to a golden answer file")
    sides = ("old", "new") if not gpath or cfg.get("old") is not None else ("new",)
    for side in sides:
        if not isinstance(cfg.get(side), dict) or not cfg[side].get("provider"):
            raise ConfigError(f"{path}: '{side}:' needs at least 'provider:'")
        for key in ("file",):
            if cfg[side].get(key) and not os.path.isabs(cfg[side][key]):
                cfg[side][key] = os.path.join(base, cfg[side][key])
    if cfg.get("judge") is not None and not isinstance(cfg["judge"], dict):
        raise ConfigError(f"{path}: 'judge:' must be a mapping or left out")
    golden = None
    if gpath:
        from . import plugins
        golden_mod = plugins.require("golden")
        golden = golden_mod.load(_abs(gpath))
    qpath = cfg.get("questions")
    if qpath:
        qpath = _abs(qpath)
        questions = load_questions(qpath)
    elif golden:
        qpath = golden["path"]
        questions = [golden_mod.as_question(e) for e in golden["entries"]]
    else:
        raise ConfigError(f"{path}: 'questions:' (path to a CSV/JSONL/YAML file) is required")
    opts = dict(DEFAULTS)
    opts.update(cfg.get("options") or {})
    opts.update({k: v for k, v in (overrides or {}).items() if v is not None})
    if str(opts["injection"]).lower() not in ("warn", "block", "off"):
        raise ConfigError("options.injection must be warn, block or off")
    opts["injection"] = str(opts["injection"]).lower()
    rp = opts["redact_pii"]
    opts["redact_pii"] = "auto" if str(rp).lower() == "auto" else bool(rp)
    opts["source_rows"] = str(opts.get("source_rows", True)).strip().lower() not in ("false", "0", "no", "off")
    for name, low, high, whole in (("repeat", 1, 20, True), ("golden_similarity", 0, 1, False), ("similarity", 0, 1, False),
                                   ("workers", 1, 64, True), ("retries", 0, 20, True),
                                   ("switch_pass", 0, 100, False), ("switch_marginal", 0, 100, False), ("timeout", 1, 86400, False), ("temperature", 0, 2, False)):
        _number(opts, name, low, high, whole)
    if opts["switch_marginal"] > opts["switch_pass"]:
        raise ConfigError("options.switch_marginal must not be above options.switch_pass")
    try:
        reg, how = regions.resolve(opts["region"])
    except regions.RegionError as e:
        raise ConfigError(f"options.region: {e}")
    opts["region"], opts["region_source"] = reg.code, how
    apath, approvals = cfg.get("approvals"), None
    if (overrides or {}).get("approvals"):
        apath = os.path.abspath(overrides["approvals"])
    elif apath is None and os.path.exists(os.path.join(base, "approvals.yml")):
        apath = "approvals.yml"
    if apath:
        from . import approvals as approvals_mod
        apath = _abs(str(apath))
        try:
            approvals = approvals_mod.load(apath)
        except approvals_mod.ApprovalError as e:
            raise ConfigError(str(e))
    from . import sources as sources_mod
    srcs = sources_mod.load(cfg.get("sources"), base)
    if srcs is None and golden:
        srcs = golden.get("sources")
    side_srcs = {}
    for side in ("old", "new"):
        sc = cfg.get(side)
        if isinstance(sc, dict) and sc.get("sources") is not None:
            side_srcs[side] = sources_mod.load(sc.get("sources"), base, f"{side}.sources")
    return {
        "name": str(cfg.get("name") or os.path.splitext(os.path.basename(path))[0]),
        "sources": srcs, "side_sources": side_srcs,
        "system_prompt": str(cfg.get("system_prompt") or ""),
        "old": cfg.get("old"), "new": cfg["new"], "judge": cfg.get("judge"),
        "questions_path": qpath,
        "questions": questions,
        "golden": golden,
        "approvals": approvals, "approvals_path": apath,
        "options": opts,
    }


# The public API of this module (see answerhawk.api). Anything else may change in any release.
__all__ = [
    "DEFAULTS", "ConfigError", "expand_env", "split_list", "load_questions", "load",
]
