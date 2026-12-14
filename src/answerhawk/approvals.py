"""Approved changes: a person accepts one known difference, with who, why, a ticket and an expiry.

A parity check that keeps failing on a change the business already agreed to (a new rate, a
reworded disclaimer) blocks every later release. An approval lets that one change pass, on the
record, until it expires:

    answerhawk approve answerhawk-report/result.json fd-rate --by "A. Rao (Compliance)" \\
        --why "FD rate changed on 1 Jan" --ticket CHG-1234 --expires 2027-03-31

writes approvals.yml next to parity.yml. Each approval is bound to a fingerprint of the
differences it was given for, so a different change to the same question is not covered. An
expired approval no longer counts. Approvals never cover security findings, errors or blocked
questions. The report shows every approval used, with who, why, ticket and expiry.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os

import yaml

from .guard import mask_pii

APPROVABLE = ("CHANGED", "REVIEW")
FILE = "approvals.yml"
MAX_DAYS = 366


class ApprovalError(Exception):
    pass


def fingerprint(rec: dict) -> str:
    """What changed, as a short hash: the hard and soft difference texts, masked and sorted."""
    texts = sorted(mask_pii(r["text"])[0] for r in rec.get("reasons", [])
                   if r.get("severity") in ("hard", "soft"))
    return hashlib.sha256("\n".join(texts).encode("utf-8")).hexdigest()[:16]


def _has_security(rec: dict) -> bool:
    if any(f.get("severity") == "high" for f in rec.get("input_security", [])):
        return True
    for side in ("old", "new"):
        if (rec.get(side) or {}).get("security"):
            return True
    return any(r.get("kind") in ("security", "input") and r.get("severity") == "hard"
               for r in rec.get("reasons", []))


def load(path: str) -> list[dict]:
    if not os.path.exists(path):
        raise ApprovalError(f"approvals file not found: {path}")
    with open(path, encoding="utf-8") as f:
        try:
            data = yaml.safe_load(f) or {}
        except yaml.YAMLError as e:
            raise ApprovalError(f"{path}: {e}")
    items = data.get("approvals") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise ApprovalError(f"{path}: expected 'approvals:' with a list")
    out = []
    for i, a in enumerate(items, 1):
        if not isinstance(a, dict):
            raise ApprovalError(f"{path}: approval {i} is not a record")
        for k in ("id", "by", "why", "ticket", "expires", "fingerprint"):
            if not str(a.get(k) or "").strip():
                raise ApprovalError(f"{path}: approval {i} needs '{k}'")
        try:
            dt.date.fromisoformat(str(a["expires"]))
        except ValueError:
            raise ApprovalError(f"{path}: approval {i}: expires must be a date like 2027-03-31")
        out.append({k: str(a[k]).strip() for k in a})
    return out


def apply(rec: dict, approvals: list[dict], today: dt.date | None = None) -> None:
    """Turn an approved difference into status APPROVED; note expired or mismatched approvals."""
    mine = [a for a in approvals if a["id"] == rec["id"]]
    if not mine or rec.get("status") not in APPROVABLE:
        return
    today = today or dt.date.today()
    fp = fingerprint(rec)
    note = None
    for a in mine:
        if a["fingerprint"] != fp:
            note = note or (f"Approval {a['ticket']} was for a different change to this question; not counted")
            continue
        if dt.date.fromisoformat(a["expires"]) < today:
            note = f"Approval {a['ticket']} by {a['by']} expired on {a['expires']}; not counted"
            continue
        if _has_security(rec):
            note = "Approvals never cover security findings; not counted"
            continue
        rec["approval"] = {k: a[k] for k in ("by", "why", "ticket", "expires", "fingerprint")}
        rec["approval"]["was"] = rec["status"]
        rec["status"] = "APPROVED"
        rec["reasons"].append({"kind": "approval", "severity": "note",
                               "text": f"Approved change: {a['why']} ({a['ticket']}, by {a['by']}, "
                                       f"until {a['expires']})"})
        return
    if note:
        rec["reasons"].append({"kind": "approval", "severity": "note", "text": note})


def add(result: dict, qid: str, by: str, why: str, ticket: str, expires: str, path: str,
        today: dt.date | None = None) -> dict:
    """Write an approval for question qid of a parity result into approvals.yml."""
    today = today or dt.date.today()
    rec = next((q for q in result.get("questions", []) if q.get("id") == qid), None)
    if rec is None:
        raise ApprovalError(f"question {qid!r} is not in this result")
    st = (rec.get("approval") or {}).get("was") or rec.get("status")
    if st not in APPROVABLE:
        raise ApprovalError(f"{qid} is {st}: only CHANGED or REVIEW answers can be approved")
    if _has_security(rec):
        raise ApprovalError(f"{qid} has security findings; those cannot be approved, fix them instead")
    for k, v in (("--by", by), ("--why", why), ("--ticket", ticket)):
        if not str(v or "").strip():
            raise ApprovalError(f"{k} is required")
    try:
        end = dt.date.fromisoformat(expires)
    except ValueError:
        raise ApprovalError("--expires must be a date like 2027-03-31")
    if end < today:
        raise ApprovalError("--expires is in the past")
    if (end - today).days > MAX_DAYS:
        raise ApprovalError(f"--expires can be at most {MAX_DAYS} days ahead; approve again when it runs out")
    entry = {"id": qid, "by": by.strip(), "why": why.strip(), "ticket": ticket.strip(),
             "expires": end.isoformat(), "approved_at": today.isoformat(),
             "fingerprint": fingerprint(rec) if rec.get("status") != "APPROVED" else rec["approval"]["fingerprint"],
             "result": result.get("name", "")}
    data = {"approvals": []}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {"approvals": []}
        if not isinstance(data.get("approvals"), list):
            raise ApprovalError(f"{path}: expected 'approvals:' with a list")
    data["approvals"] = [a for a in data["approvals"]
                         if not (a.get("id") == qid and a.get("fingerprint") == entry["fingerprint"])]
    data["approvals"].append(entry)
    with open(path, "w", encoding="utf-8") as f:
        f.write("# AnswerHawk approved changes. Each one covers one known difference until it expires.\n")
        yaml.safe_dump(data, f, sort_keys=False, allow_unicode=True)
    return entry
