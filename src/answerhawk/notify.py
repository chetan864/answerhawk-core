"""Send a short alert to Slack, Microsoft Teams or any webhook after a check.

Only the verdict and counts go out: the check's name, model labels, region, how many questions
changed or need a look, and the exit code. Never question text, answer text or personal data,
so a chat channel cannot leak what customers asked.

    options:
      notify: ${SLACK_WEBHOOK_URL}      # or --notify URL; kind is guessed from the address
      # notify_kind: slack | teams | json

Teams: use a Workflows "When a Teams webhook request is received" address; it gets an Adaptive
Card. The address must use https unless it is on this machine. A failed alert never changes the
check's exit code.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from .providers import is_loopback_url

ICON = {"MATCH": "✅", "DRIFT": "❌", "REVIEW": "🟡", "INCOMPLETE": "⚠️"}


class NotifyError(Exception):
    pass


def kind_of(url: str, kind: str | None = None) -> str:
    if kind:
        k = str(kind).lower()
        if k not in ("slack", "teams", "json"):
            raise NotifyError("options.notify_kind must be slack, teams or json")
        return k
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host.endswith("slack.com"):
        return "slack"
    if host.endswith(("webhook.office.com", "logic.azure.com", "powerplatform.com", "powerautomate.com")):
        return "teams"
    return "json"


def facts(res: dict) -> dict:
    """The only things an alert may say. Built from counts, never from text."""
    c = res.get("counts", {})
    return {"tool": "AnswerHawk", "version": res.get("version"), "check": res.get("name"),
            "verdict": res.get("verdict"), "total": res.get("total"), "ok": res.get("ok"),
            "changed": c.get("CHANGED", 0), "review": c.get("REVIEW", 0), "approved": c.get("APPROVED", 0),
            "errors": c.get("ERROR", 0) + c.get("BLOCKED", 0), "security_flags": res.get("security_flags", 0),
            "old_model": (res.get("old") or {}).get("model"), "new_model": (res.get("new") or {}).get("model"),
            "region": (res.get("options") or {}).get("region")}


def message(f: dict) -> str:
    who = f"{f['old_model']} → {f['new_model']}" if f["old_model"] else f"approved answers → {f['new_model']}"
    return (f"{ICON.get(f['verdict'], '')} AnswerHawk {f['verdict']}: {f['check']} ({who}, region {f['region']}). "
            f"{f['ok']} of {f['total']} kept the same facts; {f['changed']} changed, {f['review']} to review, "
            f"{f['approved']} approved changes, {f['errors']} errors, {f['security_flags']} with security flags.")


def payload(kind: str, f: dict) -> dict:
    text = message(f)
    if kind == "slack":
        return {"text": text}
    if kind == "teams":
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard", "version": "1.4",
                        "body": [{"type": "TextBlock", "text": text, "wrap": True}]}}]}
    return dict(f, text=text)


def send(url: str, res: dict, kind: str | None = None, timeout: float = 10) -> str:
    if not str(url).startswith("https://") and not (str(url).startswith("http://") and is_loopback_url(url)):
        raise NotifyError("notify address must use https:// (plain http only to this machine)")
    k = kind_of(url, kind)
    data = json.dumps(payload(k, facts(res))).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            r.read(2000)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise NotifyError(f"alert not sent: {e}")
    return k
