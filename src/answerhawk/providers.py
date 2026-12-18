"""Model providers. All use the Python standard library only.

  ollama   - a local Ollama server (default http://localhost:11434)
  openai   - any OpenAI-compatible endpoint: vLLM, llama.cpp server, LM Studio, TGI,
             or a cloud API when options.allow_remote is true
  command  - any local program: gets {"system": ..., "user": ...} as JSON on stdin,
             prints the answer on stdout (wrap an in-house model or an approved gateway)
  replay   - answers recorded earlier (CSV/JSONL with id,answer, or an AnswerHawk
             result.json). Capture the old production model once, compare forever, offline.
  demo     - built-in fake bank assistants used by `answerhawk demo`

Offline by default: an HTTP provider must point at this machine or a private network
address unless options.allow_remote is true, and a remote address must use https.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request


class ProviderError(Exception):
    pass


_PRIVATE_SUFFIXES = (".local", ".internal", ".lan", ".corp", ".intranet", ".localdomain")


def is_local_url(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if not host:
        return False
    if host == "localhost" or "." not in host or host.endswith(_PRIVATE_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


_LOOPBACK = ("localhost", "127.0.0.1", "::1", "[::1]")


def is_loopback_url(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host in _LOOPBACK or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Provider:
    kind = "base"
    local = True
    warnings: tuple = ()

    def __init__(self, cfg: dict, options: dict):
        self.cfg = cfg
        self.model = str(cfg.get("model", ""))
        mv = cfg.get("model_version")
        self.model_version = " ".join(str(mv).split())[:200] if mv not in (None, "") else ""
        self.digest = ""
        t = cfg.get("temperature", options.get("temperature", 0))
        # null leaves temperature out (some newer cloud models, such as gpt-6.3-astra, may refuse it)
        self.temperature = None if t is None else float(t)
        self.timeout = float(cfg.get("timeout", options.get("timeout", 120)))
        self.retries = int(options.get("retries", 1))

    @property
    def label(self) -> str:
        return f"{self.kind}:{self.model}" if self.model else self.kind

    @property
    def identity(self) -> str | None:
        """What says "this exact model": its name plus any version or digest known.
        None when it is not known (for example recorded answers with no model named)."""
        v = self.model_version or self.digest
        return f"{self.label}@{v}" if v else self.label

    def answer(self, qid: str, system: str, user: str) -> str:  # pragma: no cover
        raise NotImplementedError

    def check(self) -> None:
        """Fail fast, before any question is sent, when the model cannot be reached."""


class HTTPProvider(Provider):
    """Base for models reached over HTTP (Ollama, OpenAI-compatible servers)."""
    default_url = ""

    def __init__(self, cfg, options):
        super().__init__(cfg, options)
        self.url = str(cfg.get("url") or self.default_url).rstrip("/")
        if not self.url.startswith(("http://", "https://")):
            raise ProviderError(f"{self.kind}: url must start with http:// or https:// (got {self.url!r})")
        self.local = is_local_url(self.url)
        if not self.local:
            if not options.get("allow_remote"):
                raise ProviderError(
                    f"{self.kind}: {self.url} is not on this machine or a private network. AnswerHawk "
                    "runs offline by default. If sending questions there is approved, set "
                    "options.allow_remote: true.")
            if not self.url.startswith("https://"):
                raise ProviderError(f"{self.kind}: remote address {self.url} must use https://")
        if not self.model:
            raise ProviderError(f"{self.kind}: 'model' is required")
        if self.url.startswith("http://") and not is_loopback_url(self.url):
            host = urllib.parse.urlparse(self.url).hostname
            self.warnings = (
                f"{self.label} at {host} uses plain http: questions, answers"
                f"{' and the API key' if cfg.get('api_key') else ''} cross the network unencrypted. "
                "Use https inside the bank network too.",)

    def _get(self, path: str, headers: dict | None = None) -> dict:
        req = urllib.request.Request(self.url + path, headers=headers or {})
        with urllib.request.urlopen(req, timeout=min(self.timeout, 15)) as r:
            return json.loads(r.read().decode("utf-8", "replace"))

    def _post(self, path: str, body: dict, headers: dict) -> dict:
        data = json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, data=data, method="POST",
                                     headers={"Content-Type": "application/json", **headers})
        last = None
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.loads(r.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as e:
                detail = _short_error(e.read())
                last = ProviderError(f"{self.label}: HTTP {e.code} {detail}")
                if e.code < 500 and e.code != 429:
                    break
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
                last = ProviderError(f"{self.label}: {e}")
            time.sleep(min(2 ** attempt, 8))
        raise last


_KEYLIKE = re.compile(r"(sk-[A-Za-z0-9_\-]{6,}|Bearer\s+\S+|[A-Za-z0-9_\-]{32,})")


def _short_error(raw: bytes) -> str:
    """The server's own error message, short, with anything that looks like a key hidden."""
    text = (raw or b"").decode("utf-8", "replace")
    try:
        err = json.loads(text).get("error")
        if isinstance(err, dict):
            err = err.get("message") or err
        if err:
            text = str(err)
    except (ValueError, AttributeError):
        pass
    return _KEYLIKE.sub("[hidden]", " ".join(text.split()))[:300]


class Ollama(HTTPProvider):
    kind = "ollama"
    default_url = "http://localhost:11434"

    def check(self):
        try:
            tags = self._get("/api/tags")
        except urllib.error.HTTPError as e:
            raise ProviderError(f"{self.label}: {self.url} answered HTTP {e.code}; is this an Ollama server?")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            raise ProviderError(f"{self.label}: no Ollama server at {self.url}. Start it with: ollama serve")
        names = {m.get("name") for m in tags.get("models", [])} | {m.get("model") for m in tags.get("models", [])}
        want = self.model if ":" in self.model else self.model + ":latest"
        for m in tags.get("models", []):
            if isinstance(m, dict) and (m.get("name") in (self.model, want) or m.get("model") in (self.model, want)):
                # the digest changes when `ollama pull` brings a new build under the same name
                self.digest = str(m.get("digest") or "")[:24]
        if self.model not in names and want not in names:
            raise ProviderError(f"{self.label}: model {self.model!r} is not on this Ollama server. "
                                f"Get it with: ollama pull {self.model}")

    def answer(self, qid, system, user):
        res = self._post("/api/chat", {
            "model": self.model, "stream": False,
            "options": {"temperature": 0 if self.temperature is None else self.temperature},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }, {})
        try:
            return res["message"]["content"]
        except (KeyError, TypeError):
            raise ProviderError(f"{self.label}: unexpected reply shape")


class OpenAICompatible(HTTPProvider):
    """Chat Completions. Works with OpenAI's own API (gpt-6.3-astra and others, with
    url https://api.openai.com/v1, api_key ${OPENAI_API_KEY} and options.allow_remote: true) and
    with OpenAI-compatible servers inside the bank. Newer OpenAI models may refuse a temperature
    setting: a refusal (HTTP 400) that names temperature is retried once without it and the rest of
    the run leaves it out; "temperature: null" leaves it out from the start.
    "reasoning_effort" (none, minimal, low, medium, high, xhigh, max) is sent only when set."""
    kind = "openai"
    default_url = "http://localhost:8000/v1"
    EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh", "max")

    def __init__(self, cfg, options):
        super().__init__(cfg, options)
        effort = cfg.get("reasoning_effort")
        if effort not in (None, "") and str(effort) not in self.EFFORTS:
            raise ProviderError(f"{self.kind}: reasoning_effort must be one of {', '.join(self.EFFORTS)}")
        self.effort = str(effort) if effort not in (None, "") else ""

    def check(self):
        key = self.cfg.get("api_key") or ""
        try:
            self._get("/models", {"Authorization": f"Bearer {key}"} if key else {})
        except urllib.error.HTTPError:
            return  # server is up; some servers do not list models
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            raise ProviderError(f"{self.label}: no server answering at {self.url}")

    def answer(self, qid, system, user):
        headers = {}
        key = self.cfg.get("api_key") or ""
        if key:
            headers["Authorization"] = f"Bearer {key}"
        body = {"model": self.model,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if self.temperature is not None:
            body["temperature"] = self.temperature
        if self.effort:
            body["reasoning_effort"] = self.effort
        try:
            res = self._post("/chat/completions", body, headers)
        except ProviderError as e:
            msg = str(e)
            if "temperature" not in body or "HTTP 400" not in msg or "temperature" not in msg.lower():
                raise
            body.pop("temperature")
            self.temperature = None          # remember for the rest of the run
            res = self._post("/chat/completions", body, headers)
        try:
            content = res["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise ProviderError(f"{self.label}: unexpected reply shape")
        if isinstance(content, list):        # some servers return content parts
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        return str(content or "")


class Command(Provider):
    kind = "command"

    def __init__(self, cfg, options):
        super().__init__(cfg, options)
        cmd = cfg.get("command")
        if isinstance(cmd, str):
            cmd = cmd.split()
        if not cmd or not isinstance(cmd, list):
            raise ProviderError("command: give 'command' as a list, e.g. [python, my_model.py]")
        self.cmd = [str(c) for c in cmd]
        self.local = True

    def answer(self, qid, system, user):
        payload = json.dumps({"id": qid, "model": self.model, "system": system, "user": user,
                              "temperature": self.temperature})
        try:
            p = subprocess.run(self.cmd, input=payload, capture_output=True, text=True,
                               timeout=self.timeout, shell=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ProviderError(f"command: {e}")
        if p.returncode != 0:
            raise ProviderError(f"command exited {p.returncode}: {p.stderr.strip()[:300]}")
        return p.stdout.strip()


class Replay(Provider):
    kind = "replay"

    def __init__(self, cfg, options):
        super().__init__(cfg, options)
        path = cfg.get("file")
        if not path or not os.path.exists(path):
            raise ProviderError(f"replay: file not found: {path!r}")
        self.side = cfg.get("side", "new")
        self.answers = load_answers(path, self.side)
        self.named = bool(self.model)
        self.recorded = _load_record(path, self.side)
        self.model = self.model or os.path.basename(path)
        self.local = True

    @property
    def identity(self) -> str | None:
        if self.model_version:
            return f"{self.label}@{self.model_version}"
        if self.recorded.get("model_id"):
            return self.recorded["model_id"]
        return self.label if self.named else None

    def answer(self, qid, system, user):
        if qid not in self.answers:
            raise ProviderError(f"replay: no recorded answer for question {qid!r}")
        return self.answers[qid]


def load_answers(path: str, side: str) -> dict:
    """Recorded answers for one side ('old' or 'new') from a .json result, .jsonl or .csv file."""
    with open(path, encoding="utf-8-sig") as f:
        if path.endswith(".json"):
            data = json.load(f)
            return {q["id"]: q[side]["answer"] for q in data.get("questions", [])
                    if q.get(side, {}).get("answer") is not None}
        if path.endswith(".jsonl"):
            out = {}
            for line in f:
                if line.strip():
                    r = json.loads(line)
                    out[str(r["id"])] = r["answer"]
            return out
        return {str(r["id"]).strip(): r.get("answer", "") for r in csv.DictReader(f)}


_HTTP = HTTPProvider      # old private names, kept so older AnswerHawk Pro keeps working
_load_answers = load_answers


def _load_record(path: str, side: str) -> dict:
    """What an earlier AnswerHawk result.json recorded about one side: the model and, per
    question, the sources its answers were based on (empty for any other answers file)."""
    if not path.endswith(".json"):
        return {}
    try:
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    meta = data.get(side) if isinstance(data.get(side), dict) else {}
    out = {"model_id": meta.get("model_id") or ""}
    src = data.get("sources") if isinstance(data.get("sources"), dict) else {}
    if isinstance(src.get(side), dict):
        out["sources"] = src[side]
    per = {}
    for q in data.get("questions", []) or []:
        sc = (q or {}).get("source_check") or {}
        if isinstance(sc.get(side), dict):
            per[str(q.get("id"))] = sc[side]
    if per:
        out["per_question"] = per
    return out


REGISTRY = {"ollama": Ollama, "openai": OpenAICompatible, "command": Command, "replay": Replay}


def make(cfg: dict, options: dict) -> Provider:
    kind = str(cfg.get("provider", "")).lower()
    if kind == "demo":
        from .demo import DemoModel
        return DemoModel(cfg, options)
    if kind not in REGISTRY:
        raise ProviderError(f"unknown provider {kind!r}; use one of: {', '.join(REGISTRY)}")
    return REGISTRY[kind](cfg, options)


# The public API of this module (see answerhawk.api). Anything else may change in any release.
__all__ = [
    "ProviderError", "is_local_url", "is_loopback_url", "Provider", "HTTPProvider",
    "Ollama", "OpenAICompatible", "Command", "Replay", "load_answers", "REGISTRY", "make",
]
