# Changelog

## 0.4.0 (unreleased)

- AnswerHawk is now open core. This package is the free parity check (MIT): `compare`, the noise
  baseline, the input and output guards, reports, `demo`, `init`, `scan`. Golden answer sign-off,
  the gateway and its audit log, enforce mode and the compliance report moved to AnswerHawk Pro,
  a separate paid package with offline licence keys
- Without AnswerHawk Pro, `golden`, `serve`, `audit`, `license`, `init --gateway` and
  `demo --gateway` say plainly that they are part of Pro (exit code 4); every free command works
  as before
- `answerhawk.plugins`: the one place the core looks for AnswerHawk Pro

## 0.3.0 (unreleased)

- Tool-call answers are no longer flagged for missing required facts

## 0.2.0 (unreleased)

- Noise baseline: `--repeat N` / `options.repeat` asks each question N times per model. Hard
  differences that some old and new asks agree on are softened; wording changes within each
  model's own variation are not flagged; a new model that contradicts itself is a hard change
- Sharper figures: dates (numeric, day first, and written), tenures (`12 months` = `1 year`,
  numbers in words), lakh and crore, `rupees` after the amount, basis points, weeks
- Refusal check also catches "I can't give / offer / recommend / advise"

## 0.1.0 (unreleased)

First version: model parity check.

- `answerhawk compare`: ask an old and a new model the same questions and compare every answer
  (figures, refusals, required and forbidden facts, wording); verdict MATCH / DRIFT / REVIEW / INCOMPLETE
- Providers: Ollama, any OpenAI-compatible server, a local command, recorded answers (replay)
- Prompt-injection protection: input scan (warn/block), invisible-character stripping, fenced
  reference text, per-run canary, answer scan for hijack signs, fenced optional AI judge
- Offline by default; remote models need `allow_remote: true` and https
- Personal data masked before non-local models and in reports
- `report.html` (no scripts, strict CSP), `result.json`, exit codes for CI
- Checks before the run that each model is reachable and pulled (`ollama pull` hint), instead of failing on every question
- `answerhawk demo`, `answerhawk init`, `answerhawk scan`
