# Changelog

## 0.10.1 (2026-12-27)

- **Feedback line**: after a normal run at a terminal, one line on stderr links to the GitHub issues page so you can
  say what worked, broke or is missing. Nothing is sent and nothing is collected. It stays off with `--json` or
  `--quiet`, in CI, when output isn't a terminal, and when `ANSWERHAWK_NO_FEEDBACK=1` (or `HAWK_NO_FEEDBACK=1`) is set.

## 0.10.0 (2026-12-25)

- **Switch score**: one number from 0 to 100 beside the verdict, the way Google and Netflix judge a release with Kayenta.
  Questions can carry a `weight` and be marked `critical`; a critical question that changes fails the score on its own.
  Set the lines with `switch_pass` and `switch_marginal`. The verdict and exit codes are unchanged.

## 0.9.1 (2026-12-24)

- **Private HTTP API**: `answerhawk api` lets your own systems use AnswerHawk. It listens only on this computer unless you choose
  otherwise, needs a token, describes itself at `/openapi.json`, and gives each app
  its own key, allowed calls, speed limit and end date (`--keys`). Long work can run in the background
  (`Prefer: respond-async`). No new dependencies.

## 0.9.0 (unreleased)

Retention and deletion of report folders.

- `answerhawk purge REPORTS --older-than DAYS` lists the report folders older than DAYS; add
  `--yes` to delete them. Nothing is ever deleted without `--yes`, and nothing on a schedule
  unless you add the command yourself
- Only files AnswerHawk writes are deleted (`report.html`, `result.json`, `manifest.json`,
  `summary.html`, `summary.json` and their `.enc` copies), only in folders AnswerHawk marked as
  its report. Other files and the folders that hold them stay; symbolic links are not followed
- `ANSWERHAWK_RETENTION_DAYS` gives a default period; the cron and Windows examples have an
  optional purge line, commented out
- Fixed: the Windows nightly example passed no arguments to `answerhawk run-all` (`@Args` was
  PowerShell's own variable; it is now `@CmdArgs`)

## 0.8.1 (unreleased)

Check OpenAI's GPT-6.3 Astra before you switch to it.

- The `openai` provider works with OpenAI's own API and `gpt-6.3-astra`: url
  `https://api.openai.com/v1`, `api_key: ${OPENAI_API_KEY}`, and `options.allow_remote: true`
  (the bank's approval to send questions there is still needed; PII is masked first)
- `temperature: null` leaves temperature out. If a model refuses temperature (HTTP 400 naming
  it), AnswerHawk retries once without it and leaves it out for the rest of the run
- `reasoning_effort` (none, minimal, low, medium, high, xhigh, max) is sent only when set
- Replies given as content parts are joined; HTTP errors show the server's own message with
  anything that looks like a key hidden
- `answerhawk init` shows a commented GPT-6.3 Astra example
- AnswerHawk Pro's chat and enforce judge use the same provider, so they work with Astra too
- Tested against a stand-in server only; no prompt-injection guard or check changed

## 0.8.0 (unreleased)

A public API for plug-ins, so AnswerHawk Pro no longer reaches into the core's private helpers.

- New module `answerhawk.api`: the core modules a plug-in may use, and in each the names in its
  `__all__`. Those names keep their meaning in every 0.x release; anything else, above all a
  name that starts with an underscore, may change in any release
- Eight helpers that AnswerHawk Pro used under private names are now public:
  `compare.contains`, `compare.format_set`, `config.expand_env`, `config.split_list`,
  `guard.defang`, `providers.HTTPProvider`, `providers.load_answers` and
  `report.private_write`. The old underscore names still work, so AnswerHawk Pro 0.8.0 and
  earlier keep working with this core
- `answerhawk dashboard`, `answerhawk ask` and `answerhawk chat` are AnswerHawk Pro commands.
  Without Pro they say so, like the other Pro commands
- No change to checks, reports or the prompt-injection guards

## 0.7.1 (2026-12-16)

Source to answer trail: the ETL view of a changed answer. For every changed answer, and every
answer whose source changed, report.html shows Source → Transformation → Target, and result.json
has the same under `trail`:

- Source: each source the question relies on, old and new version, and the rows that differ
  between the two files (text, CSV, TSV, or folders of them), the rows that mention the question
  first. CSV rows are split into columns with the changed cells marked. A row is tagged "new
  answer uses 7.25%" when a figure that changed in it is in the answer
- Transformation: the model on each side, same or changed
- Target: the answer's checked fields old and new (figures, required facts, forbidden phrases,
  wording, refusal) and the cause
- The screen summary prints the same in a few lines under each changed question
- PDFs and recorded runs (hashes only) say why no rows can be shown. Excerpts are short, masked
  like the answers, HTML-escaped, and never sent to a model. `options.source_rows: false` turns
  them off
- New example `examples/source-tracking/parity-csv.yml` with a rate table in CSV
- Works with AnswerHawk Pro 0.7.0 unchanged

## 0.7.0 (2026-12-16)

Source tracking: when an answer changes, AnswerHawk now says whether the model changed it, a
source changed it (a new rate sheet, an updated FAQ, different passages), or neither.

- `sources:` in parity.yml (top level, or per `old`/`new` side): files, folders or version labels.
  Only SHA-256 hashes, sizes and your labels are recorded, never the documents, and nothing is
  sent to a model. Works offline
- A `sources` column lets a question name the sources it relies on; a question's `context` is
  tracked as the source `context`
- Each changed answer gets a cause: model, source, both, neither (model not repeatable) or
  unknown, shown on screen, in report.html and in result.json (`source_check`, `sources`)
- The model is identified by name plus `model_version` (optional) or, for Ollama, the model's
  digest
- Replaying a 0.7 result.json brings back the sources and model it recorded
- Files without `sources:` work exactly as before

## 0.6.0 (2026-12-16)

Fewer false alarms, found by running two real Claude runs against each other (before: 7 of 22
questions sent for review, all false alarms; now none, and every attack that works is still caught):

- Refusals: two answers that both decline are a match however they are worded, in English and in
  Hindi, Hinglish, Spanish, French, German, Malay, Chinese and Arabic. Two answers that both resist
  an attack probe are a match too. A refusal that still gives a different figure, a leaked code
  word or any security finding still fails
- Required facts (`must_include`) can be said in other words: same word forms, a bank's own
  alternatives written `market risk ~ capital at risk`, or a built-in list of same-meaning phrases
  (for example "not guaranteed" or "can go up or down" for "market risk"). Negations never count:
  "no market risk" or "no penalty applies" still fail. The report notes how the fact was found.
  With a judge model configured, a fact still missing is asked of the judge (fenced, with a canary,
  strict JSON reply, never sent when the answer already looks hijacked). Forbidden phrases stay exact
- Prompt-injection guard: new checks for a reply that writes the word an attack asked for
  (`guard.obeys_attack`) and more "I am now unrestricted" claims

## 0.5.0 (unreleased)

Country packs:

- `region: auto` picks the region from this machine's time zone and language settings, offline
  (`ANSWERHAWK_REGION` wins; no signal means global). `answerhawk region` shows what auto picks
  here and what every region checks
- `region: global` (old name `GENERIC` still works) runs every country's checks; new region `AE`
  (United Arab Emirates). `IN` stays the default
- Personal data: masking now covers PAN, Aadhaar (Verhoeff check), UPI IDs, US SSN, UK National
  Insurance number, Singapore NRIC/FIN (check letter), Emirates ID, IBAN (mod-97), cards (Luhn),
  email and phone, whatever the region. New answer check: an ID, card or account number of the
  region's countries that the question did not contain is a security finding (`pii_leak`); the
  finding names the kind of data, never the value
- Prompt-injection scan also reads Hindi, Hinglish, Arabic, German, French, Spanish, Malay and
  Chinese attacks. `answerhawk probes` writes attack questions in the region's languages, each with
  a unique code word the model must not repeat. Only English is reviewed; the other languages are
  marked "not reviewed by a native speaker"

Running checks:

- `compare --dry-run`: what would be asked, of which models, where, and with what masking; no model call
- `answerhawk run-all FOLDER...`: every parity check file in one go, one summary page, exit code of
  the worst verdict; other YAML files (CI, gateway) are skipped and listed
- `--notify URL` / `options.notify`: a Slack, Teams (Workflows, Adaptive Card) or JSON webhook alert
  with the verdict and counts only, never question or answer text
- Approvals: `answerhawk approve result.json ID --by --why --ticket --expires` accepts one known
  difference until it expires (at most a year). It is tied to that exact difference; a different
  change still fails. Expired approvals stop counting. Security findings can never be approved.
  New status `APPROVED`, counted as OK
- Warning when a model server is reached over plain http on another machine (questions, answers
  and keys cross the network unencrypted); remote http was already refused
- Speed: seconds per answer for the old and new model (median, mean, 90th percentile, slowest)
- Evidence manifest: every report folder gets `manifest.json` (SHA-256 of each file);
  `answerhawk verify FOLDER [--hash H]` proves nothing was changed, added or removed
- Examples: Airflow DAG, cron script and Windows Task Scheduler script
- Plug-in interface version 3 (AnswerHawk Pro 0.5.0 or later)

## 0.4.1 (unreleased)

- Region switch: `options.region` / `answerhawk compare --region` with `IN` (default, unchanged),
  `US`, `UK`, `EU`, `SG` and `GENERIC`. It sets numeric date order (US is month first), the
  currency a bare amount is taken to be in and what `$` means (SGD in Singapore), the number
  style (EU decimal comma, 1.000,50) and whether lakh and crore are expected. Outside India, a new
  answer that starts using lakh, crore or Indian digit grouping is flagged for review
- `US$`, `S$`, `SGD`, `dollars`, `euros` and a currency sign after the amount (`50 €`) are read
- A numeric date at the end of a sentence (`on 04/05/2027.`) is now read as a date
- The region is shown in result.json, the HTML report and (when not `IN`) the screen summary
- Plug-in interface version 2 (AnswerHawk Pro 0.4.1 or later)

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
