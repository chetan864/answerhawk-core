#!/usr/bin/env bash
# Run every AnswerHawk parity check and keep a dated report folder.
# crontab -e, then add (02:00 every night):
#   0 2 * * * /opt/answerhawk/answerhawk-nightly.sh >> /var/log/answerhawk.log 2>&1
# Exit codes: 0 MATCH, 1 DRIFT, 2 REVIEW, 3 INCOMPLETE, 4 setup error.
set -uo pipefail
CHECKS=/opt/answerhawk/checks
OUT=/opt/answerhawk/reports/$(date +%Y-%m-%d)
NOTIFY=()
# Verdict-only alert to Slack or Teams; keep the address in a root-only file, not here.
if [[ -r /etc/answerhawk/webhook ]]; then NOTIFY=(--notify "$(cat /etc/answerhawk/webhook)"); fi

/opt/answerhawk/venv/bin/answerhawk run-all "$CHECKS" --out "$OUT" --quiet "${NOTIFY[@]}"
code=$?
# Optional retention: delete AnswerHawk report folders older than 180 days (choose your own period).
# /opt/answerhawk/venv/bin/answerhawk purge /opt/answerhawk/reports --older-than 180 --yes
echo "$(date -Is) answerhawk run-all exit $code, report $OUT/summary.html"
exit $code
