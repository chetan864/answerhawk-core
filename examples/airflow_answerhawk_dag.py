"""Airflow DAG: run every AnswerHawk parity check each night and alert on the result.

Copy to your Airflow dags/ folder. Assumes `pip install answerhawk` on the workers and the check
files in CHECKS. Exit codes: 0 MATCH, 1 DRIFT, 2 REVIEW, 3 INCOMPLETE, 4 setup error.
REVIEW (2) is marked as skipped (a person should look), everything else non-zero fails the task.
Works with Airflow 2.4+ and 3.x. The alert sends the verdict and counts only, never answer text.
"""
from __future__ import annotations

import datetime as dt

from airflow import DAG

try:  # Airflow 3
    from airflow.providers.standard.operators.bash import BashOperator
except ImportError:  # Airflow 2
    from airflow.operators.bash import BashOperator

CHECKS = "/opt/answerhawk/checks"          # folder of parity .yml files
REPORTS = "/opt/answerhawk/reports/{{ ds }}"  # one folder per run date

with DAG(
    dag_id="answerhawk_nightly",
    schedule="0 2 * * *",                  # 02:00 every night
    start_date=dt.datetime(2027, 1, 1),
    catchup=False,
    tags=["answerhawk", "model-risk"],
) as dag:
    BashOperator(
        task_id="parity_checks",
        # Add  --notify "$ANSWERHAWK_WEBHOOK"  (set in the worker's environment) for a Slack/Teams alert.
        bash_command=f"answerhawk run-all {CHECKS} --out {REPORTS} --quiet",
        skip_on_exit_code=2,
    )
