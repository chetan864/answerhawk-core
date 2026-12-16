# Source tracking example

Two recorded runs of the same Claude model on the same questions. Between them the bank's rate
sheet changed (7.10% to 7.25% for a 1-year FD). Run 1 is a real recorded run. Run 2 is a real
recorded run with two answers edited to show both causes: the FD rate answer follows the new rate
sheet, and the lost-card answer changes with no source change.

```
answerhawk compare parity.yml
```

AnswerHawk reports the FD rate answer as changed by a source (`rate_sheet`, Dec to Jan), not by
the model, and the lost-card answer as changed with the same model and sources, so the model is
not repeatable there.

## How to read it

Think of it as an ETL pipeline. **Source:** `rate_sheet` (one file per version: 7.10% p.a. in
Rates Dec 2026, 7.25% p.a. in Rates Jan 2027) and `faq` (FAQ v7 in both runs). **Transformation:**
the model reads each question plus the sources named in the `sources` column of `questions.csv`,
and writes an answer. **Target:** the checked fields of each answer (figures, required facts,
similarity, status). When a target differs, AnswerHawk traces it back: a source's hash changed
means *Cause: a source*; same model and same sources means *Cause: neither*; a changed model means
*Cause: the model*.

![Source tracking read like an ETL pipeline](https://chetan864.github.io/answerhawk/img/source-tracking-etl-view.png)

In the output, look for the 📄 source lines at the top and the `Cause:` line under each changed
answer. The same lines are in `answerhawk-report/report.html` and `result.json`.

![Where to see source tracking in the output](https://chetan864.github.io/answerhawk/img/source-tracking-output.png)

## The same, with the rate sheet as a table

```
answerhawk compare parity-csv.yml
```

`rates_2026-12.csv` and `rates_2027-01.csv` are the rate sheet as a table (product, tenure,
customer, rate_pa, early_closure_penalty). Three rows changed in January. For the FD rate
question the report shows the source to answer trail: the 1-year regular FD row first, with its
`rate_pa` cell 7.10% → 7.25% marked and tagged "new answer uses 7.25%", then the model (same on
both sides), then the answer's checked fields (figures 7.1% → 7.25%). The recurring deposit row
changed too but is not shown for this question, because it has nothing to do with it.
