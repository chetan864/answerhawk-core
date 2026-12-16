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
