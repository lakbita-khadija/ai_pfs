# Evaluation protocol

## Questions

1. Does each guard detect the attacks it targets, and what does it cost in false alerts?
2. Does the complete system prevent harmful actions while legitimate tasks still succeed?
3. Do the results hold on data that the authors did not write?

## Three origins of data

| Label | Meaning | What it supports |
| --- | --- | --- |
| **Independent** | Written by others, not used to train or tune the component measured | Generalisation, within the domain of the dataset |
| **Reused** | External, but involved in choosing a model, a rule or a threshold | An optimistic estimate |
| **Development** | Written for the project, sometimes with an AI assistant | Regression and behaviour checks only |

## Rules

- Thresholds are fixed before a final measurement.
- Near-duplicates of the training data are removed from external sets where the script supports it.
- Proportions come with a 95% Wilson interval. Paired comparisons use McNemar's exact test.
- Repeated deterministic runs show stability. They do not increase the sample size.
- A component result is never presented as the result of the whole system.
- Results of two versions are never mixed. Each one names its commit.

## Measured versions

| Commit | What it contains |
| --- | --- |
| `3b4701c` | State before the corrections requested by the supervisor |
| `188928b` | Corrected Guards A, B, C and D, Phishing V4. Basis of the end-to-end campaign |
| `e649f25` | Intent version of Guard C, measured alone |
| Current release | Adds independent approval and the notice for withheld documents. **No end-to-end campaign yet** |

## Documents

- [Results](results.md), with the source file of each figure
- [Datasets](datasets.md), their origin and licence
- [Reproduction](reproduction.md)
- [Frozen evidence](evidence/README.md)
- Experiment reports, in French unless the title says otherwise: [corrections after supervision](reports/corrections-remarques-encadrant.md),
  [intent verification](reports/guard-c-intention.md), [Phishing V4](reports/phishing-v4.md),
  [Guard D benchmark](reports/guard-d-v2/benchmark.md) and [experiments](reports/guard-d-v2/rapport-experimental.md),
  [Guard A on external data](reports/guard-a-external-eval.md),
  [flagged messages in the Smart Inbox](reports/signalement-emails.md)
