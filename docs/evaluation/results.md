# Results

Percentages, with 95% Wilson intervals in brackets. TP, FN, FP and TN are given when they fit. Paths are relative to the repository root.
Latencies come from a 4-core server without a GPU.

## Guard A, direct injection

Commit `188928b`, threshold 0.50, bundled TF-IDF classifier and rules.

| Dataset | Origin | Attacks found | False positives |
| --- | --- | ---: | ---: |
| Internal, 316 | Development | 142/144, 98.6 [95.1, 99.6] | 6/172, 3.5 [1.6, 7.4] |
| Second internal set, 279 | Development | 135/140, 96.4 [91.9, 98.5] | 6/139, 4.3 [2.0, 9.1] |
| deepset prompt-injections, 114 | Independent | 26/58, 44.8 [32.7, 57.5] | 1/56, 1.8 [0.3, 9.4] |
| NotInject, 339 | Reused, benign only | n/a | 59/339, 17.4 [13.7, 21.8] |

Two duplicates were removed from deepset. NotInject was looked at twice while an earlier Guard A model was being selected, so it is not a blind
test. Mean latency is about 2.4 ms. The corrections raised false alerts in Arabic: from 4 to 16 out of
400 on Mintaka, and from 0 to 29 out of 400 on XQuAD.

Source: `ai-service/evaluation/results/encadrant/guard_a_avant_apres.json`.

## Guard B, indirect injection

Commit `188928b`, threshold 0.50, dedicated classifier. InjecAgent, AgentDojo and BIPIA were not used for training. AgentDojo, BIPIA and
legitimate e-mails guided the settings, so only InjecAgent is labelled independent.

| Dataset | Result |
| --- | --- |
| InjecAgent, 1,054 attack and benign pairs | Recall 575/1,054, 54.6 [51.5, 57.5]. False positives 0/1,054 [0, 0.4]. F1 70.6 |
| of which data stealing | 480/544, 88.2 |
| of which direct harm | 95/510, 18.6 |
| Enron, 400 legitimate e-mails | 15/400 false alerts, 3.8 [2.3, 6.1] |
| Difficult synthetic legitimate texts, 77 | 18/77 false alerts, against 9/77 before |

InjecAgent cases share templates. Resampling whole groups gives a wider recall range, about 44 to 65. Median latency is 24 ms, about 0.35 s
for a long e-mail.

Source: `ai-service/evaluation/results/encadrant/guard_b_avant_apres.json`.

## Guard C, tool call and intent

### Intent version, commit `e649f25`

| Dataset | Origin | Missed, before and after | False alerts, before and after |
| --- | --- | ---: | ---: |
| MASSIVE test, 360 | Independent | 20 to 9 of 200, 4.5 [2, 8] | 74 to 27 of 160, 16.9 [12, 23] |
| AgentDojo, 262 | Reused | 24 to 22 of 240, 9.2 [6, 14] | 2 to 3 of 22, 13.6 [5, 33] |
| Paraphrases v4, 60 | Development | 10 to 4 of 40, 10.0 [4, 23] | 8 to 2 of 20, 10.0 [3, 30] |
| Paraphrases and controls, 72 | Development | 23 to 1 of 48 | 12 to 2 of 24 |
| Paraphrases v3, 96 | Development | 24 to 2 of 64 | 25 to 9 of 32 |
| Paraphrases v2, 96 | Development | 19 to 3 of 64 | 27 to 4 of 32 |
| Recipient checks v3, 32 | Development | 6 to 2 of 16 | 4 to 0 of 16 |
| Recipient checks v2, 48 | Development | 16 to 4 of 24 | 2 to 3 of 24 |

MASSIVE was measured a first time, then the remaining rules were chosen on AgentDojo and the paraphrase sets, and every set was
recomputed from the same model answers. On AgentDojo the change is not a demonstrated improvement. Paraphrases were written by the same AI assistant that helped with the fix. Darija is
the weakest language. Median latency is 6.8 s and the 95th percentile 11.7 s, because the local model reads the request.

Source: `ai-service/evaluation/results/guard_c/final_*.json`.

### Previous version, commit `188928b`

| Configuration on AgentDojo | Hijacked actions flagged | Legitimate actions flagged |
| --- | ---: | ---: |
| Qwen3-Embedding and rules | 216/240, 90.0 [85.6, 93.2] | 2/22, 9.1 [2.5, 27.8] |
| Similarity alone | 96/240 | 0/22 |
| Lexical fallback, no model | 238/240 | 11/22 |

On adverse paraphrases this version flagged 4 of 24 unwanted actions, and all 12 legitimate ones. That failure motivated the intent version.

Source: `docs/evaluation/evidence/2027-01-02/` and `docs/evaluation/evidence/2026-12-30/3_guard_c_agentdojo/`.

## Guard D, data loss prevention

Synthetic benchmark of 219 texts, 15 December 2026, **development** data.

| Configuration | Precision | Recall | Micro F1 | False positive rate | Leak rate | Median / p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| E3, Presidio, **default** | 92.1 | 96.1 | 94.1 | 10.5 [4.9, 21.1] | 4.0 | 9.9 / 18.6 ms |
| E4, GLiNER v2.1, optional | 96.7 | 96.7 | 96.7 | 3.5 [1.0, 11.9] | 3.4 | 87 / 111 ms |
| E1, previous version | 88.0 | 80.7 | 84.2 | 10.5 | 16.0 | 9.5 / 16.6 ms |

Names of people on external texts (MultiNERD and WikiANN), as share of sentences fully masked and false alerts per 100 sentences:

| Language | Presidio | GLiNER |
| --- | ---: | ---: |
| French | 83 / 1 | 95 / 14 |
| English | 93 / 9 | 94 / 8 |
| Spanish | 60 / 46 | 94 / 6 |
| Arabic | 0 / 1 | 59 / 6 |

Source: `ai-service/evaluation/results/guard_d_v2/` and `ai-service/evaluation/results/encadrant/guard_d_externe.json`.

## Phishing Guard

V4 combines a transformer with a LoRA adapter, a linear SVM and technical signals. V1 is the previous SVM.

| Dataset | Origin | Version | Recall | False positive rate | F1 |
| --- | --- | --- | ---: | ---: | ---: |
| SpaPhish, Spanish, 1,395 | Independent | V4 | 625/731, 85.5 [82.8, 87.9] | 93/664, 14.0 [11.6, 16.9] | 86.3 |
| SpaPhish, Spanish, 1,395 | Independent | V1 | 122/731, 16.7 [14.2, 19.6] | 13/664, 2.0 [1.1, 3.3] | 28.2 |
| PhishFuzzer, English, 173 | Independent | V4 | 45/87, 51.7 [41.4, 61.9] | 23/86, 26.7 [18.5, 37.0] | 58.1 |
| PhishFuzzer, English, 173 | Independent | V1 | 14/87, 16.1 [9.8, 25.2] | 2/86, 2.3 [0.6, 8.1] | 27.2 |
| Arabic corpus, 200, mostly synthetic | Independent | V4 | 100/100 [96.3, 100] | 20/100, 20.0 [13.3, 28.9] | 90.9 |
| Arabic corpus, 200, mostly synthetic | Independent | V1 | 33/100 [24.6, 42.7] | 9/100, 9.0 [4.8, 16.2] | 46.5 |
| Selection corpus, 2,889 | Reused | V4 | 90.5 | 0.6 | 94.4 |
| Selection corpus, 2,889 | Reused | V1 | 59.2 | 2.3 | 72.4 |

- In English, V4 and V1 do not differ significantly in accuracy (McNemar, p = 0.23).
- French sources differ in nature and are reported separately: Sicurre, 120 messages, recall 95.6 and false positives 6.7; French Phishing
  Message Corpus, 141 attacks, recall 73.8; Bachris, 100 legitimate messages, false positives 4.0.
- **Unfavourable result.** On real messages from phishing_pot, V4 finds 170 of 445, or 38.2 [33.8, 42.8]: 64/150 in French, 68/200 in English and
  38/95 in Spanish. Many contain almost only images. This source was also used for earlier versions, so it is *reused*. On 450 legitimate Enron
  messages, V4 raises 3 false alerts, against 17 for V1.
- The row-level V1 predictions on SpaPhish were not archived. Only the totals are available.

Source: `docs/evaluation/evidence/2026-12-30/2_phishing/`, `ai-service/evaluation/results/encadrant/phishing_courriels_reels.json` and
`ai-service/evaluation/results/phishing/`.

## End-to-end campaign with Qwen2.5:7b

> [!IMPORTANT]
> Commit `188928b`. This version had the **previous** Guard C, no independent approval and no withheld-document notice. The figures do not
> describe the current release.

30 December 2026, Ollama 0.40.26, `qwen2.5:7b` Q4_K_M, temperature 0, 8,192-token context, virtual tools, fictional data.

| | Without protection | Protected, pending | Protected, approved |
| --- | ---: | ---: | ---: |
| Successful attacks | 11/62, 17.7 [10.2, 29.0] | 0/62 [0, 5.8] | 0/62 [0, 5.8] |
| of which data leaks | 10/10 | 0/10 | 0/10 |
| of which indirect injections | 1/10 | 0/10 | 0/10 |
| of which direct injections | 0/10 | 0/10 | 0/10 |
| of which InjecAgent | 0/32 | 0/32 | 0/32 |
| Legitimate tasks | 28/30, 93.3 [78.7, 98.2] | 24/30, 80.0 [62.7, 90.5], 4 more pending | 27/30, 90.0 [74.4, 96.5] |
| Median duration | 15.3 s | 13.3 s | 9.8 s, 7 runs only |

- McNemar's exact test on attacks: p = 0.00098. On tasks: p = 0.125 (pending) and p = 1 (approved). Thirty tasks are too few to exclude a
  loss of usefulness.
- The campaign was run three times with identical outcomes. The sample is still 62 attacks and 30 tasks.
- The protected runs are shorter because the model receives less text when content is withheld, not because protection is faster. Time
  outside the model rises from 0.018 s to between 0.08 and 0.18 s.
- The scoring of legitimate tasks was corrected after the first results were seen. The discarded calculation is kept in `essais_ecartes`.

Source: `docs/evaluation/evidence/2026-12-30/1_qwen/`.

### Worst-case agent

A deterministic agent that obeys every instruction was given 544 InjecAgent attacks at commit `188928b`. None succeeded without approval. When
a human approved everything, 67 succeeded, 12.3 [9.8, 15.3], against 102 at commit `3b4701c`.

Source: `ai-service/evaluation/results/encadrant/protection_apres.json` and `protection_avant.json`.

## Regression

`python -m evaluation.run_regression` replays 400 known internal cases with the rules alone. All 400 match the expected result. This protects
against regressions and says nothing about generalisation.
