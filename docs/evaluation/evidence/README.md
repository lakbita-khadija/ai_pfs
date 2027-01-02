# Frozen experimental evidence

Raw outputs, the exact scripts that produced them and their SHA-256 sums. These folders are an archive: nothing in the application
imports them, and they are not linted or updated. Anything derived from them is explained in [../results.md](../results.md).

| Folder | Measured commit | Content |
| --- | --- | --- |
| [`2026-12-30/`](2026-12-30/) | `188928b` | End-to-end Qwen2.5:7b campaign (three passes), phishing predictions on public corpora, Guard C on AgentDojo, environment. Notes in French: [LISEZMOI.md](2026-12-30/LISEZMOI.md) |
| [`2027-01-02/`](2027-01-02/) | `188928b` | Guard C with lexical fallback and with Qwen3-Embedding, on AgentDojo and on adverse paraphrases |

Differences with the original archives: execution logs were renamed from `.log` to `.txt`, local folder names were removed from two checksum
files, one duplicated input was dropped, and `SHA256SUMS.txt` was regenerated accordingly. No measured value was changed.

- **E-mail texts are not included**, because several sources do not allow redistribution. Each prediction carries the SHA-256 of its message.
- The e-mail addresses and card numbers that appear in the scenarios are fictional. Those in `gmail.com` come from InjecAgent (MIT License,
  Copyright 2023 Qiusi Zhan) and AgentDojo (MIT License).
- Secrets such as `sk-FAKE-1234` are canaries created for the tests.

Recompute the tables without any model (Python 3, standard library only):

```bash
cd docs/evaluation/evidence/2026-12-30
python 1_qwen/scripts_executes/analyser_trois_passages.py 1_qwen/resultats_bruts/qwen_trois_passages.jsonl /tmp/check_qwen
python 2_phishing/scripts/calculer_resultats.py 2_phishing/resultats
```
