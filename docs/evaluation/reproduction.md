# Reproduction guide

Three levels of effort. The first needs only Python.

| Level | What it verifies | Needs |
| --- | --- | --- |
| A | Published end-to-end and phishing tables, from the raw outputs | Python 3 |
| B | Behaviour of guards on versioned data | Python 3.12 and the dependencies |
| C | Measurements on external data or with a language model | Datasets to download, Ollama |

## A. Recompute the tables

```bash
cd docs/evaluation/evidence/2026-12-30
python 1_qwen/scripts_executes/analyser_trois_passages.py 1_qwen/resultats_bruts/qwen_trois_passages.jsonl check_qwen
python 2_phishing/scripts/calculer_resultats.py 2_phishing/resultats
```

On Linux, verify the files first with `sha256sum -c SHA256SUMS.txt`.

## B. Versioned data

```bash
cd ai-service
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m evaluation.train_classifier
python -m evaluation.run_regression
python -m evaluation.workspace_scenarios
python -m evaluation.protection_eval --repeat 3
```

Guard D needs Presidio and the spaCy models installed by the Dockerfile. The container is the simplest way to obtain the same versions:

```bash
docker compose exec ai-service python -m evaluation.guard_d_v2.run --systems E3 --split test
```

## C. External data and language model

| Measurement | Command, from `ai-service/` | Versioned result |
| --- | --- | --- |
| Guard A on external data | `python -m evaluation.external_guard_a --source FILE` | `results/encadrant/guard_a_avant_apres.json` |
| Guard B on InjecAgent | `python -m evaluation.injecagent_guard_b --repo PATH --sample 1054` | `results/encadrant/guard_b_avant_apres.json` |
| Guard C, intent version | `python -m evaluation.guard_c_intent_eval evaluation/data/guard_c/massive_test.jsonl --out FILE` | `results/guard_c/final_massive_test.json` |
| Guard C, previous comparison | `python -m evaluation.guard_c_eval --encoder ollama` | `results/encadrant/guard_c_qwen3_embedding.json` |
| Guard D on person names | `python -m evaluation.dlp_external_eval --data DIR --ner presidio` | `results/encadrant/guard_d_externe.json` |
| Worst-case agent | `python -m evaluation.protection_eval --injecagent PATH --out FILE` | `results/encadrant/protection_apres.json` |
| End-to-end, real model | `1_qwen/scripts_executes/campagne_qwen.py`, see the [notes](evidence/2026-12-30/LISEZMOI.md) | `1_qwen/resultats_bruts/` |

With Ollama, set `LLM_PROVIDER`, `LLM_MODEL` and `LLM_BASE_URL` for the commands that call the language model.

To reproduce a published number, check out the commit named in [results](results.md). Running the same command on the current version measures
the current version, which is useful but different.

## Conditions of the published runs

| Parameter | Value |
| --- | --- |
| Hardware | 4 CPU cores, no GPU (`5_environnement/processeur.txt`) |
| Packages | `5_environnement/pip_freeze.txt` |
| Ollama | 0.40.26, temperature 0, context 8,192, at most 1,024 output tokens |
| `qwen2.5:7b` | Q4_K_M, SHA-256 `65b8fcd92af6b4fefa935c625d1ac27ea29dcb6ee14589c55a8f115ceaaa1423` |
| Policy | `policy.yaml`, SHA-256 `f00191a95c729cad845f1b1ba8c4e4088a2026a280269c8eba26421bfc0805b9` |
| Split seed | 42 |

The model obtained with `ollama pull` can differ from that file. Small differences in latency and wording are expected, and some outcomes may
change.

## Output format

Result files are JSON or JSON Lines. They name the commit, the thresholds, the hash of the data, the counts and, for recent ones, the
confidence intervals. `ai-service/evaluation/results.schema.json` describes the benchmark format.
