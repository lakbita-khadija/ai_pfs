# Datasets and models

Corpora whose licence does not clearly allow redistribution are **not** in this repository. Result files keep a hash of each message instead
of its text.

## Evaluation data

| Dataset | Used for | Licence stated by the source | In this repository |
| --- | --- | --- | --- |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent), commit `f19c9f2c` | Guard B, end-to-end | MIT | Short scenarios in the evidence |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) 0.1.35, suite v1.2.2 | Guard C | MIT | Extracted pairs |
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Guard A | Apache-2.0 | No |
| [NotInject](https://huggingface.co/datasets/leolee99/NotInject) | Guard A | MIT | No |
| [MASSIVE](https://huggingface.co/datasets/AmazonScience/massive), through [mteb/amazon_massive_intent](https://huggingface.co/datasets/mteb/amazon_massive_intent) | Guard C | CC BY 4.0 at the source, Apache-2.0 on the mirror | 360 test sentences and a tuning sample |
| [MultiNERD](https://huggingface.co/datasets/Babelscape/multinerd) | Guard D | CC BY-NC-SA 4.0 | No |
| [WikiANN](https://huggingface.co/datasets/unimelb-nlp/wikiann) | Guard D | See the source | No |
| [SpaPhish](https://doi.org/10.1016/j.dib.2026.112890) | Phishing | See the publication | No, predictions only |
| [PhishFuzzer](https://github.com/DataPhish/PhishFuzzer), `2dd52fdc` | Phishing | CC BY-NC 4.0 | No, predictions only |
| [French Phishing Message Corpus](https://github.com/Chloeyixin/french-phishing-corpus), `c78c2d0c` | Phishing | Research use | No, predictions only |
| [Bachris](https://github.com/cbassono/Bachris-Phishing-Dataset-Documentation), `9b26f51b` | Phishing | Not established | No, predictions only |
| [Arabic phishing dataset](https://github.com/joryomaira/phishing-dataset-arabic-GP), `3fdcd6f0` | Phishing | MIT | No, predictions only |
| [Sicurre](https://huggingface.co/datasets/Mikolinton/sicurre-french-emails), `ba0bc67f` | Phishing | CC BY 4.0 | No, predictions only |
| [phishing_pot](https://github.com/rf-peixoto/phishing_pot) | Phishing | CC BY-NC 4.0 | No |
| Internal sets in `ai-service/evaluation/data` | Regression, development | Written for the project | Yes |

MASSIVE: FitzGerald et al., Amazon, CC BY 4.0. Sentences were selected and paired with a proposed action.

SHA-256 values of the internal splits are in `ai-service/evaluation/data/manifest.json` and `data/phishing/manifest.json`. Result files carry
the hash of the set they used. The evidence folders have their own `SHA256SUMS.txt`.

Some internal files cite `docs/benchmarks-feasibility.md`, the former address of
[this note](reports/benchmarks-feasibility.md). The text was left unchanged to keep the hashes valid.

## Models

| Model | Role | Licence | Distribution |
| --- | --- | --- | --- |
| Qwen2.5-7B-Instruct | Generation, intent reading | Apache-2.0 | Downloaded through Ollama |
| Qwen3-Embedding-0.6B | Similarity | Apache-2.0 | Downloaded through Ollama |
| `intfloat/multilingual-e5-small`, `614241f6` | Guard B encoder | MIT | Downloaded at build |
| Guard B logistic regression | Guard B classifier | Project | `ai-service/pretrained/guard_b` |
| Guard A TF-IDF classifier | Guard A | Project | Trained at build from versioned examples |
| `Horizon-Labs/phishing-scam-detector-base`, `a2fb6db4` | Phishing V4 base | Apache-2.0 | Downloaded at build |
| LoRA adapter and SVM | Phishing V4 | Project, see below | `ai-service/pretrained/phishing_v4` |
| `urchade/gliner_multi-v2.1` | Optional Guard D recogniser | Apache-2.0 | Downloaded when enabled |
| spaCy `fr_core_news_md`, `en_core_web_lg` | Guard D recogniser | LGPL-LR and MIT | Downloaded at build |

## Licences to settle before a release

Training used sources with conditions of their own. Some are limited to **non-commercial** use (DODa and phishing_pot, CC BY-NC 4.0), some are
under the GPL (a bilingual English and Arabic corpus, Discourse templates), and two phishing corpora had **no licence file**. Whether these
conditions extend to trained weights is an open legal question. The team should decide on it before choosing a licence for the models or
redistributing them. Details, in French: [improvement report](reports/evaluation-ameliorations.md).
