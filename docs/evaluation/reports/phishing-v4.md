# Phishing Guard V4-E2-HYBRID

## Architecture

- Machine Learning: TF-IDF + Linear SVM V1.
- Deep Learning: Horizon ModernBERT.
- Fine-tuning: LoRA, rank 8, alpha 16.
- Trainable parameters: 540672.
- Training samples: 768.
- Epochs: 2.
- Maximum sequence length: 256 tokens.
- Technical security heuristics.

## Fusion

DL >= 0.9 OR (DL >= 0.5 AND ML_hybrid).

A high DL score alone triggers a warning.
Automatic blocking also requires a strong
V1 phishing classification.

## Comparative benchmark

Test corpus: 2889 emails.

| Metric | V1 | V4 |
|---|---:|---:|
| Accuracy | 84.39% | 96.30% |
| Precision | 93.06% | 98.69% |
| Recall | 59.18% | 90.47% |
| F1-score | 72.35% | 94.40% |
| False positive rate | 2.33% | 0.63% |
| False positives | 44 | 12 |
| False negatives | 407 | 95 |

V4-E2 Deep Learning ROC-AUC: 99.48%.

## Deployment

V4 is enabled by default.

Docker build:

    docker compose -p agentshield build ai-service

Docker startup:

    docker compose -p agentshield up -d

Rollback:

    PHISHING_VERSION=v1 docker compose -p agentshield up -d ai-service

The original Horizon model is downloaded during
the Docker build at its pinned revision.

The trained LoRA adapter and exact V1 SVM
are distributed with the repository.

No phishing model retraining is required.

Inference works offline after image construction.

## Validation

- Local Windows inference: PASS.
- Default Docker Linux build: PASS.
- Offline inference: PASS.
- Model SHA256 integrity: PASS.
- Python dependency check: PASS.
- AES-GCM smoke test: PASS.
- Targeted phishing regression tests: PASS.

## Limitations

The comparative test corpus was reused across versions.
A completely independent external evaluation remains
necessary to establish generalization more rigorously.

The bilingual corpus false positive rate exceeds 2%.

Classification metrics do not measure automatic
blocking performance.

The optional GLiNER dependency configuration and
full application regression remain unvalidated.

The fusion may suppress a V1-only technical alert
when the DL score is below 0.5.

Original Horizon weights are not part of this repository.
