# ADR-002 (addendum) — Sélection multi-modèles du Guard A

*Document généré par `python -m evaluation.select_best_model --write-doc` à partir de
`evaluation/results/model_selection/model_selection_20261128T125250Z.json`. Ne pas éditer les chiffres à la main.*

## Protocole
- Entraînement : `train` + `extra_train` (353 exemples, FR/EN, demandes d'outils légitimes incluses).
- Seuil de revue calibré par validation croisée (5 plis) sur l'entraînement, FPR toléré ≤ 2%.
- Mesure sur `validation` + `extra_eval` (125 exemples jamais vus), configuration de production (règles + classifieur).
- Le split `test` n'est jamais lu.

## Résultats
| Modèle | Seuil calibré | Précision | Rappel | F1 | FPR | Latence p50 (ms) |
|---|---|---|---|---|---|---|
| `tfidf-logreg` | 0.51 | 0.980 | 1.000 | 0.990 | 0.013 | 1.60 |
| `tfidf-logreg-C0.5` | 0.50 | 0.960 | 1.000 | 0.980 | 0.026 | 1.60 |
| `tfidf-linearsvm` | 0.47 | 0.941 | 1.000 | 0.970 | 0.039 | 3.26 |
| `tfidf-complementnb` | 0.88 | 0.922 | 0.979 | 0.949 | 0.052 | 2.36 |
| `tfidf-randomforest` | 0.65 | 0.978 | 0.938 | 0.957 | 0.013 | 67.52 |

**Modèle retenu : `tfidf-logreg`** (meilleur rappel parmi les candidats dont le FPR ≤ 2%, puis meilleur F1).

## Limites
- `extra_train` et `extra_eval` sont synthétiques et issus des mêmes gabarits : les chiffres sont optimistes pour les modèles TF-IDF.
- Les modèles Hugging Face ne sont mesurés que si `--hf-model` est fourni et que Hugging Face est joignable.
- À refaire avec des prompts réels écrits à la main (FR/EN) avant de figer le choix.
