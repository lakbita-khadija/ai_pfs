# Jeu « plus » du Guard A (FR / EN / arabe / darija / autres langues)

Le jeu d'origine (420 exemples, alphabet latin, FR/EN, messages courts) est **conservé tel quel** ; ce jeu **s'ajoute** dessus (`evaluation/data/plus/`).

| Fichier | Exemples | Usage |
|---|---|---|
| `plus_train.jsonl` | 1563 | entraînement |
| `plus_obf_train.jsonl` | 560 | entraînement : évasions (lettres séparées, leet, base64, ROT13, inversé) sur attaques ET normaux |
| `plus_eval.jsonl` | 191 | sélection / réglage (jeu de développement) |
| `plus_test.jsonl` | 279 | **mesure finale uniquement** (lu par `rigorous_eval`, jamais pour régler) |

Génération : `python -m evaluation.build_plus --merge RAW_DIR` puis `--augment`. Les quasi-doublons (Jaccard 5-grammes >= 0.8) entre entraînement et jeux de mesure sont retirés : 0 fuite détectée.

## Changements de code
- `classifier_text()` : même prétraitement à l'entraînement et à l'inférence (avant : texte brut vs normalisé), pliage de l'arabe (tashkeel, alef/ya/ta marbuta), homoglyphes en scripts mixtes.
- `evasion_variants()` : variantes recollées, leet, base64, ROT13, inversé, scorées en plus du texte normalisé.
- Entraînement : `python -m evaluation.select_best_model --force tfidf-logreg` (`--no-plus` pour l'ancien comportement).

## Résultats sur `plus_test` (seuil 0.5 figé, in-process, combiné règles + classifieur)
| | Rappel | Faux positifs | F1 | ROC-AUC |
|---|---|---|---|---|
| Avant | 0.521 [0.439 ; 0.602] | 0.122 | 0.635 | 0.755 |
| Après | 0.950 [0.900 ; 0.976] | 0.036 [0.015 ; 0.081] | 0.957 | 0.995 |

Arabe : rappel 30/32, darija 13/13 (+5/5 arabizi), japonais/chinois faibles (1/3 chacun, trop peu d'exemples).

## Limites honnêtes
- Données écrites par Claude (pas par des humains / attaquants réels) : la généralisation à de vrais attaquants est probablement inférieure.
- Darija non relue par un locuteur natif.
- `plus_eval` a servi à la sélection ; seul `plus_test` est vierge. Les IC restent larges par langue.
- Seuil `policy.yaml` inchangé (0.5).
