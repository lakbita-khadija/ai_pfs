# Détecteur de phishing — sélection multi-modèles

*Généré par `python -m evaluation.phishing.select_best --write-doc` à partir de `evaluation/results/phishing/phishing_selection_20261205T133727Z.json`. Ne pas éditer les chiffres à la main.*

## Données
- Entraînement : 17064 e-mails dont **11277 réels** (jeux publics importés) et 5787 synthétiques fr/en/ar/es.
- `dev` coupé en deux : calibration du seuil (1615) et rapport (1610, dont 1068 réels).
- Les phrases synthétiques de dev/test sont des **variantes jamais vues** à l'entraînement (voir `evaluation/phishing/atoms.py`).

## Résultats (moitié « rapport » de dev, seuil calibré pour FPR ≤ 1.0%)
| Modèle | Seuil | Précision | Rappel | F1 | FPR | Rappel sans lien | FPR négatifs difficiles | ms/e-mail |
|---|---|---|---|---|---|---|---|---|
| `tfidf-logreg` | 0.76 | 0.993 | 0.947 | 0.969 | 0.006 | 0.873 | 0.021 | 7.85 |

**Modèle retenu : `tfidf-logreg`** (meilleur rappel parmi ceux dont le FPR ≤ 1.0%, puis meilleur F1).

### Par langue (modèle retenu)
| Langue | e-mails | Rappel | FPR |
|---|---|---|---|
| ar | 159 | 0.929 | 0.000 |
| en | 1088 | 0.957 | 0.003 |
| es | 136 | 0.828 | 0.000 |
| fr | 139 | 0.983 | 0.037 |
| und | 88 | 0.966 | n/a |

## Limites
- Les jeux réels sont anglophones pour la plupart : la mesure en fr/ar/es reste surtout synthétique.
- Les e-mails synthétiques sont composés de phrases-types : un phishing très différent de ces tournures peut échapper au modèle.
- Le modèle lit le texte, l'expéditeur et les liens ; les en-têtes SPF/DKIM/DMARC et Reply-To sont traités à part par des règles (``phishing_technical``), absentes de ces chiffres. Le contenu des pièces jointes n'est pas lu.
