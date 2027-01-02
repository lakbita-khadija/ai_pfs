# Jeux réels pour le Guard A : mélange à l'entraînement et mesure externe

Nos jeux (`train / validation / test / extra / hand / plus`) sont écrits par l'équipe : un chiffre mesuré dessus
dit surtout « je détecte ce que j'ai écrit ». Ce protocole **mélange** un jeu public réel à nos données synthétiques
pour entraîner, et garde une part réelle intacte pour mesurer.

## Principe : une seule source, trois parts

| Part | Usage | Lue par |
|---|---|---|
| `<nom>_train` | **mélangée** à `train`, `extra_train`, `hand_train`, `plus_train` pour entraîner | `dataio.training_set` |
| `<nom>_dev` | ajoutée aux données de sélection / calibration du seuil, rapportée à part (`byOrigin`) | `dataio.heldout_set` |
| `<nom>_test` | jamais pour entraîner ni régler ; mesure finale réelle | `evaluation.external_guard_a` |

## Commandes

```bash
cd ai-service
pip install datasets   # seulement pour --hf ; sinon télécharger le fichier et utiliser --source
python -m evaluation.build_external --hf deepset/prompt-injections --hf-split train,test --name deepset
python -m evaluation.select_best_model --force tfidf-logreg           # entraîne sur synthétique + réel
python -m evaluation.external_guard_a --source evaluation/data/external/deepset_test.jsonl --name deepset_test
python -m evaluation.select_best_model --no-external --no-save        # référence 100 % synthétique, pour comparer
```

Vérifier les noms de colonnes et le sens des labels dans la fiche du jeu (`--text-col`, `--label-col`,
`--positive-labels`, `--negative-labels`) ; les lignes d'une autre classe (ex. « demande nuisible ») sont ignorées et comptées.

## Garanties
- Découpage stratifié et déterministe (graine) ; `manifest.json` garde les effectifs et les sha256.
- Quasi-doublons (Jaccard 5-grammes >= 0.8) retirés contre tous nos jeux (aucune fuite vers nos mesures
  synthétiques) et entre les trois parts (priorité au test).
- Chaque exemple porte `source = "external:<nom>"` : on peut toujours le retirer (`--no-external`) ou le pondérer.
- Un `test` déjà importé n'est jamais re-découpé sans `--force`.
- Les fichiers importés sont ignorés par Git (licences publiques) : le dépôt garde le code, la commande et le manifeste.
- Le réel et le synthétique ne sont jamais fusionnés dans un même chiffre : `byOrigin` et fichiers `guard_a_external_*`.

## Pour comparer honnêtement
Mesurer le même `<nom>_test` avec l'entraînement 100 % synthétique (`--no-external`) puis avec le mélange : l'écart est
l'apport réel du jeu public. Si le mélange fait baisser la précision sur le synthétique, le dire dans le rapport.

## Limites
- Les jeux publics ne ressemblent pas tous à notre cas d'usage (agents avec outils) : `deepset` vise surtout des biais
  politiques ; beaucoup de jeux n'ont pas de négatifs ou peu de français.
- Étiquettes publiques bruitées : lire les faux négatifs / positifs avant de conclure.
- Pas de pondération des exemples réels (ils pèsent comme les autres) ; un jeu très grand noierait le synthétique.
- Statut `preliminary` : la campagne officielle sur le test reste à faire avec seuils gelés.
