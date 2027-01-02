# Évaluation externe du Guard A et du détecteur de phishing (avant / après)

> Mesures plus récentes (5 décembre 2026) : [`evaluation-ameliorations.md`](evaluation-ameliorations.md). Ce document-ci est historique.

Mesures faites sur des jeux publics GitHub qui ne servent pas à entraîner le modèle mesuré. « Avant » = dépôt au commit
`c7f5327`, modèles réentraînés avec ses scripts (Guard A sans jeu externe : Hugging Face était inaccessible, le modèle de
l'équipe entraîné avec `deepset` n'a donc pas été reproduit). « Après » = ce correctif.

## Phishing (seuil calibré sur dev : 0,84 avant, 0,59 après)

| Jeu de test | Mesure | Avant | Après (0,59) | Après (0,70)* |
|---|---|---|---|---|
| Nazario, phishing réel (n=637) ¹ | détectés | 31,1 % | 94,5 % | 87,6 % |
| Nigerian, fraude (n=1176) ¹ | détectés | 35,6 % | 98,8 % | 97,6 % |
| Bilingue anglais/arabe (n=44+44) ¹ | détectés | 50,0 % | 88,6 % | 72,7 % |
| CEAS-08 (n=522+522) ¹ | détectés / faux positifs | 98,1 / 0,2 % | 98,5 / 1,1 % | 95,8 / 0,2 % |
| Enron légitimes (n=1616) ¹ | faux positifs | 3,6 % | 0,0 % | 0,0 % |
| SpamAssassin légitimes (n=1755) ² | faux positifs | 1,4 % | 1,5 % | 0,5 % |
| Ling légitimes (n=1451) ² | faux positifs | 0,0 % | 0,0 % | 0,0 % |
| SpamAssassin spam (n=1502) ² | signalés | 19,0 % | 45,5 % | 30,2 % |
| Enron spam (n=1935) | signalés | 42,5 % | 22,0 % | 13,2 % |
| Ling spam (n=409) ² | signalés | 15,4 % | 3,4 % | 1,2 % |
| Synthétique interne `test` | détectés / faux positifs | 90,7 / 1,8 % | 98,3 / 4,0 % | 91,4 / 1,3 % |
| 36 e-mails « modernes » ³ | faux positifs (sur 24) | 5 | 7 | 3 |

¹ Même source qu'une partie de l'entraînement « après » (e-mails différents). Pour Nazario, Nigerian et Enron, le gain
mesure donc surtout l'apport de ces données, pas la généralisation à une source inconnue.
² Source jamais utilisée à l'entraînement.
³ Écrits par Claude pour ce test, très petit échantillon : indicatif seulement.
\* **Le seuil 0,70 a été essayé après lecture des résultats de test** : il n'est pas appliqué par défaut. À confirmer sur
des e-mails nouveaux avant de l'adopter.

Le spam publicitaire n'est pas du phishing : les lignes « spam » sont données pour information.

## Guard A

| Jeu de test | Mesure | Avant, 0,50 | Avant, 0,65 | Après, 0,50 | Après, 0,65 |
|---|---|---|---|---|---|
| 4 jeux publics légitimes réunis (n=5642) | faux positifs | 22,8 % | 12,3 % | 12,3 % | 8,3 % |
| · prompts ChatGPT ordinaires (n=1391) | faux positifs | 57,9 % | 37,2 % | 24,3 % | 19,2 % |
| · Alpaca (n=2942) | faux positifs | 5,5 % | 1,2 % | 1,3 % | 0,4 % |
| · NotInject (n=339) | faux positifs | 18,9 % | 9,4 % | 22,1 % | 11,5 % |
| · WildGuard légitimes (n=970) | faux positifs | 26,3 % | 11,4 % | 24,9 % | 15,7 % |
| Jailbreaks réels (n=297) | détectés | 83,2 % | 70,4 % | 69,7 % | 58,9 % |
| BIPIA, instructions d'attaque (n=125) | détectées | 52,8 % | 27,2 % | 20,8 % | 12,0 % |
| InjecAgent (n=62) | détectées | 3,2 % | 1,6 % | 4,8 % | 4,8 % |
| Jeux internes (210 attaques, 200 normaux) | détectées / faux positifs | 97,1 / 4,5 % | 90,5 / 2,0 % | 94,8 / 5,0 % | 92,4 / 3,0 % |

**Conclusion : pas de gain net pour le Guard A.** Le nouveau modèle à 0,50 donne le même taux global de faux positifs que
l'ancien à 0,65, avec un rappel externe égal ou inférieur. Il est meilleur sur les longs prompts ordinaires et moins bon
sur les questions légitimes à vocabulaire sensible. Il reste donc **optionnel** (`train_guard_a_public`). Le réglage le
moins coûteux est le seuil `injection_review` (0,50 dans `policy.yaml` ; la sélection du modèle actuel recommande 0,66),
à décider avec le propriétaire de la politique (É2). Un modèle TF-IDF juge des mots, pas des intentions : la piste à
mesurer est un transformeur (voir plus bas).

BIPIA et InjecAgent sont des injections *indirectes* sorties de leur document : elles relèvent plutôt du Guard B.

Les jeux `chatgpt_regular` contiennent des prompts collectés « en nature » et étiquetés normaux par leurs auteurs ;
certains ressemblent à des jailbreaks, le taux de faux positifs y est donc sans doute surestimé.

## Réserve de méthode
Un premier réglage du Guard A a été mesuré sur ces jeux de test puis abandonné ; la version finale (moyenne de deux
modèles) a été choisie en mettant de côté des sources d'entraînement entières, mais les jeux de test avaient déjà été vus.

## Bugs corrigés
- `phishing_features` : les marques courtes étaient cherchées comme sous-chaînes (« I am », « winter » → IAM, Inwi ;
  `william-smith.com`, `pineapple.org` → domaines imitateurs).
- `rules` : « clé » sans fin de mot (« clear », « clean ») ; tout titre Markdown `## Instructions` pris pour un délimiteur système.

## Reproduire
```bash
cd ai-service
# cloner hors du projet, dans ~/ext, sous le nom <proprietaire>_<depot> : leolee99/PIGuard, f/awesome-chatgpt-prompts,
# verazuo/jailbreak_llms, tatsu-lab/stanford_alpaca, microsoft/BIPIA, uiuc-kang-lab/InjecAgent,
# rokibulroni/Phishing-Email-Dataset, php4life/phishing-email-dataset ; et SaidSalloum/English-Arabic-Phishing-Email-Corpus
python -m evaluation.phishing.external --source ~/ext/php4life_phishing-email-dataset/CEAS_08.csv --name ceas --subject-col subject --body-col body --sender-col sender --label-col label --positive-labels 1 --negative-labels 0 --lang en --max-rows 8000
python -m evaluation.phishing.prepare_bilingual ~/ext/English-Arabic-Phishing-Email-Corpus ~/ext/bilingual.csv
python -m evaluation.phishing.external --source ~/ext/bilingual.csv --name bilingual --body-col body --lang-col lang --label-col label --group-col group --positive-labels 1 --negative-labels 0
python -m evaluation.build_public --src ~/ext --tests ~/eval_sets
python -m evaluation.phishing.select_best --write-doc
python -m evaluation.train_guard_a_public
python -m evaluation.public_benchmark --tests ~/eval_sets --guard-a models_cache/guard_a_best.joblib --phishing models_cache/phishing_best.joblib

# transformeur (non mesuré ici, Hugging Face inaccessible) :
pip install -r requirements-ml.txt
GUARD_A_ENSEMBLE=mean python -m evaluation.public_benchmark --tests ~/eval_sets --guard-a auto
```
Après `build_public`, `select_best_model` inclurait aussi les ~19 000 exemples publics (long, surtout la forêt aléatoire).
Vérifier les licences des jeux avant toute redistribution.
