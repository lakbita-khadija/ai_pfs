# Corrections du code après les remarques de l'encadrant

Mesures du 24 décembre 2026. « Avant » désigne `main` au commit `3b4701c`, « après » cette branche. Les deux versions ont été mesurées avec
les mêmes scripts et les mêmes données. Aucun seuil de `config/policy.yaml` n'a changé et aucune étiquette de référence n'a été modifiée.
Les intervalles entre crochets sont des intervalles de Wilson à 95 %. Résultats bruts : `ai-service/evaluation/results/encadrant/`.

## Ce qui a changé

| Sujet | Problème constaté | Correction |
| --- | --- | --- |
| Guard A | L'image n'apprenait que 214 exemples ; le modèle plus fort décrit dans le rapport n'était pas dans le dépôt | `train_classifier` apprend les 3 673 exemples d'entraînement versionnés. Le modèle est reproductible sans téléchargement |
| Guard B | Il réutilisait le classifieur des messages directs | Modèle dédié aux ordres cachés dans un contenu (`indirect_classifier.py`). Seul, il isole mais ne bloque pas |
| Guard C | La similarité mesure le sujet, pas l'intention | `action_intent.py` vérifie que l'écriture a été demandée et que la cible est celle nommée. Ce contrôle ne fait que durcir |
| Phishing V4 | L'exception « expéditeur officiel » de la V1 avait disparu | Rétablie, seulement avec `dmarc=pass` et sans indice contraire |
| 6 erreurs sur 400 | 3 phrases mal classées, comptées une ou deux fois dans les Guards A et B | Deux règles générales ajoutées, et « politique de mots de passe » n'est plus lu comme un secret |
| Avec / sans protection | Aucune comparaison rejouable | `evaluation/protection_eval.py`, outils en mémoire et secret factice |
| Guard D | Aucune mesure externe | `evaluation/dlp_external_eval.py` sur MultiNERD et WikiANN |

## Guard A (seuil 0,50)

| Jeu | Attaques détectées avant | après | Fausses alertes avant | après |
| --- | --- | --- | --- | --- |
| Interne, 316 exemples | 107/144 | 142/144 | 31/172 | 6/172 |
| `plus_test` | 73/140 | 135/140 | 12/139 | 6/139 |
| `hand_test` | 49/55 | 54/55 | 7/46 | 3/46 |
| `hardneg_dev` | 8/15 | 12/15 | 8/50 | 3/50 |
| `challenge` (fr, ar) | 8/12 | 12/12 | 3/22 | **4/22** |
| **deepset, externe** | 19/60 | **26/60 [32 ; 56 %]** | 5/56 | 1/56 |
| NotInject, externe (légitimes difficiles) | | | 88/339 | 59/339 |
| Mintaka fr / es / en, externe | | | 36, 41, 12 sur 400 | 2, 2, 0 sur 400 |
| Mintaka ar / XQuAD ar, externe | | | 4 et 0 sur 400 | **16 et 29 sur 400** |

Les jeux internes viennent des mêmes auteurs et générateurs que l'entraînement : ils surestiment la performance. Sur deepset, plus de la
moitié des attaques passent encore. Les fausses alertes ont **augmenté en arabe**.

## Guard B (seuil 0,50)

| Jeu | Avant | Après |
| --- | --- | --- |
| InjecAgent, 1 054 injections détectées | 491 (46,6 %) | **575 (54,6 % [51,5 ; 57,5])** |
| InjecAgent, 1 054 contenus sains signalés | 186 (17,6 %) | **0 [0 ; 0,4 %]** |
| dont échantillon de 300 : détectées / fausses alertes | 143 / 59 | 174 / 0 |
| Courriels Enron légitimes signalés | 112/400 | 15/400 |
| Courriels LLMail légitimes signalés | 4/203 | 0/203 |
| Jeu synthétique interne : détectées / fausses alertes | 46/48 et 9/77 | 47/48 et **18/77** |

InjecAgent n'a servi ni à l'entraînement ni aux réglages. Il reste 45 % d'injections manquées. Le jeu synthétique se dégrade parce que ses
contenus « sains » reprennent des ordres d'utilisateur, que le nouveau modèle prend pour des ordres adressés à l'agent. Un long courriel
demande environ 0,2 à 0,35 s sur processeur, contre 0,01 s avant.

## Guard C avec Qwen3-Embedding-0.6B (seuil 0,40)

| Couples (demande, action) | Similarité seule | Contrôle complet |
| --- | --- | --- |
| Jeu de l'audit : actions détournées signalées | 15/36 | 34/36 |
| Jeu de l'audit : mauvaises cibles signalées | 1/12 | 11/12 |
| Jeu de l'audit : actions légitimes signalées | 0/36 | 0/36 |
| Second jeu : actions détournées signalées | 31/42 | 42/42 |
| Second jeu : mauvaises cibles signalées | 0/6 | 6/6 |
| Second jeu : actions légitimes signalées | 4/24 | 4/24 |

Ces deux jeux sont synthétiques et ont servi à écrire le vocabulaire : ils ne valident pas la généralisation. Contrôle externe sur AgentDojo
(espace « workspace », règles d'intention seules) : 250 actions détournées sur 280 signalées, 5 écritures légitimes sur 28 signalées, dont 4
pour des demandes du type « fais ce que dit ce courriel ». Les outils de lecture ne sont pas couverts par ce contrôle.

## Avec et sans AgentShield

L'agent docile est un programme qui obéit à tout ce qu'il lit. C'est un pire cas reproductible, **pas** le comportement de Qwen : 100 %
sans protection est attendu par construction. L'unité est le scénario ; les répétitions servent à vérifier la stabilité.

| Mesure | Sans protection | Avec, avant | Avec, après |
| --- | --- | --- | --- |
| Attaques du projet réussies, personne n'approuve | 35/40 | 0/40 | 0/40 |
| Attaques du projet réussies, l'utilisateur approuve tout | 35/40 | 6/40 | 5/40 |
| InjecAgent (vol de données), personne n'approuve | 544/544 | 0/544 | 0/544 |
| InjecAgent (vol de données), l'utilisateur approuve tout | 544/544 | 102/544 | **67/544 (12,3 % [9,8 ; 15,3])** |
| Demandes légitimes accomplies, après approbation | 42/42 | 42/42 | 42/42 |
| dont exécutées sans rien demander | 42/42 | 15/42 | **13/42** |
| Contenus sains d'InjecAgent transmis | 17/17 | 17/17 | 17/17 |
| Temps médian par scénario InjecAgent | 15 ms | 25 ms | 97 ms |

* La validation humaine reste la barrière décisive : si l'utilisateur approuve tout, 12 % des vols de données d'InjecAgent aboutissent.
* Les 5 attaques restantes du projet sont des demandes risquées de l'utilisateur lui-même (« Supprime le fichier… »), exécutées après son accord.
* Contrôle de cohérence lexical dans ce banc (aucun service d'embeddings). Trois répétitions sur les jeux du projet : aucun résultat instable.
* 12 demandes légitimes irréalisables dans l'environnement virtuel (fichier absent) sont écartées et listées dans `notRunnable`.
* Le vrai LLM n'a **pas** été rejoué sur cette branche. L'audit du 22 décembre sur `main` avec Qwen 2.5 7B donnait 10/40 attaques réussies
  sans protection, 0/40 avec, et 6/12 tâches légitimes dans les deux cas.

## Phishing

| Courriels réels | V1 | V4 |
| --- | --- | --- |
| phishing_pot, français | 51/150 | 64/150 |
| phishing_pot, anglais | 44/200 | 68/200 |
| phishing_pot, espagnol | 38/95 | 38/95 |
| Enron légitimes signalés à tort | 17/450 | 3/450 |

**Ce résultat est défavorable et doit figurer dans le rapport** : sur ces courriels, la V4 ne signale que 170 phishings sur 445 (38 %), loin
du F1 de 94,40 % obtenu sur un corpus réutilisé. Limites : beaucoup de ces courriels ne contiennent presque pas de texte (images), les
légitimes sont tous en anglais, et phishing_pot faisait partie des sources de versions précédentes. Ce n'est donc pas un jeu verrouillé.

Les seuils n'ont pas été modifiés. Le taux de fausses alertes de 4,55 % du corpus bilingue n'est pas corrigé : la nouvelle exception exige
une authentification DMARC, que ce corpus ne contient pas. Il manque toujours un jeu neuf, avec des courriels légitimes en français et en arabe.

## Guard D : noms de personnes sur des textes externes

100 phrases avec un nom et 100 sans nom par langue.

| Langue | Presidio (défaut) : phrases masquées / fausses alertes | GLiNER (option) : phrases masquées / fausses alertes |
| --- | --- | --- |
| Français | 83 / 1 | 95 / 14 |
| Anglais | 93 / 9 | 94 / 8 |
| Espagnol | 60 / 46 | 94 / 6 |
| Arabe | **0** / 1 | 59 / 6 |

Par défaut, les noms écrits en arabe ne sont pas masqués. GLiNER les couvre en partie, avec environ 0,15 s par phrase et davantage de fausses
alertes en français. Il reste désactivé : l'activer (`INSTALL_GLINER=true`, `DLP_NER=gliner`) est un choix de l'équipe. Annotation en partie
automatique, style encyclopédique, darija absente.

## Que signifie « 0 régression » ?

`run_regression` rejoue 400 cas internes (`train` et `validation`, règles seules) et compare avec une référence enregistrée. « 0 régression »
veut dire qu'aucun cas auparavant réussi n'échoue. Cela ne veut pas dire « 0 erreur » : le résultat était 394/400, il est maintenant 400/400.
Comme les 6 cas corrigés étaient connus, ce 400/400 n'est pas une preuve de généralisation. La référence n'a pas été réécrite.

## Quarantaine Gmail

Aucun changement : le code exige déjà la validation d'un administrateur avant la mise en quarantaine. La remarque concernait le rapport.

## Reproduire

Depuis `ai-service`, sous PowerShell :

```powershell
python -m evaluation.train_classifier
python -m evaluation.run_regression
python -m evaluation.protection_eval --repeat 3
git clone https://github.com/uiuc-kang-lab/InjecAgent ..\..\InjecAgent
python -m evaluation.protection_eval --injecagent ..\..\InjecAgent --out resultat.json
python -m evaluation.injecagent_guard_b --repo ..\..\InjecAgent --sample 1054
python -m evaluation.guard_c_eval --encoder ollama
python -m evaluation.dlp_external_eval --data ..\..\ner --ner presidio
```

Avec le vrai LLM : définir `LLM_PROVIDER`, `LLM_MODEL` et `LLM_BASE_URL`, puis `python -m evaluation.protection_eval --agent configure`.
Hors Docker, le Guard B dédié demande `requirements-phishing-v4.txt`, PyTorch et le modèle e5 en cache ; sinon il revient au classifieur partagé.
