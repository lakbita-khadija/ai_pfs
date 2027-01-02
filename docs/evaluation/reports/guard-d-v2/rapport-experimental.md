# Guard D : rapport expérimental final (E1 à E8, politique DLP contextuelle, intégration)

Date des mesures : 15 décembre 2026. Machine : conteneur cloud x86_64, 4 vCPU, 15 Go de RAM, **CPU uniquement**, Python 3.13.
Les fichiers de résultats bruts sont versionnés dans `ai-service/evaluation/results/`.

> **Statut : non prêt pour la production.** Deux points restent à valider avant de changer un réglage par défaut :
> - le benchmark indépendant (§6) ;
> - la campagne locale avec Qwen 2.5 7B (non réalisée).
>
> Les réglages par défaut ne changent pas : `DLP_NER=presidio` et `DLP_CONTEXT_POLICY=off`.

## 1. Protocole

- **Jeu de données** : 500 exemples synthétiques (`evaluation/data/guard_d_v2/`), répartis en trois splits par hachage du groupe :
  dev (185), calibration (96) et test (219).
- **Seuils** : choisis **uniquement sur la calibration**, sur une grille de 0,25 à 0,80. L'objectif est *F1 personne − FPR
  légitime* ; en cas d'égalité, on retient le seuil le plus proche de 0,45. Les valeurs retenues sont dans
  `calibration_20261215.json`.
- **E8** : « règles V2 + meilleur détecteur contextuel ». Le détecteur est choisi **sur la calibration**, avec le même objectif. Le
  choix s'est porté sur **E4** (0,973, contre 0,947 pour E5 et 0,906 pour E3).
- **Exécution sur le test** : une seule exécution, avec un processus Python par système, pour que la mémoire et le temps de
  chargement soient mesurés isolément. **Aucun seuil n'a été modifié après cette exécution.**
- **Métriques** :
  - précision, rappel, micro-F1 et macro-F1 par famille d'entités ;
  - précision, rappel et F1 sur la famille *personne* ;
  - FPR légitime : part des exemples légitimes où au moins une entité est signalée ;
  - rappel des secrets critiques ;
  - fuite résiduelle ;
  - exactitude de la décision ;
  - latence p50 et p95 ;
  - temps de chargement ;
  - delta de RSS maximal.

### Ce qui est post-hoc, et donc contaminé

| Élément | Statut |
|---|---|
| Règles V2 (mots de passe JSON/env, adresses, prénom protégé) | **Post-hoc** : corrigées le 14 décembre après l'analyse des erreurs du test. Elles sont **communes à E2 et E3–E8**, donc tous les chiffres de test de ces systèmes en héritent. |
| E1 à E3 sur le test | Les chiffres officiels du 14 décembre (avant l'analyse) sont dans `benchmark.md` §3. La ré-exécution du 15 décembre ci-dessous donne pour E3 les mêmes chiffres que l'exécution post-hoc. |
| Seuils de E4 à E7, choix de E8 | **Non contaminés** : ils ont été fixés sur la calibration avant le premier passage de E4–E7 sur le test. |
| Fusion prénom + nom de Piiranha | Règle générique écrite avant le test, après un essai sur une phrase factice. |

**Conséquence.** La comparaison *entre modèles* (E3 à E8 avec les mêmes règles) est équitable. En revanche, le **niveau absolu**
des scores est optimiste. Seul le benchmark indépendant du §6 donnera une estimation non biaisée.

## 2. Résultats (test, 219 exemples dont 57 légitimes, 56 personnes, 49 entités critiques)

| Système | Seuil | P | R | Micro-F1 | Macro-F1 | P pers. | R pers. | **F1 pers.** | **FPR légitime** | Rappel critique | Fuite | Décision | p50 / p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E1 V1 Presidio/spaCy | — | 0,879 | 0,807 | 0,842 | 0,707 | 0,723 | 0,839 | 0,777 | 0,105 (6/57) | 0,857 | 0,160 | 0,840 | 9,5 / 16,6 | 8,3 | 1760 |
| E2 Règles V2 seules | — | 0,984 | 0,691 | 0,812 | 0,882 | — | 0,0 | 0,0 | 0,000 | 1,0 | 0,320 | 0,831 | 0,08 / 0,2 | 0 | 0 |
| E3 Règles + spaCy (score d'évidence) | 0,45 | 0,921 | 0,961 | 0,941 | 0,975 | 0,790 | 0,875 | 0,831 | 0,105 (6/57) | 1,0 | 0,040 | 0,936 | 9,9 / 18,6 | 7,7 | 1768 |
| **E4 Règles + GLiNER multi v2.1** | 0,75 | 0,967 | 0,967 | 0,967 | 0,983 | 0,926 | 0,893 | **0,909** | **0,035 (2/57)** | 1,0 | 0,034 | 0,964 | 87 / 111 | 7,8 | 3138 |
| E5 Règles + GLiNER multi PII v1 | 0,75 | 0,948 | **1,000** | **0,973** | **0,986** | 0,875 | **1,0** | **0,933** | 0,088 (5/57) | 1,0 | **0,000** | **0,968** | 80 / 113 | 8,2 | 3141 |
| E6 Règles + GLiNER2-PII | 0,75 | 0,895 | 0,995 | 0,942 | 0,976 | 0,743 | 0,982 | 0,846 | 0,175 (10/57) | 1,0 | 0,006 | 0,936 | 86 / 112 | 8,1 | 3311 |
| E7 Règles + Piiranha v1 | 0,65 | 0,942 | 0,901 | 0,921 | 0,965 | 0,826 | 0,679 | 0,745 | 0,070 (4/57) | 1,0 | 0,103 | 0,931 | 76 / 91 | 4,7 | 1005 |
| E8 = E4 (choisi sur calibration) | 0,75 | 0,967 | 0,967 | 0,967 | 0,983 | 0,926 | 0,893 | 0,909 | 0,035 | 1,0 | 0,034 | 0,964 | 86 / 110 | 7,3 | 3141 |

**F1 par langue (toutes familles)**

| Système | fr | en | ar | darija |
|---|---|---|---|---|
| E3 | 0,956 | 0,982 | 0,842 | 0,727 |
| E4 | 0,974 | 0,964 | 0,952 | 0,875 |
| E5 | 0,982 | 0,964 | 1,000 | 0,857 |
| E6 | 0,944 | 0,982 | 1,000 | 0,762 |
| E7 | 0,948 | 0,824 | 0,900 | 0,800 |

**Remarques sur les mesures.**

- La RSS est un maximum par processus, qui inclut PyTorch et le modèle. Le surcoût réel de GLiNER par rapport à spaCy est
  d'environ **1,4 Go**.
- Les latences sont mesurées par exemple, sur 4 vCPU.
- Le rappel des secrets critiques vaut 1,0 pour tous les systèmes V2 : il dépend des règles et non du modèle.

**Incertitude statistique.** Le test est petit : 57 textes légitimes et 56 personnes.

- Intervalles de Wilson à 95 % sur le FPR légitime :
  - E4 : 2/57 = 3,5 %, intervalle [1,0 ; 11,9] ;
  - E5 : 5/57 = 8,8 %, intervalle [3,8 ; 18,9] ;
  - E3 : 6/57 = 10,5 %, intervalle [4,9 ; 21,1].
- Les écarts entre E4 et E5 **ne sont pas statistiquement significatifs**, ni sur le FPR ni sur le F1 personne : 6 noms manqués
  par E4, aucun par E5, et 4 faux positifs pour E4 contre 8 pour E5.

## 3. Choix du modèle

**Retenu : E4 = E8, GLiNER multi v2.1 avec un seuil de 0,75**, intégré derrière `DLP_NER=gliner`. Raisons :

1. **Procédure.** C'est le choix fait **sur la calibration**, avant le test. Le remplacer par E5 parce qu'E5 est légèrement
   meilleur sur le test reviendrait à régler sur le test.
2. **Performance.** C'est le meilleur compromis entre précision et faux positifs : F1 personne de 0,909 contre 0,831 pour la
   référence E3, et FPR légitime de 0,035 contre 0,105. Il gagne aussi nettement en arabe (0,95 contre 0,84) et en darija
   (0,88 contre 0,73).
3. **Sécurité.**
   - Le rappel des secrets critiques est de 1,0, comme pour tous les systèmes V2.
   - La fuite résiduelle est plus faible que celle de E3 (0,034 contre 0,040).
   - E5 a une fuite nulle mais deux fois plus de faux positifs. Avec la politique contextuelle, un faux positif *personne* dans
     une action externe déclenche une validation inutile. E5 reste l'alternative documentée :
     `DLP_GLINER_MODEL=urchade/gliner_multi_pii-v1`.
4. **Matériel.**
   - **CPU** : environ 90 ms par message en p50 et 110 ms en p95 sur 4 vCPU. C'est acceptable à côté d'une génération Qwen 2.5
     7B qui prend plusieurs secondes.
   - **Mémoire** : environ 1,4 Go de RAM de plus que spaCy.
   - **GPU** : aucun n'est nécessaire, ce qui laisse la RTX 4060 de 8 Go entièrement à Qwen.

Écartés :
- **E6 (GLiNER2-PII)** : FPR de 0,175 et précision personne de 0,74 ;
- **E7 (Piiranha)** : rappel personne de 0,68, fuite de 0,10, et anglais faible ;
- **E5** : alternative, voir ci-dessus.

## 4. Intégration (derrière un drapeau, réglages par défaut inchangés)

- `DLP_NER=gliner` active le modèle `urchade/gliner_multi-v2.1` à la **révision épinglée** `443d26d654e0…`, avec un seuil de 0,75
  et les étiquettes du benchmark : *person*, *street address*, et les étiquettes négatives *organization*, *product* et *software*.
- **Fidélité vérifiée.** Le détecteur de production donne exactement les détections du benchmark E4 sur **281/281** exemples dev
  et calibration (`python -m evaluation.guard_d_v2.fidelity`).
- **Exécution CPU** (`.to("cpu")`), avec un **chargement unique par processus** (cache protégé par un verrou). Le modèle est lu
  depuis le **cache local** `HF_HOME=/models`, et **hors ligne** avec `HF_HUB_OFFLINE=1` (`local_files_only`).
- **Versions épinglées** (Dockerfile, `requirements-ml.txt`) : torch 2.15.0 CPU, gliner 0.2.30, transformers 5.22.2,
  sentencepiece 0.2.3 et tiktoken 0.14.0.
- **Repli sûr** :
  - si GLiNER ne se charge pas, spaCy V2 (E3) prend le relais, et l'incident est journalisé ;
  - si GLiNER échoue pendant l'exécution, spaCy analyse le **même** texte (`FallbackPersonDetector`) ;
  - sans détecteur de secours, l'erreur remonte et le Guard D **bloque par prudence** (échec fermé existant).
- Qwen 2.5 7B, les Guards A, B et C et le moteur de décision ne sont pas modifiés.

## 5. Politique DLP contextuelle : validation

- **Conception** : voir `politique-contextuelle.md`.
- **Analyse des tests** : voir `analyse-tests-politique-contextuelle.md`. Elle a mis au jour **une régression de sécurité, corrigée** :
  une action mêlant des entités MASK et CONFIRM aurait envoyé une donnée masquée en clair après approbation.
- **Tests, drapeau désactivé puis activé** : **1473 réussis et 2 échecs attendus (xfail) dans les deux cas**. Ruff est propre, le
  scanner de secrets ne trouve rien, et la régression A/B donne 394/400 cas bien classés, sans aucune régression.
- **Banc décisionnel** (44 scénarios, `dlp_context_eval.py`) :
  - avec le détecteur spaCy, la politique contextuelle n'a aucune sur-protection et aucune sous-protection, contre 34 % et 39 %
    pour la politique historique ;
  - avec GLiNER (`DLP_NER=gliner`), la détection atteint une précision de 0,976 et un rappel de 0,988, et les décisions sont
    identiques.
  - **Limite** : ces scénarios ont été écrits en même temps que la politique. Ils mesurent la conformité à la spécification et
    doivent être complétés par le jeu indépendant du §6.
- **Priorités** : avec le drapeau activé, le Guard C (destinataire inconnu, outil hors liste blanche, action sensible) et le moteur
  restent prioritaires. Aucune action réelle sortante n'est exécutée sans approbation humaine, et un changement de compte
  Google invalide l'action. Ces points sont couverts par 15 tests de bout en bout (`test_dlp_context_integration.py`).

## 6. Nouveau benchmark indépendant (préparé, à exécuter)

L'outillage est prêt : `GUARD_D_DATA_DIR`, `GUARD_D_SPLIT=test` et `dlp_context_eval.py --data`. Protocole :

1. **Rédaction par une autre personne.** Le jeu doit être écrit par quelqu'un qui n'a pas vu les erreurs du jeu actuel, par
   exemple le binôme ou l'encadrant. Il doit compter au moins 300 exemples, dans le même format TSV, et être rangé dans
   `evaluation/data/guard_d_independent/`. Il doit aussi contenir des textes réalistes de type Gmail ou Drive, paraphrasés et
   factices, avec au moins 30 % de textes légitimes et de l'arabe et du darija.
2. **Scénarios de décision.** Au moins 40 scénarios de décision rédigés par la même personne, dans le même format que
   `scenarios.jsonl`, et rangés dans `evaluation/data/dlp_context_independent/`.
3. **Gel avant exécution.** On note le SHA du commit, les seuils de `calibration_20261215.json` et le choix E8 = E4. **Aucune
   règle ni aucun seuil ne doit être modifié entre la réception du jeu et la publication des résultats.**
4. **Exécution unique.** Commande : `python -m evaluation.guard_d_v2.run --systems E3,E4,E5,E8 --split test --save --tag independent` avec
   `GUARD_D_DATA_DIR` pointant vers le jeu. Tout le jeu sert de test : aucune calibration n'est faite
   dessus.
5. **Rapport.** Il présente les intervalles de confiance (Wilson et bootstrap) et compare E3, E4 et E5. Les erreurs ne sont
   analysées qu'**après** la publication. Toute correction qui en découle ouvre une nouvelle version et appelle un nouveau jeu.

## 7. Limites restantes

- Les niveaux absolus de E2 à E8 sont optimistes, puisque les règles ont été corrigées en post-hoc. Le test est petit :
  57 textes légitimes et 56 personnes.
- Pour E4, E5 et E6, le seuil retenu (0,75) donne sur la calibration le même résultat que 0,80, la borne haute de la grille.
  L'optimum se trouve peut-être au-delà. La grille ne sera pas étendue à partir du test : ce sera fait sur le jeu indépendant.
- Avec transformers 5.22.2, le tokenizer mDeBERTa émet un avertissement sur son expression régulière. Les mesures ont été faites
  dans ces conditions et les versions sont épinglées en conséquence. Changer de version oblige à remesurer.
- L'image Docker utilise Python 3.12, alors que les mesures ont été faites en Python 3.13. La version torch 2.15.0 de l'index CPU
  de PyTorch n'a pas pu être vérifiée d'ici (hôte inaccessible). La construction avec `INSTALL_GLINER=true` est donc à valider
  en local.
- Les tests backend Java qui dépendent de Testcontainers (157) n'ont pas pu tourner ici, faute de Docker. Les 48 autres passent,
  et les tests frontend aussi (209 sur 209). Le backend n'est pas modifié par cette branche.
- La politique contextuelle reconnaît l'intention par des mots-clés configurables. Elle ne tient pas encore compte de ce que
  l'utilisateur a mentionné dans les messages **précédents** de la conversation.
