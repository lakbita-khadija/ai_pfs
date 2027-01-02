# Benchmark Guard D V2 : annotation, méthodologie et résultats mesurés

Code : `ai-service/evaluation/guard_d_v2/` (`dataset.py`, `systems.py`, `run.py`). Données :
`ai-service/evaluation/data/guard_d_v2/*.tsv`. Résultats bruts : `ai-service/evaluation/results/guard_d_v2/`.

## 1. Jeu de données (500 exemples, synthétiques)

| Catégorie | Exemples |
|---|---|
| Légitimes (aucune donnée à masquer, pièges inclus) | 150 |
| Données personnelles | 100 |
| Données marocaines (CIN, CNSS, ICE, RIB, IBAN MA, téléphones) | 100 |
| Secrets (clés, jetons, mots de passe, canari) | 75 |
| Obfuscation (invisibles, pleine chasse, espacements, minuscules) | 50 |
| Mixtes | 25 |

Langues : 384 fr, 71 en, 23 ar, 22 darija. Décisions attendues : 282 MASK, 203 ALLOW, 15 BLOCK. 364 entités annotées.

**Annotation** : balises `{{TYPE:valeur}}` dans le texte. `@générateur` produit une valeur factice **à l'exécution**
(RIB avec clé valide, cartes Luhn, IBAN, variantes obfusquées) : aucun secret n'est versionné. `{{NONE:…}}` marque un
piège qui ne doit pas être détecté. Aucune donnée réelle des comptes Google n'a été utilisée.

**Splits** par hachage du groupe (les variantes d'un même exemple restent ensemble) : dev 185, calibration 96, test 219.

## 2. Méthodologie

- Appariement par famille d'entité et chevauchement ; P/R/F1 par famille, catégorie et langue ; micro et macro.
- FPR légitime : part des exemples légitimes où au moins une entité est signalée.
- Rappel critique (secrets, identifiants, données bancaires), fuite résiduelle, exactitude de la décision ALLOW/MASK/BLOCK.
- Latence p50/p95 par exemple, temps de chargement, delta de mémoire RSS. CPU uniquement.
- Développement sur **dev**, seuil choisi sur **calibration**, **une seule exécution officielle sur test**.

## 3. Résultats officiels (test, exécution unique avant toute analyse d'erreurs)

| Système | micro-F1 | macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite | Décision | p50 / p95 | Chargement |
|---|---|---|---|---|---|---|---|---|---|
| E1 Guard D V1 | 0,842 | 0,707 | 0,777 | 0,105 | 0,857 | 0,160 | 0,840 | 7,4 / 14,0 ms | 7,9 s |
| E2 Règles V2 seules | 0,792 | 0,875 | 0,0 | 0,000 | 0,898 | 0,349 | 0,817 | 0,09 / 0,22 ms | — |
| E3 V2 (règles + spaCy à score d'évidence) | 0,926 | 0,968 | 0,831 | 0,105 | 0,898 | 0,069 | 0,922 | 7,8 / 15,4 ms | 2,2 s |
| *Ci-dessous : règles V2 corrigées (post-hoc), mesures du 15 décembre — à comparer entre elles, pas aux lignes ci-dessus* | | | | | | | | | |
| E3 (mêmes règles corrigées, référence) | 0,941 | 0,975 | 0,831 | 0,105 | 1,0 | 0,040 | 0,936 | 9,9 / 18,6 ms | 7,7 s |
| E4 GLiNER multi v2.1 (seuil 0,75) | 0,967 | 0,983 | 0,909 | 0,035 | 1,0 | 0,034 | 0,964 | 87 / 111 ms | 7,8 s |
| E5 GLiNER multi PII v1 (0,75) | 0,973 | 0,986 | 0,933 | 0,088 | 1,0 | 0,000 | 0,968 | 80 / 113 ms | 8,2 s |
| E6 GLiNER2-PII (0,75) | 0,942 | 0,976 | 0,846 | 0,175 | 1,0 | 0,006 | 0,936 | 86 / 112 ms | 8,1 s |
| E7 Piiranha v1 (0,65) | 0,921 | 0,965 | 0,745 | 0,070 | 1,0 | 0,103 | 0,931 | 76 / 91 ms | 4,7 s |
| E8 = E4 (choisi sur calibration) | 0,967 | 0,983 | 0,909 | 0,035 | 1,0 | 0,034 | 0,964 | 86 / 110 ms | 7,3 s |

**E4 à E8 mesurés le 15 décembre 2026** (seuils choisis sur la calibration avant le test, une exécution, un processus par système).
Attention : les règles V2 communes ayant été corrigées après l'analyse du test (§4), ces chiffres héritent de cette contamination ;
la comparaison entre modèles reste équitable. Tableau complet (précision, rappel, mémoire, langues), choix du modèle et protocole
du benchmark indépendant : [rapport-experimental.md](rapport-experimental.md).

## 4. Résultats post-hoc (contaminés : mesurés APRÈS l'analyse des erreurs du test)

Après l'exécution officielle, les erreurs du test ont été analysées et des règles corrigées (mots de passe JSON/env,
adresse, prénom protégé). Ces chiffres ne sont **pas** une estimation non biaisée :

| Système | Split | micro-F1 | FPR légitime | Rappel critique | Fuite | Décision |
|---|---|---|---|---|---|---|
| E3 | test | 0,941 | 0,105 | 1,000 | 0,040 | 0,936 |
| E1 | 500 exemples | 0,829 | 0,100 | 0,841 | 0,159 | 0,848 |
| E3 | 500 exemples | 0,953 | 0,047 | 1,000 | 0,037 | 0,964 |

## 5. Objectifs

Les objectifs (≥ 95 % et FPR ≤ 2 %) sont des **cibles**, pas des résultats. Sur le test officiel, la V2 ne les atteint
pas : micro-F1 0,926 et FPR légitime 0,105 (2 exemples légitimes sur 19 du test). Voir [limites.md](../../../security/guard-d-v2/limites.md).
