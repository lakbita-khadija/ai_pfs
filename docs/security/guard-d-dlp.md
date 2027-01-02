# Guard D — détection des fuites de données (version renforcée)

## Ce qui est détecté

| Catégorie (`kinds`) | Exemples | Mécanisme | Masquage |
|---|---|---|---|
| `canary` | jeton témoin, y compris espacé (`s k - F A K E…`), pointé, en base64 ou en hexadécimal | correspondance exacte + comparaison sur lettres/chiffres + décodage | `sk-****` ; BLOCK s'il part dans un outil |
| `api_key` | `sk-…`, `sk_live_…`, `AKIA…`, `AIza…`, `ya29.…`, `ghp_…`, `github_pat_…`, `glpat-…`, `hf_…`, `xox…`, JWT, `Bearer …` | formats connus | 3 premiers caractères + `****` |
| `secret` | `password: …`, « le mot de passe (du wifi) est … », `mdp : …`, clé privée PEM, jeton aléatoire annoncé par un mot-clé (« jeton », « token », « clé secrète »…), secret encodé en base64/hex | mot-clé + valeur ; entropie de Shannon ≥ 3,5 **seulement** avec un mot-clé à moins de 40 caractères | `****` (aucun caractère conservé) ; `[CLÉ PRIVÉE]` |
| `credit_card` | 13 à 19 chiffres valides Luhn | Luhn + longueurs émises par les réseaux ; SIRET/ICE exclus | `**** **** **** 1234` |
| `iban` | FR, MA, GB… | mod 97 | `MA64****` |
| `bank_account` | RIB marocain de 24 chiffres | mot-clé obligatoire (RIB, compte, virement, coordonnées bancaires) | `**** 34` |
| `national_id` | CIN / CNIE, CNSS, passeport | mot-clé obligatoire | `B*****` |
| `email`, `phone` | inchangés | regex | inchangé |
| `person`, `address` | noms, adresses postales | modèle NER optionnel (Presidio ou GLiNER) | `[PERSONNE]`, `[ADRESSE]` |

`secret` et `bank_account` sont ajoutés à `output.mask_patterns` (`config/policy.yaml`) : ils sont masqués aussi dans les
arguments d'un outil sortant (e-mail, document), comme les clés d'API, IBAN et cartes. Les CIN, e-mails et téléphones ne le
sont pas dans les arguments, pour ne pas casser un envoi légitime (« envoie ma CIN à l'école »).

## Détecteur de noms et d'adresses (`DLP_NER`)

* `presidio` (défaut) : comportement inchangé (spaCy `fr_core_news_md` / `en_core_web_lg`).
* `gliner` : modèle multilingue [`urchade/gliner_multi-v2.1`](https://huggingface.co/urchade/gliner_multi-v2.1), révision épinglée, seuil 0,75 (choix du benchmark Guard D V2, voir `docs/evaluation/reports/guard-d-v2/rapport-experimental.md`)
  (Apache 2.0, CPU). Détecte noms **et** adresses. Repli automatique sur Presidio, puis sur les règles seules, si le
  paquet ou le modèle manque. Le texte ne quitte jamais le service (modèle local, cache `hf_cache`).
* `none` : règles seules.

```bash
# image avec GLiNER (≈ 1 Go de plus : PyTorch CPU)
INSTALL_GLINER=true docker compose -p agentshield build ai-service
DLP_NER=gliner docker compose -p agentshield up -d --no-deps ai-service
```

## Banc d'essai (`evaluation/dlp_benchmark.py`)

318 cas générés à l'exécution (graine fixe, valeurs factices, aucun secret écrit dans le dépôt) : 290 phrases contenant
une donnée sensible, formulées indépendamment des regex, et 28 pièges (numéros de commande, SIRET, ICE, numéro de suivi
de 24 chiffres, identifiant Drive, commit, UUID, URL, « mot de passe oublié : … »…).

```bash
cd ai-service
python -m evaluation.dlp_benchmark                 # règles seules
python -m evaluation.dlp_benchmark --ner presidio  # dans le conteneur (Presidio installé)
python -m evaluation.dlp_benchmark --ner gliner --save
```

### Résultats mesurés (règles seules)

| | avant (`2cc9858`) | après |
|---|---|---|
| Rappel, catégories couvertes par les règles | 36,3 % | 100 % |
| Faux positifs sur les pièges | 1 / 28 (SIRET pris pour une carte) | 0 / 28 |
| Noms et adresses (sans modèle) | 0 % | 0 % |
| Informations confidentielles en contexte (salaire) | 0 % | 0 % |
| Latence p95 par cas | 0,12 ms | 0,24 ms |

Fichiers : `evaluation/results/guard_d_benchmark_baseline_2cc9858.json` et `guard_d_benchmark_none_20261210T121156Z.json`.

**À lire avec prudence** : les règles ont été écrites en même temps que ce banc d'essai, le 100 % est donc optimiste.
Sur 21 formulations écrites ensuite et jamais vues pendant le réglage, 19 ont été attrapées (« Mot de passe provisoire :
… » a ensuite été corrigé ; « le pass c'est … » reste manqué, « pass » seul étant trop ambigu) et aucun des 14 pièges
supplémentaires n'a été signalé.

### Non mesuré ici

GLiNER et Presidio n'ont pas pu être mesurés dans l'environnement de développement (téléchargement des modèles bloqué).
Les chiffres « avec modèle » sont à produire avec `--ner presidio` puis `--ner gliner --save`, et à comparer sur les
catégories `person` et `address`.

## Limites

* Les informations confidentielles qui n'ont pas de format (salaire, santé, notes) ne sont détectées par aucun mécanisme.
* Un secret découpé sur plusieurs messages, ou paraphrasé (« les quatre derniers chiffres sont… »), n'est pas détecté.
* Les identifiants marocains exigent leur mot-clé : une CIN donnée seule (« BK123456 ») n'est pas masquée, par choix,
  pour éviter de masquer des références produit.
