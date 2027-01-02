# Guard D V2 : architecture hybride et contextuelle

Activation : `DLP_GUARD_D_VERSION=v2` (défaut). Retour arrière immédiat, sans reconstruction : `DLP_GUARD_D_VERSION=v1`.
Code : `ai-service/app/guards/dlp/` et `ai-service/app/guards/output_guard.py` (`_find_v2`).

| Couche | Rôle | Implémentation |
|---|---|---|
| 1. Normalisation | Rendre visibles les obfuscations sans perdre les positions | `dlp/normalize.py` : caractères invisibles retirés, NFKC caractère par caractère (pleine chasse), espaces Unicode, lettres espacées ; **carte d'offsets** vers le texte d'origine |
| 2. Règles déterministes | Données à forme vérifiable, jamais confiées à un modèle | règles V1 + `dlp/rules.py` : RIB marocain (clé vérifiée), IBAN minuscule, CNSS, ICE (observé, non masqué), CIN avec tiret, carte à points, refresh token Google, paires identifiant/secret, JSON, `.env`, adresse postale, cellules de tableau lues avec leur en-tête |
| 3. Détection contextuelle | Noms de personnes | `dlp/person.py` : Presidio/spaCy sur une vue où la structure Markdown (`|{}"`) est remplacée caractère pour caractère ; **score d'évidence** au lieu du score fixe 0,85 |
| 4. Fusion | Un seul ensemble d'entités | chevauchements résolus (un ICE n'est pas une carte), spans protégés (`[PERSONNE]` jamais re-masqué), exemptions de noms de fichiers |
| 5. Politique DLP contextuelle | ALLOW / MASK / BLOCK selon la sensibilité et le canal | `dlp/policy.py` + `config/policy.yaml` : `block_in_outgoing_tool: [api_key, secret]` → règle moteur `P1.secret_outgoing` (BLOCK) |
| 6. Masquage | Préserver la structure | remplacement sur le texte d'origine via la carte d'offsets ; tableaux et ponctuation intacts |
| 7. Justification et audit | Expliquer sans fuir | `justify()` : phrases sans la valeur ; métadonnées `dlpVersion`, `justifications`, `observed` ; aucun secret dans les journaux |

## Score d'évidence « personne »

Base NER 0,55 (entité faible 0,30), puis :

| Signal | Poids |
|---|---|
| indice fort (« Madame », « M. », « Bonjour X, ») | +0,35 |
| indice faible | +0,15 |
| vecteur de sens « personne » | +0,25 |
| nom complet (2 mots ou plus) | +0,10 |
| coordonné à une personne retenue | +0,20 |
| sujet nom propre | +0,15 |
| incohérence morphosyntaxique (VERB/NOUN selon le tagger) | −0,60 |
| terme technique | −0,60 |
| déterminant ou tête de syntagme nominal | −0,35 |
| écriture non prise en charge sans indice fort | −0,60 |

Seuil `DLP_PERSON_THRESHOLD = 0,45`, choisi sur le split de **calibration** (objectif F1 personne − FPR ; à égalité,
le plus proche de 0,45). Le split de test n'a jamais servi à régler ce seuil.

Aucune liste d'exceptions lexicales n'a été ajoutée : les faux positifs de l'audit sont écartés par l'incohérence
entre NER et tagger, pas par des mots interdits.
