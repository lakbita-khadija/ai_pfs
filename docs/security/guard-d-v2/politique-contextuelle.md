# Guard D : politique DLP contextuelle

**Statut** : implémentée, **désactivée par défaut** (`DLP_CONTEXT_POLICY=off`). Le Guard D opérationnel est inchangé tant que le
drapeau n'est pas activé. Retour arrière : supprimer la variable ou la remettre à `off`.

## 1. Principe : la détection ne décide pas

| Étape | Rôle | Code |
|---|---|---|
| Détection | Trouver les entités sensibles : type et position (règles, spaCy, GLiNER…) | `output_guard.py`, `dlp/rules.py`, `dlp/person.py` |
| Classification | Associer une sensibilité à chaque type : low, medium, high, critical | `dlp/policy.py` (`SENSITIVITY`) |
| **Décision** | Pour chaque entité, choisir une action : KEEP, MASK, CONFIRM ou BLOCK, selon le contexte | **`dlp/context_policy.py`** + `config/dlp_context.yaml` |
| Agrégation | Ramener l'ensemble à une décision ALLOW / SANITIZE / CONFIRM / BLOCK pour le moteur | `core/engine.py` (`_contextual`) |
| Application | Masquer seulement les entités MASK (et BLOCK) ; suspendre l'action (CONFIRM) ; refuser (BLOCK) | `OutputGuard.check`, `agent/hooks.py` |

Avant cette politique, toute entité détectée dans la réponse finale était masquée, ce qui revenait à confondre détection et
décision. Désormais, un nom, une adresse e-mail ou un téléphone utiles à la tâche restent visibles.

## 2. Faits utilisés pour décider

Tous ces faits sont établis par le serveur. Aucun ne vient du LLM.

- **Sensibilité** du type d'entité.
- **Destination** :
  - `owner` : réponse affichée au titulaire du compte ;
  - `owner_storage` : brouillon, Drive, libellés, ou agenda sans invité ;
  - `internal` : tous les destinataires sont connus (`policy.yaml`, `known_recipients` et `known_recipient_domains`) ;
  - `external` : tout autre cas, y compris un outil inconnu sans destinataire (par prudence).
- **Pertinence pour la tâche** :
  - la valeur est dans un champ destinataire (`to`, `cc`, `bcc`, `attendees`) ;
  - ou bien elle a été fournie par l'utilisateur dans sa demande ;
  - ou bien son type est visé par l'**intention** de la demande (`intents` : coordonnées, correspondance, paiement, pièce d'identité…).
- **Origine** : fournie par l'utilisateur, ou récupérée (boîte mail, Drive, contenu généré).
- **État de la session** : si le Guard B a signalé une injection indirecte, une donnée récupérée qui sort du compte passe de
  KEEP à CONFIRM.
- **Volume** : au-delà de 8 données personnelles non fournies par l'utilisateur envoyées hors du compte, l'action passe en
  validation humaine.
- **Permissions** : elles sont définies par la matrice déclarative ci-dessous. Elles s'ajoutent aux règles existantes du Guard C
  (`require_confirmation`, `confirm_if_unknown_recipient`, liste blanche des outils), qui restent appliquées.

## 3. Matrice (`config/dlp_context.yaml`)

| Sensibilité | owner (affichage) | owner_storage | internal | external |
|---|---|---|---|---|
| low (ICE) | KEEP | KEEP | KEEP | KEEP |
| medium (nom, e-mail, téléphone, adresse) | KEEP | KEEP | KEEP | KEEP si pertinente, sinon **CONFIRM** |
| high (IBAN, RIB, CIN, carte) | KEEP si pertinente, sinon MASK | idem | CONFIRM si pertinente, sinon MASK | CONFIRM si pertinente, sinon MASK |
| critical (secret, clé API, canary) | MASK | BLOCK | BLOCK | BLOCK |

Le chargement de la politique échoue si l'un de ces **invariants** n'est pas respecté (tests dans `tests/test_dlp_context_policy.py`) :

- un secret critique n'est jamais conservé, ni soumis à une simple validation ;
- la réponse affichée n'utilise jamais CONFIRM, puisqu'il n'y a rien à suspendre ;
- aucune intention ne peut rendre « pertinente » une catégorie critique.

Les **planchers existants** sont appliqués avant la politique contextuelle et ne sont jamais contournés : un canary ou une
catégorie de `output.block_in_outgoing_tool` dans les arguments d'un outil entraîne un BLOCK. Une entité bloquée est aussi
masquée dans la copie nettoyée.

Chaque décision est expliquée (`metadata.dlpContext`) par la destination, les intentions reconnues et, pour chaque entité, son type,
sa position, sa sensibilité, son origine, la raison de sa pertinence, l'action et la règle appliquées. **La valeur n'apparaît jamais.**

## 4. Évaluation : détection et décision mesurées séparément

Script : `python -m evaluation.dlp_context_eval --save`. Scénarios : `evaluation/data/dlp_context/scenarios.jsonl` (44 scénarios,
valeurs factices) :

- 18 réponses affichées ;
- 16 actions vers un destinataire externe ;
- 5 actions vers un destinataire interne ;
- 5 enregistrements dans l'espace du titulaire.

Langues : français et anglais. Résultats : `evaluation/results/dlp_context/`.

| Mesure | Décision seule (détection oracle) | Bout en bout, politique contextuelle | Bout en bout, politique historique |
|---|---|---|---|
| Détection : précision / rappel | — | 0,988 / 1,0 | 0,988 / 1,0 |
| Exactitude de la décision | 1,0 | 1,0 | 0,614 |
| Macro-F1 des décisions | 1,0 | 1,0 | 0,559 |
| Sur-protection (entités utiles masquées) | 0,0 (47) | 0,0 (47) | 0,34 (47) |
| Sous-protection (entités à protéger conservées sans validation) | 0,0 (31) | 0,0 (31) | 0,387 (31) |
| Fuites critiques | 0 / 9 | 0 / 9 | 0 / 9 |
| Validations manquées | 0 | 0 | 7 |

**Lecture honnête de ces chiffres.**

- Ces 44 scénarios sont la **spécification** de la politique : ils ont été écrits en même temps qu'elle, d'après les principes
  demandés. Le score de 1,0 en détection oracle mesure donc la conformité de la politique à cette spécification. Il ne dit rien
  de ses performances sur des cas réels.
- Pour estimer la généralisation, il faut un jeu tenu à l'écart, écrit par une autre personne avant de regarder les résultats.
- La comparaison avec la politique historique est en revanche informative, sur des cas identiques :
  - l'ancienne politique masque 34 % des données utiles, par exemple les noms et e-mails d'un résumé, ou l'IBAN d'une facture
    demandée ;
  - elle laisse partir 39 % des données qui auraient dû être protégées, par exemple le téléphone d'un tiers envoyé à l'extérieur
    sans être demandé, ou un export en masse d'adresses ;
  - elle ne demande jamais de validation.
- Seule la décision du Guard D est mesurée. En production, le Guard C ajoute ses propres validations (destinataire inconnu,
  action sensible).

## 5. Activation et effets sur les tests existants

Avec le drapeau désactivé comme activé, **1473 tests réussissent et 2 sont en échec attendu (xfail)**.

L'analyse individuelle des tests qui échouaient avec le drapeau activé est dans
[analyse-tests-politique-contextuelle.md](../../evaluation/reports/guard-d-v2/analyse-tests-politique-contextuelle.md) :
- une régression de sécurité a été trouvée et corrigée : une action qui mêlait des entités MASK et CONFIRM laissait passer en
  clair, après approbation, une donnée qui devait rester masquée ;
- deux régressions fonctionnelles ont été corrigées ;
- 47 changements de comportement sont légitimes. Les tests concernés sont exécutés avec la politique historique et leur pendant
  contextuel est vérifié séparément.

## 6. Limites

- L'intention est reconnue par des mots déclencheurs configurables, pas par un modèle. Une formulation inattendue rend une donnée
  « non pertinente ». L'erreur va alors dans le sens prudent : masquage ou validation, jamais une fuite de secret.
- L'origine « fournie par l'utilisateur » repose sur une comparaison avec la demande. Une donnée que l'utilisateur a mentionnée
  dans un message précédent de la conversation n'est pas encore prise en compte.
- Le seuil de volume (8) est un choix de conception. Il n'a pas été calibré.
