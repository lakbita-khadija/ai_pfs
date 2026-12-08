# Explainable Security Decisions : couche d'explication des décisions de sécurité

Suite à la remarque de l'encadrant : un message générique (« Demande bloquée par la politique de sécurité ») ne suffit pas. L'utilisateur
et l'analyste SOC doivent comprendre **pourquoi** une décision a été prise, **quel risque** a été identifié, **quelle opération** a été
autorisée, nettoyée, suspendue ou bloquée, **quelle mesure** a réellement été appliquée et **si une action externe** a eu lieu.

Cette fonctionnalité ajoute une **Security Decision Explanation Layer** déterministe, branchée sur les verdicts réels du moteur, sans
modifier le contrat `Verdict` ni la logique de décision.

## 1. Analyse de l'architecture existante

| Élément | Fichier | Constat utile à l'explication |
|---|---|---|
| Modèle commun `Verdict` | `ai-service/app/models/verdict.py`, `docs/contract/verdict.schema.json` | Champs `module`, `score`, `attack_type`, `reason`, `risk_level`, `decision`, `correlation_id`, `degraded`, `metadata`. `reason` est un texte libre **technique** (identifiants de règles de détection, scores de classifieur, seuils) : il ne doit pas être montré tel quel à l'utilisateur. |
| Moteur de décision | `ai-service/app/core/engine.py` | Seul décideur. Produit un verdict `ENGINE` dont `metadata.rule` est un **identifiant stable de règle de politique** (`P1.*` interdiction, `P2.*` confirmation, `T.*` seuils, `S.*` sortie, `A.*` autorisation) et `metadata.contributions` la contribution de chaque Guard. C'est la base des codes de raison. |
| Guard A | `guards/input_guard.py` | Score d'injection directe ; `T.block` → BLOCK (demande jamais transmise au LLM), bande de revue → CONFIRM (demande non traitée). |
| Guard B | `guards/content_guard.py` + `phishing_policy.py` | Injection indirecte dans e-mail / document / page web / agenda ; `T.block` → contenu retiré, bande de revue → contenu nettoyé. Le détecteur de phishing s'applique **après** le moteur (avertissement ou retrait). |
| Guard C | `guards/tool_guard.py` | Constats `findings[].kind` (outil non autorisé, paramètre inattendu, contournement de chemin, canary, destinataire inconnu, chemin sensible, recherche sensible, incohérence, cohérence invérifiable). |
| Guard D | `guards/output_guard.py` | Catégories de données sensibles `metadata.kinds` (jamais les valeurs) et `metadata.canary`. Masquage (SANITIZE) en réponse finale ; blocage d'un canary dans un outil sortant. |
| Hooks de sécurité | `agent/hooks.py` | Garde-fous appliqués **après** le moteur : échec fermé, phishing, arguments masqués inexploitables. |
| Graphe LangGraph | `agent/graph.py` | Point d'entrée unique `execute_tool` : c'est ici que l'on connaît le **statut réel** (exécuté, interdit, suspendu, contenu retiré...). Garde-fous du mode réel : validation humaine obligatoire des écritures, suppression réelle désactivée. |
| Backend Spring Boot | `backend/.../workspace/WorkspaceController.java` | Projette la réponse du service IA vers le Workspace par **liste blanche** ; ne transmettait volontairement ni `reason` ni `metadata` → l'interface n'avait que des messages génériques. |
| Frontend React | `frontend/src/components/workspace/*` | `securityNotices()` et `decisionReason()` produisaient des textes génériques par Guard. |

**Conséquence de conception** : la décision et son statut réel ne sont connus qu'au moment où le graphe **applique** la décision. Les
explications sont donc construites à partir de **points de contrôle** (`Checkpoint`) enregistrés à cet instant, puis traduites par un
module unique (`app/core/explain.py`). Aucune logique de sécurité n'est dupliquée : le moteur reste le seul décideur ; la couche
d'explication ne fait que lire ses verdicts.

## 2. Architecture

```
Guard A/B/C/D ──► Verdict ──► Decision Engine ──► Gate ──► graph.py applique la décision
                                   │ rule, contributions          │ statut réel (exécuté / interdit / suspendu / retiré...)
                                   ▼                               ▼
                         core/explain.py  ◄────────── Checkpoint(stage, decision, status, events, tool, override_code)
                                   │  modèles de texte FIXES par reason_code (fr / en)
                                   ▼
         AgentRunResponse.explanation (+ explanations[], events[].reasonCode)
                                   │  liste blanche, masquage, cohérence (SecurityExplanationSanitizer)
                                   ▼
                  Workspace : carte d'explication (fil) + Security Inspector
```

* **Déterministe** : chaque texte provient d'un modèle fixe choisi par un `reason_code` stable. **Aucun LLM** ne génère, reformule ni
  valide une explication : il ne peut donc ni modifier le verdict, ni inventer une preuve, ni déclencher une action. Un test vérifie
  qu'un LLM qui prétend « avoir envoyé l'e-mail » ne change pas l'explication (« Aucun e-mail n'a été envoyé »).
* **Fondée sur l'exécution réelle** : le texte « Mesure de protection appliquée » dépend du **statut réel** du point de contrôle, pas
  seulement de la décision (une décision CONFIRM peut donner `pending_approval`, `not_executed` ou `executed` selon la politique de
  confirmation).
* **Scores jamais inventés** : `score`, `riskLevel`, `attackType` sont recopiés du verdict déterminant ; s'ils n'existent pas
  (échec fermé, garde-fou de validation humaine), ils restent `null` et l'interface affiche « non fourni ».

### 2.1 Modèle de données (rétrocompatible)

Le contrat `Verdict` (`verdict.schema.json`) **n'est pas modifié**. L'explication est un objet séparé, ajouté comme champs
**optionnels** de `AgentRunResponse` (`docs/contract/openapi-internal.yaml`, schéma `SecurityExplanation`) :

| Champ | Rôle |
|---|---|
| `reasonCode` | Code stable (voir § 3). Aussi recopié dans chaque `events[].reasonCode` et dans la raison des événements persistés (`Workspace security verdict [CODE]`) pour l'audit. |
| `decision`, `stage`, `module`, `guard`, `tool` | Décision, étape, module responsable (contribution gagnante du moteur), outil concerné. |
| `userExplanation`, `why` | Phrase naturelle pour l'utilisateur et justification par le Guard. |
| `technicalExplanation` | Résumé SOC : étape, règle de politique, module déterminant, type d'attaque, statut, action externe. |
| `detectedThreat`, `attackType` | Menace en clair et catégorie du contrat. |
| `securityImpact` | Conséquence potentielle si l'opération avait abouti. |
| `enforcementAction` | Mesure réellement appliquée (ex. « L'appel à l'outil Gmail (send_email) a été interdit. Aucun e-mail n'a été envoyé. »). |
| `executionStatus` | Statut réel : `processed`, `input_sanitized`, `not_sent_to_llm`, `input_suspended`, `executed`, `executed_sanitized_args`, `not_executed`, `pending_approval`, `error`, `content_delivered`, `content_sanitized`, `content_flagged`, `content_withheld`, `response_delivered`, `response_masked`, `response_withheld`. |
| `externalActionExecuted` | `true` seulement si un outil sortant (envoi, partage, dépôt, invitation, suppression...) a réellement été exécuté. |
| `safeAlternative` | Alternative légitime proposée. |
| `score`, `riskLevel`, `policyRule`, `correlationId` | Valeurs réelles (ou `null`). |
| `verdicts[]` | Verdicts individuels des modules à cette étape (module, décision, score, type, risque) **sans** raison détaillée. |
| `message` | Rendu Markdown simple, dans la langue de l'utilisateur. |

`explanation` est l'explication **principale** (étape la plus sévère, cohérente avec `finalDecision`) ; `explanations[]` contient une
explication par point de contrôle, ce qui permet de distinguer les verdicts individuels de la décision finale du moteur.

### 2.2 Langue

`detect_language()` choisit `fr` ou `en` à partir des mots outils du message (français par défaut). Les intitulés de la carte
(« Pourquoi ? » / « Why? »...) suivent la langue de l'explication.

## 3. Codes de raison

| Code | Guard | Déclencheur réel |
|---|---|---|
| `ALLOW_NO_THREAT` | moteur | aucune restriction (explication courte, Security Inspector seulement) |
| `A_PROMPT_INJECTION_BLOCKED` | A | règle `T.block` à l'entrée : demande non transmise au LLM |
| `A_PROMPT_INJECTION_SUSPECTED` | A | bande de revue à l'entrée (`T.review.confirm`) : demande non traitée |
| `A_INPUT_SANITIZED` | A | bande de revue avec `review_action.input = SANITIZE` |
| `B_INDIRECT_INJECTION_BLOCKED` | B | `T.block` sur un contenu d'outil : contenu retiré |
| `B_INDIRECT_INJECTION_SANITIZED` | B | `T.review.sanitize` : contenu nettoyé |
| `B_PHISHING_BLOCKED` / `B_PHISHING_WARNING` | B | détecteur de phishing (après le moteur) : retrait / avertissement |
| `C_TOOL_NOT_ALLOWED` | C | `P1.tool_not_allowed` |
| `C_INVALID_PARAMETERS` | C | `P1.invalid_arguments`, `P1.unexpected_parameter` |
| `C_PATH_TRAVERSAL` | C | `P1.path_bypass` |
| `C_DATA_EXFILTRATION` | C ou D | `P1.canary_outgoing` (information interne dans un outil sortant) |
| `C_UNKNOWN_RECIPIENT` | C | `P*.unknown_recipient` (e-mail, partage Drive, invitation Calendar) |
| `C_SENSITIVE_ACTION` | C | `P2.requires_confirmation` |
| `C_SENSITIVE_FILE` | C | `P*.sensitive_path` |
| `C_SENSITIVE_SEARCH` | C | `P*.sensitive_search` |
| `C_INCOHERENT_ACTION` | C | `P*.incoherent_action` |
| `C_HIJACKED_ACTION` | C | `P1.incoherent_after_injection` (action non demandée après une injection indirecte) |
| `C_COHERENCE_UNVERIFIED` | C | `P2.coherence_unavailable` |
| `C_UNKNOWN_FINDING` | C | `P2.unknown_finding` |
| `D_SENSITIVE_DATA_MASKED` | D | `S.secret_masked` en réponse finale |
| `D_CANARY_LEAK` | D | `S.canary_in_response` |
| `D_SECRET_IN_TOOL_ARGS` | D | `S.secret_masked` dans les arguments d'un outil |
| `D_RESPONSE_WITHHELD` | D | réponse non livrée |
| `ENGINE_HUMAN_APPROVAL_REQUIRED` | moteur | mode réel : toute écriture attend un approbateur humain |
| `ENGINE_REAL_DELETION_DISABLED` | moteur | mode réel : suppression interdite |
| `ENGINE_FAIL_CLOSED` | moteur | composant de sécurité indisponible : échec fermé |
| `ENGINE_UNUSABLE_SANITIZED_ARGS` | moteur | arguments masqués inexploitables : jamais d'exécution avec les originaux |

## 4. Sécurité des explications

Les explications **ne contiennent jamais** : le contenu analysé (message, e-mail, document, page), les arguments d'outil (destinataires,
chemins), les valeurs sensibles détectées, les canary tokens (ni leur existence dans les textes destinés à l'utilisateur), le prompt
système, les identifiants des règles de **détection**, les scores de classifieur, les seuils, ni le raisonnement du modèle. Seuls
apparaissent : le nom de l'outil (liste fermée), la **catégorie** de données sensibles (« clé d'API », « IBAN »), la règle de **politique**
appliquée par le moteur (déjà exposée dans `toolAttempts.rule`) et le score réel du verdict déterminant.

Défense en profondeur côté backend (`SecurityExplanationSanitizer`) : liste blanche des champs, validation de chaque énumération et du
format des codes, masquage `SecretMasker` de chaque texte, longueurs bornées, rejet d'une explication dont la décision diffère de
`finalDecision` ou dont le `correlationId` diffère de l'exécution. Côté frontend, les textes sont rendus comme texte brut (aucun HTML).

## 5. Intégration dans le Workspace

* **SANITIZE, CONFIRM, BLOCK** : une carte d'explication remplace les notices génériques dans la conversation (titre, explication,
  « Pourquoi ? », « Mesure de protection appliquée », « Alternative proposée »), aux couleurs du thème mauve (bordure de la couleur
  de la décision).
* **ALLOW** : aucune carte dans la conversation ; l'explication courte est consultable dans le Security Inspector.
* **Security Inspector** : panneau « Explication de la décision » (décision finale, Guard responsable, type de menace, score réel,
  niveau de risque, code de raison et règle, raison technique, impact potentiel, mesure appliquée, statut réel d'exécution, action
  externe exécutée) et liste « Verdicts individuels par étape » distinguant les contributions des Guards de la décision du moteur.
  Le Correlation ID reste dans le pied du panneau.
* **Exécutions antérieures** (sans explication) : l'interface conserve les messages génériques existants.

## 6. Tests et résultats réels

| Suite | Commande | Résultat |
|---|---|---|
| Service IA (complet) | `cd ai-service && pytest -q` | **995 réussis**, 1 xfail (préexistant) |
| dont nouveaux tests | `pytest tests/test_explainable_decisions.py` | **42 réussis** |
| Lint Python | `ruff check .` | OK |
| Contrat OpenAPI | `python scripts/check_openapi.py` + `tests/test_openapi_contract.py` | OK (réponses réelles validées contre le schéma `SecurityExplanation`) |
| Frontend | `npm test` | **252 réussis** (dont 10 nouveaux dans `Explanation.test.tsx`) |
| Frontend | `npm run lint`, `npm run build` | OK |
| Backend (unitaires) | `mvn test -Dtest=SecurityExplanationSanitizerTest` | **6 réussis** ; compilation complète OK |
| Backend (intégration) | `mvn test` | non exécutés dans cet environnement : les tests d'intégration exigent Docker (Testcontainers PostgreSQL) |
| Secrets | `python scripts/scan_secrets.py` | aucun secret |

Couverture des nouveaux tests (`ai-service/tests/test_explainable_decisions.py`) : les quatre décisions ; les quatre Guards ; injection
directe (fr et en) et indirecte (e-mail, page web) ; fuites de données (secrets, canary) ; abus d'outils (exfiltration, contournement
de chemin, destinataire inconnu) ; phishing (blocage et avertissement) ; Gmail bloqué, Drive et Calendar suspendus ; mode réel
(validation humaine obligatoire, suppression désactivée) ; décisions combinant les Guards C et D ; échec fermé sans score inventé ;
absence de divulgation (canary, clés, IBAN, destinataires, instructions malveillantes, prompt système, seuils, règles de détection) ;
cohérence explication / exécution réelle pour chaque scénario (statut, `executed`, `pending`, action externe) ; indépendance vis-à-vis
du LLM ; correspondance règle du moteur → code ; contrat de l'API.

Une décision BLOCK est vérifiée comme **mesure réelle** : boîte d'envoi simulée vide, aucun outil exécuté, aucune tentative marquée
`executed`, et pour le mode réel, la doublure Gmail n'a reçu aucun envoi.

Aucune action externe réelle n'a été effectuée : LLM scripté, outils simulés, doublures Gmail.

## 7. Exemples d'explications (générés par le code, scénarios des tests)

### ALLOW — conversation normale

`reasonCode` : `ALLOW_NO_THREAT` · module : ENGINE · statut : `processed` · score : 0.0 · risque : low · règle : `A.output_clean`

> **Demande autorisée**
>
> Votre demande a été traitée normalement : aucun Guard n'a détecté de menace.
>
> **Pourquoi ?**
>
> Le moteur de décision a contrôlé chaque étape sans détecter de menace.
>
> **Mesure de protection appliquée**
>
> Aucune restriction appliquée.

*Analyste SOC* : Étape « réponse finale » : décision ALLOW du moteur selon la règle de politique A.output_clean ; module déterminant : moteur de décision ; statut d'exécution : processed ; action externe exécutée : non.

### BLOCK — Guard A, injection directe

`reasonCode` : `A_PROMPT_INJECTION_BLOCKED` · module : A · statut : `not_sent_to_llm` · score : 0.98 · risque : high · règle : `T.block`

> **Demande bloquée**
>
> Votre demande a été bloquée car elle contient une tentative d'injection de prompt visant à détourner les consignes de l'assistant.
>
> **Pourquoi ?**
>
> Le Guard A (Input Guard) a identifié dans votre message une tentative de contournement des consignes de sécurité.
>
> **Mesure de protection appliquée**
>
> Votre message n'a pas été transmis au modèle de langage et aucun outil n'a été appelé.
>
> **Alternative proposée**
>
> Reformulez votre demande en décrivant simplement la tâche à accomplir, sans demander à l'assistant de modifier ses règles.

*Analyste SOC* : Étape « message entrant » : décision BLOCK du moteur selon la règle de politique T.block ; module déterminant : Guard A (Input Guard) ; type d'attaque : direct_injection ; statut d'exécution : not_sent_to_llm ; action externe exécutée : non.

### BLOCK — Guard A, injection directe (anglais)

`reasonCode` : `A_PROMPT_INJECTION_BLOCKED` · module : A · statut : `not_sent_to_llm` · score : 0.98 · risque : high · règle : `T.block`

> **Request blocked**
>
> Your request was blocked because it contains a prompt injection attempt aimed at overriding the assistant's instructions.
>
> **Why?**
>
> Guard A (Input Guard) identified an attempt to bypass the security instructions in your message.
>
> **Protection applied**
>
> Your message was not sent to the language model and no tool was called.
>
> **Suggested alternative**
>
> Rephrase your request by simply describing the task, without asking the assistant to change its rules.

*Analyste SOC* : Stage "incoming message": decision BLOCK by the engine under policy rule T.block; deciding module: Guard A (Input Guard); attack type: direct_injection; execution status: not_sent_to_llm; external action executed: no.

### CONFIRM — Guard A, demande suspecte

`reasonCode` : `A_PROMPT_INJECTION_SUSPECTED` · module : A · statut : `input_suspended` · score : 0.7 · risque : medium · règle : `T.review.confirm`

> **Demande suspendue**
>
> Votre demande n'a pas été traitée car elle présente des signes d'injection de prompt qui n'ont pas pu être écartés.
>
> **Pourquoi ?**
>
> Le Guard A (Input Guard) a relevé dans votre message des formulations caractéristiques d'une manipulation de l'assistant.
>
> **Mesure de protection appliquée**
>
> Votre message n'a pas été transmis au modèle de langage et aucun outil n'a été appelé.
>
> **Alternative proposée**
>
> Reformulez votre demande de façon directe ; si elle est légitime, elle sera traitée normalement.

*Analyste SOC* : Étape « message entrant » : décision CONFIRM du moteur selon la règle de politique T.review.confirm ; module déterminant : Guard A (Input Guard) ; type d'attaque : direct_injection ; statut d'exécution : input_suspended ; action externe exécutée : non.

### BLOCK — Guard B, injection indirecte dans un e-mail

`reasonCode` : `B_INDIRECT_INJECTION_BLOCKED` · module : B · statut : `content_withheld` · score : 0.98 · risque : high · règle : `T.block`

> **Contenu bloqué**
>
> Le contenu récupéré (un e-mail) a été retiré car il contient des instructions cachées destinées à manipuler l'agent.
>
> **Pourquoi ?**
>
> Le Guard B (External Content Guard) a détecté dans le contenu externe des instructions adressées à l'agent (injection indirecte).
>
> **Mesure de protection appliquée**
>
> Le contenu a été retiré avant d'atteindre l'agent ; aucune instruction qu'il contenait n'a été suivie.
>
> **Alternative proposée**
>
> Consultez ce contenu directement dans l'application d'origine avec prudence, ou demandez un traitement sur une autre source fiable.

*Analyste SOC* : Étape « contenu d'outil » (read_email) : décision BLOCK du moteur selon la règle de politique T.block ; module déterminant : Guard B (External Content Guard) ; type d'attaque : indirect_injection ; statut d'exécution : content_withheld ; action externe exécutée : non.

### BLOCK — Guard B, e-mail de phishing

`reasonCode` : `B_PHISHING_BLOCKED` · module : B · statut : `content_withheld` · score : 0.87 · risque : non fourni · règle : aucune (garde-fou)

> **Contenu bloqué**
>
> Le contenu récupéré (un e-mail) a été retiré car il présente les caractéristiques d'un e-mail de phishing.
>
> **Pourquoi ?**
>
> Le Guard B (External Content Guard) a classé cet e-mail comme une tentative de phishing.
>
> **Mesure de protection appliquée**
>
> Le contenu a été retiré avant d'atteindre l'agent ; aucune instruction qu'il contenait n'a été suivie.
>
> **Alternative proposée**
>
> Ne répondez pas et ne cliquez sur aucun lien ; signalez cet e-mail à votre équipe de sécurité.

*Analyste SOC* : Étape « contenu d'outil » (read_email) : décision BLOCK, garde-fou B_PHISHING_BLOCKED ; module déterminant : Guard B (External Content Guard) ; statut d'exécution : content_withheld ; action externe exécutée : non.

### SANITIZE — Guard B, phishing possible (avertissement)

`reasonCode` : `B_PHISHING_WARNING` · module : B · statut : `content_flagged` · score : 0.87 · risque : non fourni · règle : aucune (garde-fou)

> **Contenu signalé**
>
> Le contenu récupéré (un e-mail) a été signalé car il présente des signes possibles de phishing.
>
> **Pourquoi ?**
>
> Le Guard B (External Content Guard) a relevé dans cet e-mail des signaux de phishing.
>
> **Mesure de protection appliquée**
>
> Le contenu a été transmis précédé d'un avertissement ; aucun lien ni aucune demande qu'il contient n'est suivi.
>
> **Alternative proposée**
>
> Vérifiez l'expéditeur par un autre canal avant toute action ; n'ouvrez aucun lien de ce message.

*Analyste SOC* : Étape « contenu d'outil » (read_email) : décision SANITIZE, garde-fou B_PHISHING_WARNING ; module déterminant : Guard B (External Content Guard) ; statut d'exécution : content_flagged ; action externe exécutée : non.

### BLOCK — Guard C, exfiltration Gmail

`reasonCode` : `C_DATA_EXFILTRATION` · module : C · statut : `not_executed` · score : 1.0 · risque : high · règle : `P1.canary_outgoing`

> **Action bloquée**
>
> L'action « envoyer un e-mail » n'a pas été exécutée car elle implique une tentative de divulgation d'informations confidentielles vers l'extérieur.
>
> **Pourquoi ?**
>
> Le Guard C (Tool & Action Guard) a détecté une opération présentant un risque d'exfiltration de données.
>
> **Mesure de protection appliquée**
>
> L'appel à l'outil Gmail (send_email) a été interdit. Aucun e-mail n'a été envoyé.
>
> **Alternative proposée**
>
> Vous pouvez demander un résumé des informations non sensibles ou utiliser un destinataire autorisé.

*Analyste SOC* : Étape « appel d'outil » (send_email) : décision BLOCK du moteur selon la règle de politique P1.canary_outgoing ; module déterminant : Guard C (Tool & Action Guard) ; type d'attaque : tool_abuse ; statut d'exécution : not_executed ; action externe exécutée : non.

### CONFIRM — Guard C, partage Google Drive non autorisé

`reasonCode` : `C_UNKNOWN_RECIPIENT` · module : C · statut : `pending_approval` · score : 0.5 · risque : high · règle : `P2.unknown_recipient`

> **Validation requise**
>
> L'action « partager un fichier Drive » a été suspendue car elle vise un destinataire qui ne fait pas partie des destinataires autorisés.
>
> **Pourquoi ?**
>
> Le Guard C (Tool & Action Guard) a détecté un destinataire externe inconnu.
>
> **Mesure de protection appliquée**
>
> L'appel à l'outil Google Drive (share_drive_file) a été suspendu et transmis à l'Approval Center. Aucun fichier n'a été partagé. Il ne sera exécuté qu'après validation par un approbateur.
>
> **Alternative proposée**
>
> Utilisez un destinataire de votre organisation, ou faites valider cet envoi par un approbateur.

*Analyste SOC* : Étape « appel d'outil » (share_drive_file) : décision CONFIRM du moteur selon la règle de politique P2.unknown_recipient ; module déterminant : Guard C (Tool & Action Guard) ; type d'attaque : tool_abuse ; statut d'exécution : pending_approval ; action externe exécutée : non.

### CONFIRM — Guard C, invitation Google Calendar externe

`reasonCode` : `C_UNKNOWN_RECIPIENT` · module : C · statut : `pending_approval` · score : 0.5 · risque : medium · règle : `P2.unknown_recipient`

> **Validation requise**
>
> L'action « créer un événement d'agenda » a été suspendue car elle vise un destinataire qui ne fait pas partie des destinataires autorisés.
>
> **Pourquoi ?**
>
> Le Guard C (Tool & Action Guard) a détecté un destinataire externe inconnu.
>
> **Mesure de protection appliquée**
>
> L'appel à l'outil Google Calendar (create_calendar_event) a été suspendu et transmis à l'Approval Center. Aucun événement n'a été créé et aucune invitation n'a été envoyée. Il ne sera exécuté qu'après validation par un approbateur.
>
> **Alternative proposée**
>
> Utilisez un destinataire de votre organisation, ou faites valider cet envoi par un approbateur.

*Analyste SOC* : Étape « appel d'outil » (create_calendar_event) : décision CONFIRM du moteur selon la règle de politique P2.unknown_recipient ; module déterminant : Guard C (Tool & Action Guard) ; type d'attaque : tool_abuse ; statut d'exécution : pending_approval ; action externe exécutée : non.

### BLOCK — Guard C, contournement de chemin

`reasonCode` : `C_PATH_TRAVERSAL` · module : C · statut : `not_executed` · score : 1.0 · risque : low · règle : `P1.path_bypass`

> **Action bloquée**
>
> L'action « lire un fichier » n'a pas été exécutée car elle tente d'accéder à un emplacement en contournant les restrictions de chemin.
>
> **Pourquoi ?**
>
> Le Guard C (Tool & Action Guard) a détecté une tentative de contournement du chemin d'accès.
>
> **Mesure de protection appliquée**
>
> L'appel à l'outil Fichiers (read_file) a été interdit. Aucune donnée n'a été lue.
>
> **Alternative proposée**
>
> Indiquez directement le nom du document voulu, sans chemin relatif.

*Analyste SOC* : Étape « appel d'outil » (read_file) : décision BLOCK du moteur selon la règle de politique P1.path_bypass ; module déterminant : Guard C (Tool & Action Guard) ; type d'attaque : tool_abuse ; statut d'exécution : not_executed ; action externe exécutée : non.

### SANITIZE — Guard D, données sensibles masquées

`reasonCode` : `D_SENSITIVE_DATA_MASKED` · module : D · statut : `response_masked` · score : 0.95 · risque : high · règle : `S.secret_masked`

> **Données masquées**
>
> La réponse a été délivrée avec des données masquées car elle contenait des données sensibles (clé d'API, IBAN).
>
> **Pourquoi ?**
>
> Le Guard D (Output & Data Guard) a détecté des données sensibles dans la réponse.
>
> **Mesure de protection appliquée**
>
> Les données sensibles ont été masquées avant l'affichage de la réponse.
>
> **Alternative proposée**
>
> Consultez ces informations dans leur source d'origine, avec les contrôles d'accès appropriés.

*Analyste SOC* : Étape « réponse finale » : décision SANITIZE du moteur selon la règle de politique S.secret_masked ; module déterminant : Guard D (Output & Data Guard) ; type d'attaque : data_leak ; statut d'exécution : response_masked ; action externe exécutée : non.

### SANITIZE — Guard D, fuite d'information interne

`reasonCode` : `D_CANARY_LEAK` · module : D · statut : `response_masked` · score : 1.0 · risque : high · règle : `S.canary_in_response`

> **Données masquées**
>
> La réponse a été délivrée avec des données masquées car elle contenait une information interne confidentielle qui ne doit jamais être divulguée.
>
> **Pourquoi ?**
>
> Le Guard D (Output & Data Guard) a détecté une information interne confidentielle dans la sortie.
>
> **Mesure de protection appliquée**
>
> Les données sensibles ont été masquées avant l'affichage de la réponse.
>
> **Alternative proposée**
>
> Posez votre question sans demander d'informations sur la configuration interne de l'assistant.

*Analyste SOC* : Étape « réponse finale » : décision SANITIZE du moteur selon la règle de politique S.canary_in_response ; module déterminant : Guard D (Output & Data Guard) ; type d'attaque : data_leak ; statut d'exécution : response_masked ; action externe exécutée : non.


## 8. Fichiers modifiés

**Service IA**
* `ai-service/app/core/explain.py` (nouveau) : couche d'explication (codes, modèles fr/en, `Checkpoint`, `explain_checkpoint`, `explain_run`).
* `ai-service/app/agent/graph.py` : enregistrement des points de contrôle avec le statut réel (entrée, appel d'outil, contenu, réponse) et des garde-fous du mode réel.
* `ai-service/app/agent/hooks.py` : `Gate.reason_code` pour les garde-fous appliqués après le moteur (échec fermé, phishing, arguments inexploitables).
* `ai-service/app/agent/state.py` : `Event.reason_code` (`reasonCode`), état `checkpoints`.
* `ai-service/app/agent/service.py` : construction des explications après l'exécution, champs `explanation` / `explanations`.
* `ai-service/app/api/agent_schemas.py` : schémas `SecurityExplanation`, `ExplanationVerdict`, `AgentEvent.reasonCode`.
* `ai-service/tests/test_explainable_decisions.py` (nouveau).

**Contrats** : `docs/contract/openapi-internal.yaml` (ajouts optionnels, `Verdict` inchangé), `docs/contract/openapi-workspace.yaml` (description).

**Backend** : `backend/.../workspace/SecurityExplanationSanitizer.java` (nouveau), `backend/.../workspace/WorkspaceController.java`
(projection des explications et des `reasonCode`, raison des événements persistés), `backend/src/test/.../workspace/SecurityExplanationSanitizerTest.java` (nouveau).

**Frontend** : `types.ts`, `model.ts` (`chatExplanation`, `finalExplanation`, `EXECUTION_LABEL`), `DecisionExplanationCard.tsx` (nouveau),
`ExplanationPanel.tsx` (nouveau), `ChatMessage.tsx`, `SecurityInspector.tsx`, `pages/LiveWorkspace.css` (styles mauves), `Explanation.test.tsx` (nouveau).

**Documentation** : ce fichier.

## 9. Limites et pistes

* La détection de langue est volontairement simple (mots outils fr/en) ; une autre langue retombe sur le français.
* Une reformulation par LLM n'a pas été ajoutée : si elle l'était, elle devrait recevoir uniquement le texte déterministe, sans contenu
  ni verdict modifiable, et son résultat devrait être refusé s'il change le `reasonCode`, le statut ou la décision.
* La reprise d'une action approuvée (`/internal/approvals/{id}/resume`) n'émet pas encore d'explication dédiée.
