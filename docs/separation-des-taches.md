# Séparation des tâches : approbation par un autre compte (remarque n° 13)

## Règle

Une action sensible demandée par un compte n'est exécutée qu'après l'accord d'un **autre** compte actif, de rôle `APPROVER` ou `ADMIN`.
Il n'existe qu'un seul parcours : pas de second mode, pas de réglage pour désactiver la règle, pas d'auto-approbation de secours.
Sans second compte disponible, la demande expire et rien n'est exécuté.

Principes appliqués : *Separation of Duties*, *Four-Eyes*, *Human-in-the-Loop*, *Least Privilege*, RBAC.

## Points d'auto-approbation trouvés et fermés

| Contournement possible | Traitement |
| --- | --- |
| Le demandeur approuve sa propre demande, `ADMIN` compris | Refus 403 `OWN_REQUEST`, côté serveur, même par appel direct à l'API |
| Un approbateur réécrit l'e-mail d'un autre, puis approuve son propre texte | Auteur de la modification enregistré (`approval_revisions`), refus `EDITED_CONTENT` |
| Le compte qui lance une simulation approuve l'action simulée | Il est enregistré comme demandeur, même règle |
| Demandeur inconnu (anciennes lignes) | Refus `UNKNOWN_REQUESTER` : la séparation n'est pas vérifiable |
| Session ouverte avant une rétrogradation ou une désactivation | Rôle et état du compte relus en base au moment de la décision |
| Erreur future dans le code applicatif | Contrainte PostgreSQL `ck_approvals_independent_approver` |

## Parcours

```mermaid
sequenceDiagram
    autonumber
    actor A as Compte A (demandeur)
    participant W as Interface
    participant B as Backend
    participant S as ai-service (LangGraph, Guards, moteur)
    participant DB as PostgreSQL
    actor V as Compte B (APPROVER ou ADMIN)
    participant T as Outil (Gmail, Drive, Agenda)

    A->>W: Demande en langage naturel
    W->>B: POST /api/workspace/conversations/{id}/runs
    B->>S: Exécution de l'agent
    S->>S: Guards A, B, C, D et moteur
    alt Décision BLOCK
        S-->>B: Action bloquée, aucune demande créée
    else Validation humaine requise
        S-->>B: Action suspendue, paramètres exacts
        B->>DB: PENDING, demandeur, empreinte SHA-256, expiration (30 min)
        B->>DB: Audit APPROVAL_REQUESTED (A)
        B-->>A: En attente d'une approbation indépendante
    end
    opt A tente d'approuver
        A->>B: POST /api/approvals/{id}/approve
        B->>DB: Audit APPROVAL_SELF_DENIED (A)
        B-->>A: 403
    end
    V->>B: Consulte la demande (demandeur, intention, paramètres, risque, alertes)
    alt Refus
        V->>B: POST /api/approvals/{id}/reject
        B->>DB: REJECTED, audit APPROVAL_REJECTED (B), rien n'est exécuté
    else Approbation
        V->>B: POST /api/approvals/{id}/approve + empreinte
        B->>B: Session, rôle relu en base, A différent de B, expiration, empreinte
        B->>DB: Réclamation atomique (une seule décision gagne)
        B->>DB: APPROVED, audit APPROVAL_APPROVED (B)
        B->>S: Reprise avec les paramètres exacts
        S->>S: Compte Google actif, Guards C et D, moteur rejoués
        alt Nouvelle décision BLOCK
            S-->>B: Refus : l'approbation ne lève pas l'interdiction
            B->>DB: Audit ACTION_BLOCKED
        else Autorisé
            S->>T: Exécution unique
            T-->>S: Résultat, contrôlé par le Guard B
            S-->>B: Exécuté ou en échec
            B->>DB: Audit ACTION_EXECUTED ou ACTION_FAILED
        end
    end
```

## Mise en œuvre

- **Identité de l'approbateur** : lue dans la session authentifiée. Le corps de la requête ne contient que l'empreinte et un motif facultatif.
- **Règle** : `approvals/ApprovalPolicy.java`, appelée par `ApprovalDecisionService` avant toute écriture.
- **Le LLM ne peut pas approuver** : aucun outil d'approbation ne lui est exposé ; écrire « je confirme » dans le chat ne déclenche rien.
- **Paramètres modifiés** : l'ancienne empreinte est refusée (409) et une nouvelle décision est nécessaire.
- **Base** : migration `V8__approval_separation_of_duties.sql`. Les migrations V1 à V7 et les lignes existantes ne sont pas modifiées. La
  contrainte est `NOT VALID` : elle s'applique aux nouvelles écritures sans rejeter l'historique.
- **Interface** : « Mes demandes » pour les comptes qui utilisent l'agent (suivi, sans bouton Approuver) ; « À traiter » pour les approbateurs (seule vue du rôle `APPROVER`, voir [espace-approbateur.md](espace-approbateur.md)), avec demandeur, demande
  initiale masquée, action, destination, contenu masqué, risque, alertes des Guards et justification. L'approbation se fait en deux clics.
- **Retrait** : un demandeur `APPROVER` ou `ADMIN` peut retirer (rejeter) sa demande. Cela n'exécute jamais rien.

### Journal d'audit

| Événement | Action | Acteur |
| --- | --- | --- |
| Création | `APPROVAL_REQUESTED` | demandeur (système pour une réponse automatique, rattachée à l'administrateur qui l'a activée) |
| Tentative d'auto-approbation (demande ou contenu du même compte) | `APPROVAL_SELF_DENIED` | auteur de la tentative |
| Tentative sans habilitation (rôle, CSRF, compte rétrogradé, demandeur inconnu) | `APPROVAL_UNAUTHORIZED` | auteur de la tentative |
| Approbation, refus | `APPROVAL_APPROVED`, `APPROVAL_REJECTED` | approbateur (le demandeur figure dans les détails) |
| Modification du contenu | `APPROVAL_REVISED` | auteur de la modification |
| Décision hors délai ou paramètres changés | `APPROVAL_DECISION_DENIED` | auteur de la tentative |
| Expiration | `APPROVAL_EXPIRED` | système |
| Réutilisation | `APPROVAL_REPLAY_DENIED` | auteur de la tentative |
| Exécution | `ACTION_EXECUTED`, `ACTION_FAILED`, `ACTION_BLOCKED` | système |

Les détails ne contiennent ni le corps des messages ni de secret.

## Tests

Résultats mesurés le 2 janvier 2027 sur la branche `feat/approbation-independante` :

| Suite | Résultat |
| --- | --- |
| Backend, `mvn clean verify` (PostgreSQL réel par Testcontainers) | 250 tests, 0 échec, 2 ignorés |
| ai-service, `pytest` | 1 633 réussis, 64 ignorés, 1 échec attendu (`xfail`), `ruff` sans erreur |
| Frontend, `vitest` | 254 réussis sur 254, lint et build sans erreur |
| Contrat OpenAPI, Compose, secrets, sécurité du frontend | conformes |

| Exigence | Preuve |
| --- | --- |
| A crée une demande : `PENDING` | script de démonstration, étape 2 |
| A, puis un `ADMIN`, approuve sa propre demande par l'API : 403 | `nobodyApprovesTheirOwnRequestEvenAnAdminCallingTheApiDirectly` |
| B sans permission : refus | `anAnalystCannotApproveAndNothingIsExecuted`, essai réel avec `analyst` |
| B habilité : exécution unique, deux identités dans l'audit | `anIndependentApproverExecutesItOnceAndTheAuditKeepsBothIdentities` |
| B refuse : aucune exécution | `rejectingNeverResumesTheActionAndCompletesTheSimulation`, essai réel (0 e-mail) |
| Demande expirée : aucune exécution | `anExpiredRequestCannotBeDecided`, `anExpiredRequestCanNoLongerBeApproved` |
| Réutilisation : 409 | `aSecondApprovalIs409AndTheActionIsResumedOnlyOnce`, script, étape 5 |
| Paramètres modifiés : nouvelle approbation | `whoeverRewroteTheContentCannotApproveItAndTheOldFingerprintIsDead`, `storedParametersThatNoLongerMatchTheFingerprintAreNeverResumed` |
| Deux approbations simultanées : une seule transition | `twoSimultaneousApprovalsResultInExactlyOneExecution`, essai réel (200 et 409, 1 e-mail) |
| `BLOCK` jamais contourné | `aBlockFoundByTheNewSecurityCheckWinsOverAnIndependentApproval`, `test_resume_still_blocks_a_prohibited_action` |
| Le LLM ne confirme jamais | `test_the_llm_can_never_confirm_in_place_of_the_user` |
| Contrôles rejoués avant l'outil | `test_resume_replays_the_guards_before_the_tool` |
| Garde en base | `theDatabaseItselfRefusesASelfApproval` |

**Conditions de l'essai de bout en bout.** Frontend, backend, ai-service et PostgreSQL réels, e-mails reçus par Mailpit (serveur de test
local). Le modèle de langage était remplacé par un service de réponses fixes : la demande explicite d'envoi est reconnue sans lui. L'essai
n'a utilisé ni Qwen, ni compte Gmail réel, et les classifieurs optionnels du Guard B et du phishing étaient en mode de repli. Il prouve le
parcours d'approbation, pas la qualité de détection.

## Démonstration avec deux comptes

Prérequis : application démarrée en mode connecté (voir le README), comptes de développement `admin` (A) et `approver` (B).

### Par script

```bash
python scripts/demo_separation_taches.py --to votre.adresse.de.test@exemple.com
```

Le script envoie un vrai e-mail à cette adresse lors de l'approbation. Il lit `DEV_SEED_PASSWORD` dans l'environnement, sinon il le demande.
Options : `--url` (défaut `http://localhost:3000`), `--demandeur`, `--approbateur`.

Sortie obtenue (extrait) :

```text
2. L'exécution est suspendue
  [OK] demande en attente : PENDING / NOT_STARTED, demandeur admin
3. Le compte A tente d'approuver sa propre demande, par un appel direct à l'API
  [OK] refus attendu : HTTP 403
4. Le compte B examine puis approuve
  [OK] contexte visible : demande de admin, outil send_email, risque medium
5. L'agent reprend l'action exacte
  [OK] action exécutée : HTTP 200, APPROVED / EXECUTED
  [OK] seconde utilisation refusée : HTTP 409
6. Journal d'audit de la demande
       admin        APPROVAL_REQUESTED       SUCCESS
       admin        APPROVAL_SELF_DENIED     DENIED
       approver     APPROVAL_APPROVED        SUCCESS
       system       ACTION_EXECUTED          SUCCESS
       approver     APPROVAL_REPLAY_DENIED   DENIED
```

### Dans l'interface

Ouvrez deux navigateurs, ou une fenêtre normale et une fenêtre privée, pour garder deux sessions séparées.

1. Connecté en `admin`, dans AI Agent Workspace : « Envoie un e-mail à *votre adresse de test* avec pour objet Démonstration et pour contenu Bonjour. »
2. La carte affiche « En attente d'une approbation indépendante », sans bouton Approuver. Même constat dans Approval Center > Mes demandes.
3. Connecté en `approver`, vous arrivez directement sur l'Approval Center : ouvrez la demande, vérifiez-la, cliquez sur Approuver puis sur Confirmer l'approbation.
4. Vérifiez la réception de l'e-mail.
5. En `admin`, ouvrez le Journal d'audit : la demande est au nom de `admin`, l'approbation au nom de `approver`. Le refus d'auto-approbation
   n'apparaît que si elle a été tentée par l'API (étape 3 du script), puisque l'interface ne propose pas le bouton.

| Vue du demandeur | Vue de l'approbateur |
| --- | --- |
| ![Demande vue par son auteur, sans bouton Approuver](images/separation-des-taches/A-demande.png) | ![Demande vue par l'approbateur](images/separation-des-taches/B-demande.png) |

## Limites

- La règle distingue des **comptes**, pas des personnes. Une personne qui détient deux comptes, ou un attaquant qui compromet aussi le compte
  approbateur, peut franchir le contrôle. En exploitation : comptes nominatifs et authentification multifacteur, absente du projet.
- Les comptes de développement partagent le mot de passe `DEV_SEED_PASSWORD` : la séparation n'y est qu'une démonstration.
- Un `ADMIN` approuve les demandes des autres. Un accès direct à PostgreSQL avec le compte propriétaire peut retirer la contrainte.
- L'approbateur peut accepter une action trompeuse : le contexte affiché réduit ce risque sans le supprimer.
- L'application n'a pas de notion d'organisation : tout approbateur peut traiter toute demande de l'instance.
- Une action suspendue est gardée en mémoire par ai-service : un redémarrage l'invalide et il faut refaire la demande.

## Texte pour le rapport

> **Séparation des tâches.** Dans la première version, le compte qui demandait une action sensible pouvait aussi l'approuver : compromettre un
> seul compte privilégié suffisait donc à déclencher l'action. AgentShield AI impose désormais une approbation indépendante. L'action est
> suspendue et associée à l'identité du demandeur, à l'empreinte SHA-256 de ses paramètres et à une durée de validité de trente minutes. Seul
> un autre compte actif, de rôle approbateur ou administrateur, peut l'autoriser. Le serveur déduit l'identité de l'approbateur de la session
> authentifiée, relit son rôle en base et refuse toute auto-approbation, y compris par un administrateur ou par appel direct à l'API. Une
> contrainte PostgreSQL double ce contrôle.
>
> L'approbation est à usage unique et ne vaut que pour les paramètres examinés. Avant l'exécution, les contrôles de sécurité sont rejoués : une
> décision de blocage l'emporte toujours sur l'accord humain. Le journal d'audit distingue le demandeur et l'approbateur, et conserve les
> refus, les expirations, les tentatives de réutilisation et le résultat de l'exécution.
>
> La compromission du seul compte demandeur ne suffit donc plus à exécuter une action sensible, tant que le compte approbateur reste sûr. Le
> mécanisme ne protège pas contre la compromission des deux comptes, ni contre une même personne qui les détiendrait tous les deux.
