# Espace de l'approbateur : moindre privilège par rôle

Le compte `APPROVER` examine et décide. Il n'utilise pas l'agent, ne surveille pas la plateforme et ne la configure pas. L'architecture RBAC
existante est conservée : les permissions viennent de `auth/Permissions.java`, le menu s'en déduit et chaque endpoint vérifie lui-même le rôle.

## Ce que voit chaque rôle

| Page | `ANALYST` | `APPROVER` | `ADMIN` |
| --- | --- | --- | --- |
| Vue d'ensemble | Activité de l'agent | Demandes en attente, approuvées, refusées, expirées | Activité de l'agent |
| AI Agent Workspace | oui | non | oui |
| Live Security Monitor, Threats & Incidents, Detection Analytics | oui | non | oui |
| Approval Center | Ses demandes, sans décision | Demandes à traiter | À traiter, et ses demandes |
| Journal d'audit | Complet | Lecture seule, demandes d'approbation uniquement | Complet, avec export |
| Paramètres | Complets, en lecture | Mon compte : profil et préférences | Complets |

L'approbateur arrive sur l'Approval Center après connexion, sauf s'il avait demandé une autre page autorisée, par exemple le lien d'une demande.
Le badge du menu indique le nombre de demandes qu'il peut traiter. Les catégories vides ne sont pas affichées.

## Contrôles côté serveur

| Accès direct par un `APPROVER` | Réponse |
| --- | --- |
| `/api/workspace/**` (conversations, documents, brouillons, réponses automatiques) | 403 |
| `/api/security/events`, `/api/incidents`, `/api/dashboard/*`, `/api/analytics/metrics`, `/api/simulations/*` | 403 |
| `/api/policy`, `/api/system/services`, `/api/system/integrations/**`, `/api/system/auto-replies` | 403 |
| `/api/approvals/{id}/revise` : il décide du contenu, il ne l'écrit pas | 403 |
| `/api/audit/log` | 200, limité à `resource_type = 'approval'` d'après la session ; aucun filtre ne l'élargit |
| `/api/audit/log/export`, `/api/audit/events` | 403 |

Les règles de décision sont celles de [separation-des-taches.md](separation-des-taches.md), sans second mécanisme : auto-approbation refusée,
administrateur compris, et décision `BLOCK` toujours prioritaire.

## Captures

Interface actuelle : [galerie](../screenshots/README.md).

## Tests

| Suite | Résultat (2 janvier 2027) |
| --- | --- |
| Backend, `mvn clean verify` | 269 tests, 0 échec, 2 ignorés |
| Frontend, `vitest` | 263 réussis sur 263, lint et build sans erreur |

`ApproverLeastPrivilegeTest` vérifie les accès directs en lecture et en écriture et le périmètre du journal. `PermissionMatrixTest` compare les
trois rôles au contrat OpenAPI, endpoint par endpoint. Le service IA n'est pas modifié par cette évolution.

## Limites

- L'application n'a pas de notion d'équipe : le périmètre d'un approbateur couvre toutes les demandes d'approbation de l'instance.
- Un changement de rôle s'applique au menu et aux lectures à la connexion suivante. La décision, elle, relit le rôle en base.
- Il n'existe pas de page d'administration des utilisateurs dans l'application : les comptes sont gérés côté serveur.
