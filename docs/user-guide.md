# Guide utilisateur (AS-S4-029)

Connexion avec un compte fourni par l'administrateur. Les pages visibles dépendent du rôle.

| Rôle | Peut faire |
|---|---|
| ANALYST | Consulter la vue d'ensemble, le Lab, les événements, l'audit, les analyses, **voir** les approbations |
| APPROVER | Idem + **approuver / refuser** les demandes d'approbation |
| ADMIN | Idem + **exporter le journal d'audit en CSV** |

## Pages
- **Vue d'ensemble** : indicateurs, graphiques, activité récente, état des services.
- **Lab d'attaque** : choisir l'un des cinq scénarios, lancer la simulation ; le résultat compare l'agent non protégé et protégé (étapes, décision, score).
- **Surveillance des menaces** : liste filtrable des événements de sécurité, détail (données sensibles masquées).
- **Centre d'approbations** : demandes en attente, détail avec paramètres masqués, **Approuver** ou **Refuser** (rôle APPROVER/ADMIN). Une demande expire automatiquement.
- **Journal d'audit** : événements d'audit paginés ; l'ADMIN dispose de « Exporter en CSV ».
- **Analyses de détection** : métriques par module (précision, rappel, matrice de confusion).
- **Paramètres** : réglages du compte et de l'affichage.

## Bon à savoir
- Les secrets détectés sont masqués avant tout enregistrement.
- Une action refusée (403) signifie que le rôle ne permet pas l'opération ; une session expirée (401) renvoie à la connexion.
