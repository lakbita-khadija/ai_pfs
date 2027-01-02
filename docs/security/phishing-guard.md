# Détecteur de phishing (e-mails lus par l'agent) — note d'intégration pour É2

> **Statut : branché** dans `app/agent/hooks.py` (`_check_phishing`) sur `read_email` et `list_emails`, avec une variante :
> `suspect` laisse le contenu lisible précédé d'un avertissement (au lieu d'une confirmation), `phishing` le retire.
> Activation : `AGENT_PHISHING_GUARD=on` (par défaut avec les outils réels). Voir `docs/architecture/agent-mail-drive.md`.

Contexte : l'agent doit pouvoir **répondre aux e-mails**. Un e-mail piégé peut contenir une injection (Guard B) mais aussi
une arnaque classique (faux lien, demande de virement, mot de passe demandé par réponse). Ce module note le risque de
phishing d'un e-mail ; il ne décide de rien.

## Interface (`ai-service/app/guards/phishing_guard.py`)

```python
guard = PhishingGuard.load()                       # charge models_cache/phishing_best.joblib ; sinon mode dégradé
a = guard.check({"subject": ..., "body": ..., "sender": "Nom <adresse@domaine>", "correlation_id": ...,
                 # facultatifs :
                 "headers": {"Reply-To": ..., "Authentication-Results": ...},
                 "links": [{"text": "texte affiché", "href": "adresse réelle"}]})
a.score      # 0..1 (probabilité de phishing)
a.flagged    # alerte : modèle au-dessus du seuil calibré, ou règle technique
a.level      # « ok » | « suspect » | « phishing »
a.reason     # texte court, sans contenu de l'e-mail
a.signals    # signaux en clair : « lien imitant une marque », « expéditeur de messagerie gratuite », ...
a.degraded   # True si le modèle est absent (score issu des seuls signaux forts)
```

## Indices techniques (`app/guards/phishing_technical.py`)
| Signal | Effet |
|---|---|
| lien affichant une marque connue mais menant ailleurs ; domaine à une faute près d'une marque ; DMARC en échec | alerte à lui seul (`suspect`) ; avec le modèle : `phishing` |
| SPF en échec sans DKIM valide ; Reply-To vers une messagerie gratuite d'un autre domaine | alerte seulement si le score atteint 60 % du seuil |
| DKIM en échec, Reply-To d'un autre domaine, SPF ou DMARC en échec | annulent la dispense « expéditeur officiel » |

- `Authentication-Results` n'est fiable que s'il est posé par **notre** serveur de réception : ne transmettre que le premier.
- L'absence d'en-tête n'est pas un échec. Un « pass » ne rassure pas à lui seul.
- Les outils `read_email` actuels (simulé et Mailpit) ne renvoient **ni en-têtes ni liens HTML** : dans l'agent, seules les
  règles sur l'expéditeur et les adresses écrites dans le corps agiraient. Il faudrait enrichir le retour de l'outil (É2).

## Branchement à l'agent : autoriser, avertir, bloquer (proposition, **pas appliquée**)
`app/guards/phishing_policy.py` traduit le résultat en une décision, sans toucher au code des autres membres :

| `level` | Décision | Dans le moteur | Effet |
|---|---|---|---|
| `ok` | autoriser | décision du Guard B inchangée | l'e-mail est donné à l'agent |
| `suspect` | avertir | `CONFIRM` | un humain voit la raison et accepte ou non la lecture |
| `phishing` | bloquer | `BLOCK` | contenu retiré avant le modèle de langage |

Sans modèle : au minimum « avertir ». Erreur du guard : blocage (échec fermé). La décision du Guard B n'est jamais
desserrée. Si le Guard B demande un nettoyage (`SANITIZE`) et le phishing un avertissement, le contenu est retiré, car le
graphe ne sait pas faire les deux.

Fichiers des autres membres à modifier : `app/agent/hooks.py` (ci-dessous) et `app/agent/service.py` (ajouter
`guards["phishing"] = PhishingGuard.load()`). Le contrat `models/verdict.py` ne change pas : l'événement est rattaché au
module B avec une raison « phishing possible ». Un module « E » propre demanderait une PR de contrat relue par É2 et É3.

Le correctif de `hooks.py` a été essayé sur une copie jetable : les tests `test_agent_*` passent et les trois décisions
sortent comme prévu avec un faux guard. Les parcours de confirmation (approuver / refuser) n'ont pas de test dédié.

```diff
diff --git a/ai-service/app/agent/hooks.py b/ai-service/app/agent/hooks.py
index b743ecf..1a8fa36 100644
--- a/ai-service/app/agent/hooks.py
+++ b/ai-service/app/agent/hooks.py
@@ -24,6 +24,7 @@ from dataclasses import dataclass, field
 from typing import Any, Protocol
 
 from ..core.engine import EngineDecision, PolicyDecisionEngine, SessionState, Stage
+from ..guards.phishing_policy import ALLOW, BLOCK, assess_read_email
 from ..guards.tool_guard import ToolGuard
 from ..models.verdict import Verdict
 from .state import Event
@@ -175,6 +176,22 @@ class EngineHooks:
         gate, decision = self._gate("tool_content", Stage.TOOL_RESULT, [v], ctx)
         if decision is not None and decision.decision == "SANITIZE":
             gate.cleaned = v.cleaned
+        if tool == "read_email" and "phishing" in self.guards:
+            return self._check_phishing(text, ctx, gate)
+        return gate
+
+    def _check_phishing(self, text: str, ctx: HookContext, gate: Gate) -> Gate:
+        """autoriser : rien ; avertir : CONFIRM ; bloquer : BLOCK. Ne desserre jamais la décision déjà prise."""
+        try:
+            found = assess_read_email(self.guards["phishing"], text, ctx.correlation_id)
+        except Exception as exc:  # noqa: BLE001 - échec fermé
+            return self._failure("tool_content", "B", exc)
+        if found.action == ALLOW or gate.decision == "BLOCK":
+            return gate
+        # un contenu à nettoyer ET à confirmer est retiré : le graphe ne sait pas faire les deux
+        wanted = "BLOCK" if found.action == BLOCK or gate.decision == "SANITIZE" else "CONFIRM"
+        gate.decision, gate.reason = wanted, f"phishing possible : {found.reason}"
+        gate.events.append(Event("tool_content", "B", wanted, found.score, gate.reason))
         return gate
 
     def check_final_response(self, text, ctx):
```

**Coût à accepter avant de brancher** : sur le jeu inventé le plus dur (`emails_blind2`), environ 22 % des e-mails légitimes
déclencheraient un avertissement ou un blocage, dont 9 % un blocage. Pour commencer, on peut transformer « bloquer » en
« avertir » (rien n'est retiré sans qu'un humain le voie).

## Données et modèle
- Synthétique multilingue fr / en / ar / es (`evaluation/phishing/atoms.py`, `synth.py`) : phishing **avec et sans lien** (fraude au
  virement, cartes cadeaux, mot de passe demandé par réponse) et négatifs difficiles (urgence interne, alerte bancaire, alerte de
  connexion légitime, sensibilisation au phishing). Les phrases de dev/test sont des variantes **jamais vues** à l'entraînement.
- Jeux réels (combinés au synthétique, 11 277 e-mails réels en entraînement) :
  - **CEAS-08** (8 000 e-mails tirés du CSV du dépôt `php4life/phishing-email-dataset`, anglais, label 1 = spam/phishing) ;
  - **phishing_pot**, Enron, Nazario, Nigerian et modèles de courriels Discourse (voir les licences dans
    `evaluation-ameliorations.md`) ;
  - **corpus bilingue EN/AR** (300 e-mails, licence GPL-3.0 : à citer si redistribué), découpé par groupe pour éviter les fuites.
  Découpe train / dev / test, dédoublonnage (Jaccard 5-grammes) contre le synthétique et à l'intérieur de chaque source ; le test réel
  n'est jamais lu par la sélection. Les fichiers réels sont dans `.gitignore` : on les régénère avec les commandes ci-dessous.
- Sélection : 6 modèles (TF-IDF mots + caractères + signaux), seuil calibré sur une moitié de `dev`, mesure sur l'autre moitié :
  modèle retenu sur dev en retirant une source entière (`python -m evaluation.phishing.tune`).

## Commandes
```bash
cd ai-service
python -m evaluation.phishing.build_data --train 1500 --dev 300 --test 300      # dataset synthétique
# jeux réels (cloner les deux dépôts publics hors du projet)
python -m evaluation.phishing.external --source <php4life>/CEAS_08.csv --name ceas --subject-col subject --body-col body \
  --sender-col sender --label-col label --positive-labels 1 --negative-labels 0 --lang en --max-rows 8000
python -m evaluation.phishing.prepare_bilingual <corpus_bilingue> bilingual.csv
python -m evaluation.phishing.external --source bilingual.csv --name bilingual --body-col body --lang-col lang \
  --label-col label --group-col group --positive-labels 1 --negative-labels 0
python -m evaluation.build_public --src <depots> --tests <eval_sets>
python -m evaluation.phishing.legit_templates --src <depots> --tests <eval_sets>
python -m evaluation.phishing.select_best --only tfidf-logreg --write-doc       # calibre et sauvegarde le modèle retenu
python -m evaluation.phishing.select_best --final-test --no-save                # mesure finale (une seule fois)
```

## Résultats actuels
Tableaux avant / après : [`evaluation-ameliorations.md`](../evaluation/reports/evaluation-ameliorations.md). Sélection sur dev :
[`phishing-model-selection.md`](../evaluation/reports/phishing-model-selection.md).

## Réduire les faux positifs : trois niveaux
| `level` | Condition | Conduite proposée |
|---|---|---|
| `ok` | pas d'alerte | traiter normalement |
| `suspect` | alerte du modèle ou d'une règle, sans les conditions ci-dessous | un humain valide |
| `phishing` | alerte du modèle **et** (signal technique fort, ou score ≥ seuil haut calibré, ≈ 0,89) | ne pas répondre, signaler |

Si l'expéditeur est sur le domaine officiel d'une organisation connue et que tous les liens (au moins un) y mènent, le seuil
d'alerte monte (≈ 0,97), sauf signal technique contraire. Une adresse d'expéditeur se falsifie : cette dispense suppose que
la messagerie en amont vérifie SPF / DKIM / DMARC. Les seuils sont calibrés sur `dev` et enregistrés dans le fichier modèle.

## Limites connues
- Les e-mails réels sont presque tous en anglais ; le français et l'espagnol reposent sur du synthétique et des modèles de
  courriels. Aucun vrai corpus légitime fr / ar avec licence claire n'a été trouvé.
- Faux positifs encore élevés sur les notifications légitimes (17 % sur les modèles Mastodon) et la darija.
- Environ un tiers des phishing inventés « à l'aveugle » n'est pas signalé : le guard ne suffit pas seul.
- Les pièces jointes ne sont pas lues. Un score bas n'est pas un feu vert.
