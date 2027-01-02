#!/usr/bin/env python3
"""Démonstration : une action sensible n'est exécutée qu'après l'accord d'un AUTRE compte habilité.

Prérequis : application démarrée en mode connecté (LLM réel, Gmail ou Mailpit). Bibliothèque standard uniquement.

    python scripts/demo_separation_taches.py --to votre.adresse.de.test@exemple.com

Un e-mail est RÉELLEMENT envoyé à --to lors de l'étape 4 : utilisez une adresse à vous, présente dans AGENT_SEND_ALLOWLIST si cette
liste est renseignée. Le mot de passe des comptes vient de DEV_SEED_PASSWORD, sinon il est demandé (jamais en argument ni affiché).
Code de sortie 0 si chaque étape a donné le résultat attendu.
"""
from __future__ import annotations

import argparse
import getpass
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request
import uuid


class Session:
    """Session HTTP d'un utilisateur : cookies de connexion et jeton CSRF, comme le navigateur."""

    def __init__(self, base: str, username: str, password: str) -> None:
        self.base, self.username = base.rstrip("/"), username
        self.jar = http.cookiejar.CookieJar()
        self.http = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        status, body = self.call("POST", "/api/auth/login", {"username": username, "password": password})
        if status != 200:
            sys.exit(f"Connexion de {username} impossible (HTTP {status}) : {body}")
        self.role = body.get("role")

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        headers = {"Accept": "application/json"}
        token = next((c.value for c in self.jar if c.name == "XSRF-TOKEN"), None)
        if token:
            headers["X-XSRF-TOKEN"] = token
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with self.http.open(request, timeout=600) as response:
                raw, status = response.read(), response.status
        except urllib.error.HTTPError as error:
            raw, status = error.read(), error.code
        except urllib.error.URLError as error:
            sys.exit(f"Application injoignable ({self.base}) : {error.reason}")
        try:
            return status, json.loads(raw) if raw else {}
        except ValueError:
            return status, {}


def check(label: str, ok: bool, detail: str) -> None:
    print(f"  [{'OK' if ok else 'ECHEC'}] {label} : {detail}")
    if not ok:
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://localhost:3000")
    parser.add_argument("--demandeur", default="admin", help="compte A (admin montre que la règle vaut aussi pour lui)")
    parser.add_argument("--approbateur", default="approver", help="compte B, APPROVER ou ADMIN")
    parser.add_argument("--to", required=True, help="destinataire de l'e-mail de test")
    args = parser.parse_args()
    password = os.environ.get("DEV_SEED_PASSWORD") or getpass.getpass("Mot de passe des comptes de développement : ")
    a, b = Session(args.url, args.demandeur, password), Session(args.url, args.approbateur, password)
    print(f"Compte A : {a.username} ({a.role})   Compte B : {b.username} ({b.role})\n")

    print("1. Le compte A demande une action sensible à l'agent")
    status, conversation = a.call("POST", "/api/workspace/conversations", {})
    check("conversation créée", status in (200, 201), f"HTTP {status}")
    message = f"Envoie un e-mail à {args.to} avec pour objet Démonstration AgentShield et pour contenu Bonjour, ceci est un message de test."
    status, run = a.call("POST", f"/api/workspace/conversations/{conversation['id']}/runs", {"requestId": str(uuid.uuid4()), "message": message})
    result = run.get("result") or run
    approval_id = (result.get("pendingAction") or {}).get("approvalId")
    check("demande traitée par l'agent", status == 200 and bool(approval_id), f"HTTP {status}, décision {result.get('finalDecision')}, demande {approval_id}")

    print("2. L'exécution est suspendue")
    status, view = a.call("GET", f"/api/workspace/approvals/{approval_id}")
    check("demande en attente", view.get("status") == "PENDING" and view.get("executionStatus") == "NOT_STARTED",
          f"{view.get('status')} / {view.get('executionStatus')}, demandeur {view.get('requestedBy')}")
    decision = {"parametersHash": view["parametersHash"]}

    print("3. Le compte A tente d'approuver sa propre demande, par un appel direct à l'API")
    status, refused = a.call("POST", f"/api/approvals/{approval_id}/approve", decision)
    check("refus attendu", status == 403, f"HTTP {status}, {refused.get('message')}")
    _, view = a.call("GET", f"/api/workspace/approvals/{approval_id}")
    check("toujours suspendue", view.get("status") == "PENDING" and view.get("executionStatus") == "NOT_STARTED", view.get("status"))

    print("4. Le compte B examine puis approuve")
    status, seen = b.call("GET", f"/api/approvals/{approval_id}")
    check("contexte visible", status == 200 and seen.get("approvalBlock") is None, f"demande de {seen.get('requestedBy')}, outil {seen.get('toolName')}, risque {seen.get('riskLevel')}")
    print(f"       demande initiale : {seen.get('initialRequest')}")
    print(f"       alertes : {', '.join(g['module'] + ' ' + g['decision'] + (' ' + g['reasonCode'] if g.get('reasonCode') else '') for g in seen.get('guardAlerts') or []) or 'aucune'}")
    status, approved = b.call("POST", f"/api/approvals/{approval_id}/approve", decision)
    print("5. L'agent reprend l'action exacte")
    check("action exécutée", status == 200 and approved.get("executionStatus") == "EXECUTED",
          f"HTTP {status}, {approved.get('status')} / {approved.get('executionStatus')}, {approved.get('executionDetail') or approved.get('message')}")
    status, _ = b.call("POST", f"/api/approvals/{approval_id}/approve", decision)
    check("seconde utilisation refusée", status == 409, f"HTTP {status}")

    print("6. Journal d'audit de la demande")
    _, events = b.call("GET", f"/api/approvals/{approval_id}/history")
    for event in events:
        print(f"       {event['timestamp'][:19]}  {event.get('actor') or '-':<12} {event['action']:<24} {event['outcome']}")
    actors = {(e["actor"], e["action"]) for e in events}
    check("deux identités distinctes", (a.username, "APPROVAL_SELF_DENIED") in actors and (b.username, "APPROVAL_APPROVED") in actors,
          f"refus de {a.username}, approbation de {b.username}")
    print("\nDémonstration réussie : l'action n'a été exécutée qu'après l'accord du second compte.")


if __name__ == "__main__":
    main()
