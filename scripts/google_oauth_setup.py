#!/usr/bin/env python3
"""Autorise l'agent AgentShield à utiliser Gmail et Google Drive (consentement OAuth, à faire UNE fois sur ta machine).

Prérequis (Google Cloud Console) :
  1. API Gmail et API Google Drive activées ;
  2. écran de consentement OAuth en mode « Test », avec le compte Google de TEST ajouté comme utilisateur test ;
  3. identifiant OAuth de type « Application de bureau » téléchargé en JSON (client_secret_….json), HORS du dépôt
     ou dans local-credentials/ (ignoré par Git).

Usage (depuis la racine du dépôt) :
  pip install google-auth-oauthlib
  python scripts/google_oauth_setup.py --client-secret ~/Téléchargements/client_secret_XXX.json

Le navigateur s'ouvre ; connecte-toi avec le compte de TEST et accepte. Le script écrit
local-credentials/google/token.json (droits 600), contenant le refresh token : le service IA renouvelle ensuite
lui-même le jeton d'accès. Ne jamais committer ni partager ce fichier. Pour révoquer : https://myaccount.google.com/permissions
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCOPES = {
    "gmail.readonly": "https://www.googleapis.com/auth/gmail.readonly",  # lister et lire les e-mails et pièces jointes
    "gmail.send": "https://www.googleapis.com/auth/gmail.send",          # envoyer / répondre / transférer (après validation humaine)
    "gmail.modify": "https://www.googleapis.com/auth/gmail.modify",      # libellés, archivage (après validation humaine)
    "gmail.compose": "https://www.googleapis.com/auth/gmail.compose",    # brouillons (après validation humaine)
    "drive.readonly": "https://www.googleapis.com/auth/drive.readonly",  # lister, lire, rechercher les fichiers Drive
    "drive.file": "https://www.googleapis.com/auth/drive.file",          # créer des fichiers (uniquement ceux de l'application)
    "calendar.events": "https://www.googleapis.com/auth/calendar.events",  # lire et créer des événements
}
# Partager un fichier Drive que l'application n'a pas créé exige le scope complet « drive » (option --drive-share).
DRIVE_FULL = "https://www.googleapis.com/auth/drive"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--client-secret", required=True, type=Path, help="JSON OAuth « Application de bureau » téléchargé depuis Google Cloud")
    parser.add_argument("--out", type=Path, default=ROOT / "local-credentials" / "google" / "token.json")
    parser.add_argument("--no-drive", action="store_true", help="ne demander que Gmail")
    parser.add_argument("--no-send", action="store_true", help="lecture seule (pas d'envoi d'e-mails)")
    parser.add_argument("--no-calendar", action="store_true", help="ne pas demander Google Agenda")
    parser.add_argument("--drive-share", action="store_true", help="ajouter le scope complet drive (partage de fichiers existants)")
    args = parser.parse_args()
    try:
        from google_auth_oauthlib.flow import InstalledAppFlow
    except ImportError:
        print("Installer d'abord : pip install google-auth-oauthlib", file=sys.stderr)
        return 1
    scopes = [v for k, v in SCOPES.items() if not (args.no_drive and k.startswith("drive")) and not (args.no_send and k in {"gmail.send", "gmail.modify", "gmail.compose"})
              and not (args.no_calendar and k.startswith("calendar"))]
    if args.drive_share and not args.no_drive:
        scopes.append(DRIVE_FULL)
    flow = InstalledAppFlow.from_client_secrets_file(str(args.client_secret), scopes)
    creds = flow.run_local_server(port=0, prompt="consent", access_type="offline", open_browser=True)
    if not creds.refresh_token:
        print("Aucun refresh token reçu : révoquer l'accès puis relancer (prompt=consent).", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(args.out.parent, stat.S_IRWXU)
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(json.loads(creds.to_json()), f)
    os.chmod(args.out, 0o600)  # le conteneur lit le fichier : sous Linux, rendre lisible à l'utilisateur du conteneur si besoin
    print(f"Identifiants écrits dans {args.out} (scopes : {', '.join(k for k, v in SCOPES.items() if v in scopes)}).")
    print("Ne jamais committer ce fichier. Démarrer ensuite l'agent connecté : voir docs/architecture/agent-mail-drive.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
