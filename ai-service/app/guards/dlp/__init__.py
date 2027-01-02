"""Guard D V2 — Hybrid Context-Aware Data Loss Prevention.

Couches (voir ``docs/security/guard-d-v2/architecture.md``) :

1. ``normalize`` : normalisation sécurisée (invisibles, NFKC, espaces, lettres espacées) avec table de correspondance des positions ;
2. ``rules``     : détection déterministe (secrets, identifiants marocains, coordonnées) — appliquée au texte normalisé ;
3. ``person``    : détection contextuelle des noms de personne (Presidio/spaCy) avec score d'évidence calibré ;
4. fusion        : chevauchements, priorités, déduplication, absence de double masquage (``rules.protected_spans``) ;
5. ``policy``    : sensibilité -> décision selon le canal et la destination (détection ≠ masquage) ;
6. masquage      : ``OutputGuard.mask`` sur le texte ORIGINAL (positions reportées) ;
7. ``policy.justify`` : justification lisible, sans jamais la valeur.

Sélection : ``DLP_GUARD_D_VERSION=v2`` (défaut) ou ``v1`` (retour arrière immédiat, comportement des PR 55-57).
"""
from __future__ import annotations

import os


def version() -> str:
    value = os.environ.get("DLP_GUARD_D_VERSION", "v2").strip().lower()
    return value if value in {"v1", "v2"} else "v2"
