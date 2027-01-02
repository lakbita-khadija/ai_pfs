"""Couches 5 et 7 — politique DLP contextuelle et justification.

Séparation explicite : détection (``Finding``) -> classification de sensibilité (``SENSITIVITY``) -> contexte (canal, destination)
-> décision (``decide``) -> masquage éventuel (``OutputGuard.mask``). Une entité « personne » détectée n'est donc pas
automatiquement masquée partout : dans les arguments d'une action approuvée, un nom ou une adresse e-mail saisis par l'utilisateur
restent des valeurs opérationnelles exactes (comportement existant, conservé).

Matrice (``docs/security/guard-d-v2/architecture.md``) :

=================  ===============  =========================================
sensibilité        réponse affichée  arguments d'une action sortante
=================  ===============  =========================================
low (ICE)          ALLOW             ALLOW
medium (personne,  MASK              ALLOW (valeur opérationnelle, signalée)
e-mail, tél.)
high (CIN, RIB,    MASK              MASK (``output.mask_patterns``)
IBAN, carte)
critical (secret,  MASK              BLOCK (``output.block_in_outgoing_tool``)
clé, canary)
=================  ===============  =========================================

Aucune politique existante n'est assouplie : la seule nouveauté côté sortant est le BLOCK des secrets critiques (plus strict).
"""
from __future__ import annotations

SENSITIVITY = {
    "company_id": "low",
    "person": "medium", "email": "medium", "phone": "medium", "address": "medium",
    "national_id": "high", "bank_account": "high", "iban": "high", "credit_card": "high",
    "secret": "critical", "api_key": "critical", "canary": "critical",
}
LABELS = {
    "person": "un nom de personne", "email": "une adresse e-mail", "phone": "un numéro de téléphone", "address": "une adresse postale",
    "national_id": "un numéro d'identification personnel", "bank_account": "des coordonnées bancaires (RIB)", "iban": "un IBAN",
    "credit_card": "un numéro de carte bancaire", "secret": "un secret (mot de passe ou clé privée)", "api_key": "une clé API ou un jeton",
    "canary": "un jeton témoin (canary)", "company_id": "un identifiant public d'entreprise (ICE)",
}


def decide(kind: str, channel: str, *, mask_kinds: frozenset[str] | None = None, block_kinds: frozenset[str] = frozenset()) -> str:
    """ALLOW | MASK | BLOCK pour une entité ``kind`` selon le canal."""
    sens = SENSITIVITY.get(kind, "high")
    if sens == "low":
        return "ALLOW"
    if channel == "tool_arguments":
        if kind == "canary" or kind in block_kinds:
            return "BLOCK"
        return "MASK" if mask_kinds is None or kind in mask_kinds else "ALLOW"
    return "MASK"


def justify(kinds: list[str] | set[str], channel: str, decision: str) -> list[str]:
    """Phrases d'explication, sans jamais la valeur détectée."""
    out: list[str] = []
    for kind in sorted(set(kinds), key=lambda k: ("low", "medium", "high", "critical").index(SENSITIVITY.get(k, "high")), reverse=True):
        label = LABELS.get(kind, "une donnée sensible")
        if channel == "tool_arguments" and decision == "BLOCK" and SENSITIVITY.get(kind) == "critical":
            out.append(f"{label[0].upper()}{label[1:]} a été détecté(e). Son transfert externe est interdit.")
        elif SENSITIVITY.get(kind) == "low":
            out.append(f"{label[0].upper()}{label[1:]} a été repéré(e) ; donnée publique, conservée.")
        else:
            out.append(f"{label[0].upper()}{label[1:]} a été masqué(e).")
    return out


__all__ = ["LABELS", "SENSITIVITY", "decide", "justify"]
