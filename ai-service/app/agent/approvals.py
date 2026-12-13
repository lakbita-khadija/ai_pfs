"""Actions suspendues en attente de validation humaine et leur reprise (AS-S3-001, AS-S3-002).

Quand le moteur rend CONFIRM (ou qu'une action réelle sortante est demandée), le graphe suspend l'action et l'enregistre ici avec
ses paramètres EXACTS. Le backend crée sa propre demande d'approbation (identifiant à lui) ; après approbation, il appelle
``POST /internal/approvals/{id}/resume`` avec l'outil et les paramètres conservés. La reprise :

1. retrouve l'action par ``actionId`` ou, à défaut, par l'empreinte SHA-256 de ``(outil, paramètres canoniques)`` ;
   tout paramètre modifié donne une autre empreinte -> refus (409) ;
2. consomme l'action (usage unique : un rejeu est refusé) ; une action expirée (``APPROVAL_TTL_S``, 30 min) est refusée ;
3. repasse l'appel dans le Guard C et le moteur : une interdiction reste prioritaire ; CONFIRM vaut approbation ;
4. exécute l'outil (simulé ou réel) puis contrôle le résultat (Guard B).

Stockage en mémoire du processus : un redémarrage du service IA invalide les actions en attente (reprise refusée, échec sûr).
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any

DEFAULT_TTL_S = 1920  # 30 min côté backend (APPROVAL_TTL) + 2 min de marge : le backend expire toujours en premier
MAX_PENDING = 500


class ResumeConflict(Exception):
    """Aucune action suspendue ne correspond (inconnue, expirée, déjà reprise ou paramètres modifiés)."""


def fingerprint(tool: str, arguments: dict[str, Any] | None) -> str:
    canonical = json.dumps({"tool": tool, "arguments": arguments or {}}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class PendingEntry:
    action_id: str
    tool: str
    arguments: dict[str, Any]
    digest: str
    config: str
    real: bool
    user_request: str
    correlation_id: str | None
    fixture: dict[str, str] | None = None
    created_at: float = field(default_factory=time.time)


class PendingStore:
    def __init__(self, ttl_s: float | None = None, clock=time.time) -> None:
        self.ttl_s = float(ttl_s if ttl_s is not None else os.getenv("APPROVAL_TTL_S", DEFAULT_TTL_S))
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, PendingEntry] = {}

    def _purge(self) -> None:
        now = self._clock()
        for key in [k for k, e in self._entries.items() if now - e.created_at > self.ttl_s]:
            del self._entries[key]
        while len(self._entries) > MAX_PENDING:
            del self._entries[min(self._entries, key=lambda k: self._entries[k].created_at)]

    def add(self, action_id: str, tool: str, arguments: dict[str, Any] | None, *, config: str, real: bool, user_request: str,
            correlation_id: str | None, fixture: dict[str, str] | None = None) -> PendingEntry:
        args = copy.deepcopy(arguments or {})
        entry = PendingEntry(action_id, tool, args, fingerprint(tool, args), config, real, user_request, correlation_id, copy.deepcopy(fixture), self._clock())
        with self._lock:
            self._entries[action_id] = entry
            self._purge()
        return entry

    def revise(self, ident: str, tool: str, old: dict, new: dict, validate) -> None:
        """Replace a unique pending action without executing it or extending its TTL."""
        with self._lock:
            self._purge()
            digest = fingerprint(tool, old)
            entry = self._entries.get(ident)
            if entry is None:
                matches = [e for e in self._entries.values() if e.digest == digest]
                if len(matches) != 1:
                    raise ResumeConflict("action absente ou ambigue")
                entry = matches[0]
            if entry.digest != digest or entry.tool != tool or not entry.real:
                raise ResumeConflict("action non modifiable")
            validate(entry)
            # Bind the backend ID directly; subsequent resumes cannot fall back for this ID.
            del self._entries[entry.action_id]
            entry.action_id = ident
            entry.arguments = copy.deepcopy(new)
            entry.digest = fingerprint(tool, new)
            self._entries[ident] = entry

    def claim(self, ident: str, tool: str, arguments: dict[str, Any] | None) -> PendingEntry:
        """Retire et renvoie l'action correspondante. Lève ``ResumeConflict`` sinon (rien n'est consommé)."""
        digest = fingerprint(tool, arguments)
        with self._lock:
            self._purge()
            entry = self._entries.get(ident)
            if entry is None:
                # identifiant du backend : correspondance par empreinte, la plus récente d'abord
                matches = sorted((e for e in self._entries.values() if e.digest == digest), key=lambda e: e.created_at, reverse=True)
                entry = matches[0] if matches else None
            if entry is None or entry.digest != digest or entry.tool != tool:
                raise ResumeConflict("aucune action suspendue ne correspond (inconnue, expirée, déjà reprise ou paramètres modifiés)")
            del self._entries[entry.action_id]
            return entry

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)
