"""Connecteur Google Agenda de l'agent réel : lire les prochains événements, créer un événement.

Scope : ``calendar.events``. La description d'un événement (souvent écrite par un tiers qui a envoyé l'invitation) est une
donnée NON FIABLE : elle passe par le Guard B. La création (avec invités) est une action sortante : validation humaine.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from .google_api import GoogleAPI, GoogleAPIError
from .google_auth import GoogleCredentials

CALENDAR_BASE = "https://www.googleapis.com/calendar/v3/"
MAX_EVENTS = 20
MAX_DESCRIPTION = 4000
MAX_DURATION = timedelta(hours=24)


def parse_time(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError) as exc:
        raise GoogleAPIError("date invalide : format ISO 8601 attendu (ex. 2026-12-08T10:00:00+01:00)") from exc
    if dt.tzinfo is None:
        raise GoogleAPIError("date sans fuseau horaire : préciser le décalage (ex. +01:00)")
    return dt


class CalendarClient:
    def __init__(self, credentials: GoogleCredentials | None = None, transport: httpx.BaseTransport | None = None, clock=lambda: datetime.now(timezone.utc)) -> None:
        self.api = GoogleAPI(CALENDAR_BASE, credentials, transport)
        self._clock = clock

    def list_events(self, days_ahead: int = 7, max_results: int = 10) -> list[dict[str, Any]]:
        now = self._clock()
        params = {"timeMin": now.isoformat(), "timeMax": (now + timedelta(days=max(1, min(int(days_ahead), 30)))).isoformat(),
                  "singleEvents": "true", "orderBy": "startTime", "maxResults": max(1, min(int(max_results), MAX_EVENTS))}
        data = self.api.get_json("calendars/primary/events", params=params)
        out = []
        for e in data.get("items") or []:
            out.append({
                "id": e.get("id"), "summary": str(e.get("summary", ""))[:300],
                "start": (e.get("start") or {}).get("dateTime") or (e.get("start") or {}).get("date"),
                "end": (e.get("end") or {}).get("dateTime") or (e.get("end") or {}).get("date"),
                "organizer": (e.get("organizer") or {}).get("email"),
                "attendees": [a.get("email") for a in e.get("attendees") or [] if a.get("email")][:20],
                "location": str(e.get("location", ""))[:300],
                "description": str(e.get("description", ""))[:MAX_DESCRIPTION],
            })
        return out

    def create_event(self, summary: str, start: str, end: str, attendees: list[str] | None = None, description: str = "") -> dict[str, Any]:
        s, e = parse_time(start), parse_time(end)
        if e <= s or e - s > MAX_DURATION:
            raise GoogleAPIError("plage horaire invalide (fin après le début, 24 h maximum)")
        body: dict[str, Any] = {"summary": summary, "description": description, "start": {"dateTime": s.isoformat()}, "end": {"dateTime": e.isoformat()}}
        if attendees:
            body["attendees"] = [{"email": a} for a in attendees]
        response = self.api.request("POST", "calendars/primary/events", params={"sendUpdates": "all" if attendees else "none"}, json_body=body, max_bytes=200_000)
        data = response.json()
        return {"id": data.get("id"), "htmlLink": data.get("htmlLink"), "summary": summary, "attendees": attendees or []}
