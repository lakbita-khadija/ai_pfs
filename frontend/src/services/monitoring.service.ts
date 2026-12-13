import type { SecurityEvent, SecurityEventPage, SecurityEventQuery } from "../types";
import { request } from "./http";

/** Threat Monitoring : événements de sécurité réels (GET /api/security/events), en lecture seule. */
export const monitoringService = {
  list: (q: SecurityEventQuery, signal?: AbortSignal) => {
    const params = new URLSearchParams({ page: String(q.page), size: String(q.size) });
    for (const key of ["module", "decision", "attackType", "riskLevel", "search", "source", "from", "to"] as const) {
      const v = q[key];
      if (v) params.set(key, v);
    }
    if (q.threatsOnly) params.set("threatsOnly", "true");
    return request<SecurityEventPage>(`/api/security/events?${params.toString()}`, {}, signal);
  },
  get: (id: string, signal?: AbortSignal) => request<SecurityEvent>(`/api/security/events/${encodeURIComponent(id)}`, {}, signal),
  related: (id: string, signal?: AbortSignal) => request<SecurityEvent[]>(`/api/security/events/${encodeURIComponent(id)}/related`, {}, signal),
};
