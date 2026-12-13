import type { AnalyticsMetrics, AuditLogPage, AuditLogQuery, DashboardSummary, Incident, IncidentPage, IncidentStatus, Integrations, PolicyView, Range, ServicesHealth, SessionUser, SystemHealth } from "../types";
import { ApiError, request, requestBlob } from "./http";

export const authService = {
  login: (username: string, password: string) => request<SessionUser>("/api/auth/login", { method: "POST", json: { username, password } }),
  me: (signal?: AbortSignal) => request<SessionUser>("/api/auth/me", {}, signal),
  logout: () => request<void>("/api/auth/logout", { method: "POST" }),
};


export const systemService = {
  health: async (signal?: AbortSignal) => {
    const data = await request<SystemHealth>("/api/system/services", {}, signal);
    if (!Array.isArray(data?.services) || !data.services.every(s => s && typeof s.name === "string" && ["UP", "DOWN", "DEGRADED"].includes(s.status))) {
      throw new ApiError(502, "Réponse de santé incompatible");
    }
    return data;
  },
};


export const policyService = {
  get: (signal?: AbortSignal) => request<PolicyView>("/api/policy", {}, signal),
};

export const analyticsService = {
  metrics: (signal?: AbortSignal) => request<AnalyticsMetrics>("/api/analytics/metrics", {}, signal),
};

/* ------------------------------------------------------------------ finalisation premium */
export interface SummaryQuery { range: Range; from?: string; to?: string; includeSimulations?: boolean }

/** Fuseau du navigateur : les intervalles horaires/journaliers sont calculés côté serveur dans ce fuseau. */
export const browserTimeZone = (): string => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
};

export const summaryService = {
  get: (q: SummaryQuery, signal?: AbortSignal) => {
    const params = new URLSearchParams({ range: q.range, tz: browserTimeZone() });
    if (q.range === "custom" && q.from && q.to) {
      params.set("from", q.from);
      params.set("to", q.to);
    }
    if (q.includeSimulations) params.set("includeSimulations", "true");
    return request<DashboardSummary>(`/api/dashboard/summary?${params.toString()}`, {}, signal);
  },
};

export const servicesService = {
  get: (signal?: AbortSignal) => request<ServicesHealth>("/api/system/services", {}, signal),
  integrations: (signal?: AbortSignal) => request<Integrations>("/api/system/integrations", {}, signal),
  checkIntegrations: () => request<Integrations>("/api/system/integrations/check", { method: "POST" }),
};

export const auditLogService = {
  list: (q: AuditLogQuery, signal?: AbortSignal) => {
    const params = new URLSearchParams({ page: String(q.page), size: String(q.size) });
    for (const key of ["search", "actor", "action", "outcome", "decision", "from", "to"] as const) if (q[key]) params.set(key, q[key]);
    return request<AuditLogPage>(`/api/audit/log?${params.toString()}`, {}, signal);
  },
  exportCsv: (q: Omit<AuditLogQuery, "page" | "size">, signal?: AbortSignal) => {
    const params = new URLSearchParams();
    for (const key of ["search", "actor", "action", "outcome", "decision", "from", "to"] as const) if (q[key]) params.set(key, q[key]);
    return requestBlob(`/api/audit/log/export?${params.toString()}`, signal);
  },
};

export const incidentsService = {
  list: (q: { status: string; page: number; size: number }, signal?: AbortSignal) => {
    const params = new URLSearchParams({ page: String(q.page), size: String(q.size) });
    if (q.status) params.set("status", q.status);
    return request<IncidentPage>(`/api/incidents?${params.toString()}`, {}, signal);
  },
  get: (id: string, signal?: AbortSignal) => request<Incident>(`/api/incidents/${encodeURIComponent(id)}`, {}, signal),
  open: (eventId: string, note?: string) => request<Incident>("/api/incidents", { method: "POST", json: { eventId, ...(note ? { note } : {}) } }),
  setStatus: (id: string, status: IncidentStatus, note?: string) =>
    request<Incident>(`/api/incidents/${encodeURIComponent(id)}/status`, { method: "POST", json: { status, ...(note ? { note } : {}) } }),
  addNote: (id: string, body: string) => request<Incident>(`/api/incidents/${encodeURIComponent(id)}/notes`, { method: "POST", json: { body } }),
};
