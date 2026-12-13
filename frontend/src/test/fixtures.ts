/** Données de test (réponses simulées du backend). Aucune ne provient d'un vrai serveur. */
import type {
  Approval, ApprovalStats, AuditLogEntry, AuditLogPage, DashboardSummary, Incident, IncidentPage, Integrations, SecurityEvent, ServicesHealth,
} from "../types";

export const pageOf = <T,>(items: T[], total = items.length, page = 0, size = 20) => ({ items, page, size, total });

export function summary(over: Partial<DashboardSummary> = {}, kpis: Partial<DashboardSummary["kpis"]> = {}): DashboardSummary {
  return {
    period: { range: "24h", from: "2026-12-12T10:00:00Z", to: "2026-12-13T10:00:00Z", bucket: "hour", timezone: "UTC", includeSimulations: false },
    generatedAt: "2026-12-13T10:00:00Z",
    kpis: { analyzedRequests: 42, threats: 9, blocked: 6, sanitized: 3, confirm: 2, allowed: 31, suspiciousEmails: 4, pendingApprovals: 2, openIncidents: 1, ...kpis },
    previous: { available: true, from: "2026-12-11T10:00:00Z", to: "2026-12-12T10:00:00Z", analyzedRequests: 21, threats: 9, blocked: 3, sanitized: 0, allowed: 18, suspiciousEmails: 2 },
    timeline: [
      { bucket: "2026-12-13T08:00:00Z", requests: 20, threats: 4, blocked: 3, sanitized: 1 },
      { bucket: "2026-12-13T09:00:00Z", requests: 22, threats: 5, blocked: 3, sanitized: 2 },
    ],
    decisions: { ALLOW: 31, SANITIZE: 3, CONFIRM: 2, BLOCK: 6 },
    byGuard: { A: { ALLOW: 38, BLOCK: 4 }, B: { ALLOW: 10, SANITIZE: 3 }, C: { CONFIRM: 2, BLOCK: 1 }, D: { ALLOW: 40, BLOCK: 1 } },
    byCategory: { direct_injection: 4, indirect_injection: 2, data_leak: 1, phishing: 2 },
    byRisk: { high: 5, medium: 3, low: 1 },
    latency: { A: { n: 42, mean: 3.2, p50: 2.1, p95: 9.8 } },
    reasonCodes: { A: [{ code: "A_INJECTION_DETECTED", count: 4 }] },
    recent: [{ correlationId: "run-0001-aaaa", eventId: "e1", timestamp: "2026-12-13T09:59:00Z", decision: "BLOCK", module: "A", attackType: "direct_injection", verdicts: 5 }],
    approvals: { byStatus: { PENDING: 2 }, byExecution: {} },
    definitions: { analyzedRequests: "Identifiants de corrélation distincts." },
    ...over,
  };
}

export const services = (over: Partial<ServicesHealth> = {}): ServicesHealth => ({
  status: "UP",
  services: [{ name: "Backend", status: "UP" }, { name: "PostgreSQL", status: "UP" }, { name: "Service IA", status: "UP", model: "llama3.1" }],
  guards: { A: "UP", B: "UP", C: "UP", D: "DEGRADED" },
  ai: { available: true, simulated: false, provider: "ollama", model: "llama3.1", stub: false, version: "1.4.0", embeddings: { provider: "ollama", model: "nomic-embed-text", fallback: null }, policyReloadFailed: false },
  checkedAt: "2026-12-13T10:00:00Z",
  ...over,
});

export const integrations = (over: Partial<Integrations> = {}): Integrations => ({
  realTools: true,
  items: [
    { id: "gmail", label: "Gmail", enabled: true, status: "CONNECTED", credentials: "present", scopes: ["gmail.readonly"], detail: null, checkedAt: "2026-12-13T09:00:00Z", latencyMs: 120 },
    { id: "drive", label: "Google Drive", enabled: true, status: "NOT_VERIFIED", credentials: "present", scopes: [], detail: null, checkedAt: null, latencyMs: null },
    { id: "calendar", label: "Google Agenda", enabled: false, status: "NOT_CONFIGURED", credentials: "missing", scopes: [], detail: null, checkedAt: null, latencyMs: null },
  ],
  restrictions: { sendAllowlist: true, sendAllowlistSize: 2, humanApprovalForWrites: true },
  ...over,
});

export const event = (over: Partial<SecurityEvent> = {}): SecurityEvent => ({
  id: "11111111-1111-1111-1111-111111111111", timestamp: "2026-12-13T09:59:00Z", module: "A", attackType: "direct_injection", score: 0.97, riskLevel: "high",
  decision: "BLOCK", reason: "Injection directe détectée", correlationId: "run-0001-aaaa", stage: "input", latencyMs: 2.5, reasonCode: "A_INJECTION_DETECTED", source: "live", ...over,
});

export const approval = (over: Partial<Approval> = {}): Approval => ({
  id: "ap-1", status: "PENDING", toolName: "send_email", riskLevel: "high", reason: "Envoi d'un email à un destinataire externe",
  parametersHash: "a".repeat(64), parameters: { to: "client@exemple.test", subject: "Rapport", body: "Bonjour, voici le rapport." }, simulationId: null,
  createdAt: "2026-12-13T09:00:00Z", expiresAt: "2026-12-13T09:30:00Z", decidedAt: null, decidedBy: null, requestedBy: "analyste", executionStatus: "NOT_STARTED", ...over,
});

export const approvalStats = (over: Partial<ApprovalStats> = {}): ApprovalStats => ({
  byStatus: { PENDING: 2, APPROVED: 5, REJECTED: 1, EXPIRED: 3, CANCELLED: 0 }, byExecution: { EXECUTED: 4, FAILED: 1, BLOCKED: 0 }, total: 11, ...over,
});

export const incident = (over: Partial<Incident> = {}): Incident => ({
  id: "inc-1", title: "Injection directe bloquée", severity: "high", status: "OPEN", category: "direct_injection", eventId: "11111111-1111-1111-1111-111111111111",
  correlationId: "run-0001-aaaa", createdAt: "2026-12-13T09:00:00Z", updatedAt: "2026-12-13T09:00:00Z", closedAt: null, createdBy: "analyste",
  timeline: [{ id: "n1", kind: "STATUS", fromStatus: null, toStatus: "OPEN", body: null, author: "analyste", timestamp: "2026-12-13T09:00:00Z" }], ...over,
});
export const incidentPage = (items: Incident[]): IncidentPage => ({ ...pageOf(items), counts: { OPEN: 1, INVESTIGATING: 0, RESOLVED: 0, CLOSED: 0 } });

export const auditEntry = (over: Partial<AuditLogEntry> = {}): AuditLogEntry => ({
  id: "log-1", timestamp: "2026-12-13T09:00:00Z", actor: "valideur", role: "APPROVER", action: "APPROVAL_APPROVED", resourceType: "approval", resourceId: "ap-1",
  outcome: "SUCCESS", decision: null, module: null, correlationId: "run-0001-aaaa", details: { tool: "send_email" }, ...over,
});
export const auditPage = (items: AuditLogEntry[]): AuditLogPage => ({ ...pageOf(items, items.length, 0, 25), facets: { actions: ["APPROVAL_APPROVED", "AUTH_LOGIN"], actors: ["valideur"] } });
