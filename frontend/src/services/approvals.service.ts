import type { Approval, ApprovalHistoryEntry, ApprovalPage, ApprovalStats, ApprovalStatus } from "../types";
import { request } from "./http";

/** Approval Center : validation humaine des actions CONFIRM (contrat : /api/approvals). Réservé aux rôles APPROVER et ADMIN. */
export const approvalsService = {
  list: (q: { status: ApprovalStatus | ""; page: number; size: number; search?: string; tool?: string; execution?: string; scope?: "decidable" }, signal?: AbortSignal) => {
    const params = new URLSearchParams({ page: String(q.page), size: String(q.size) });
    if (q.status) params.set("status", q.status);
    if (q.scope) params.set("scope", q.scope);
    if (q.search) params.set("search", q.search);
    if (q.tool) params.set("tool", q.tool);
    if (q.execution) params.set("execution", q.execution);
    return request<ApprovalPage>(`/api/approvals?${params.toString()}`, {}, signal);
  },
  stats: (signal?: AbortSignal) => request<ApprovalStats>("/api/approvals/stats", {}, signal),
  history: (id: string, signal?: AbortSignal) => request<ApprovalHistoryEntry[]>(`/api/approvals/${encodeURIComponent(id)}/history`, {}, signal),
  get: (id: string, signal?: AbortSignal) => request<Approval>(`/api/approvals/${encodeURIComponent(id)}`, {}, signal),
  revise: (id: string, parametersHash: string, subject: string, body: string) =>
    request<Approval>(`/api/approvals/${encodeURIComponent(id)}/revise`, { method: "POST", json: { parametersHash, subject, body } }),
  /** `parametersHash` est lu dans la demande affichée : le backend refuse (409) si les paramètres ont changé. */
  approve: (id: string, parametersHash: string, comment?: string) =>
    request<Approval>(`/api/approvals/${encodeURIComponent(id)}/approve`, { method: "POST", json: { parametersHash, ...(comment ? { comment } : {}) } }),
  reject: (id: string, parametersHash: string, comment?: string) =>
    request<Approval>(`/api/approvals/${encodeURIComponent(id)}/reject`, { method: "POST", json: { parametersHash, ...(comment ? { comment } : {}) } }),
};
