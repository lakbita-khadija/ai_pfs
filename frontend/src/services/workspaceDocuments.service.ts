import { ApiError, request, upload } from "./http";
import type { ApprovalPage } from "../types";
import type { AttachmentCandidate, AutoReply, Composition, WorkspaceDocument } from "../components/workspace/types";

const BASE = "/api/workspace/conversations";

/** Formats réellement pris en charge par l'extraction du service IA (PDF, Word, Excel, PowerPoint, texte). */
export const ACCEPTED_EXTENSIONS = [".pdf", ".docx", ".xlsx", ".pptx", ".txt", ".md", ".csv"] as const;
export const ACCEPT_ATTRIBUTE = ACCEPTED_EXTENSIONS.join(",");
export const MAX_DOCUMENT_BYTES = 5 * 1024 * 1024;
export const MAX_DOCUMENTS = 3;

/** Contrôle côté navigateur (confort) : le backend et le service IA refont tous les contrôles, y compris le type réel. */
export function localDocumentError(file: File): string | null {
  const name = file.name.toLowerCase();
  if (!ACCEPTED_EXTENSIONS.some((ext) => name.endsWith(ext))) return `« ${file.name} » : format non pris en charge (PDF, DOCX, XLSX, TXT, MD ou CSV).`;
  if (file.size === 0) return `« ${file.name} » est vide.`;
  if (file.size > MAX_DOCUMENT_BYTES) return `« ${file.name} » dépasse la taille maximale de 5 Mo.`;
  return null;
}

export function uploadErrorMessage(error: unknown, name: string): string {
  if (error instanceof ApiError && !/^HTTP \d+$/.test(error.message)) return `« ${name} » : ${error.message}`;
  if (error instanceof ApiError && error.status === 413) return `« ${name} » dépasse la taille maximale de 5 Mo.`;
  return `« ${name} » n'a pas pu être importé. Réessayez dans quelques instants.`;
}

export const workspaceDocuments = {
  list: (conversation: string, signal?: AbortSignal) => request<WorkspaceDocument[]>(`${BASE}/${conversation}/documents`, {}, signal),
  upload: (conversation: string, file: File) => {
    const form = new FormData();
    form.append("file", file, file.name);
    return upload<WorkspaceDocument>(`${BASE}/${conversation}/documents`, form);
  },
  remove: (conversation: string, id: string) => request<void>(`${BASE}/${conversation}/documents/${id}`, { method: "DELETE" }),
  editComposition: (conversation: string, run: string, subject: string, body: string, to?: string, version?: number) =>
    request<{ composition: Composition }>(`${BASE}/${conversation}/runs/${run}/composition`, { method: "PUT", json: { subject, body, to, version } }),
  /** Demande d'envoi : contrôles de sécurité sur les paramètres exacts, puis approbation humaine (jamais un envoi direct). */
  sendComposition: (conversation: string, run: string, to: string, version?: number) =>
    request<{ composition: Composition }>(`${BASE}/${conversation}/runs/${run}/composition/send`, { method: "POST", json: { to, version } }),
  /**
   * Pièce jointe RÉELLE : fichier du dossier Drive autorisé (identifiant choisi ou description). Le serveur télécharge le
   * fichier, calcule son SHA-256 et l'analyse (Guards). Toute modification crée une nouvelle version et annule l'approbation en attente.
   */
  addAttachment: (conversation: string, run: string, body: { fileId?: string; query?: string; replaceFileId?: string; version?: number }) =>
    request<{ status: "resolved" | "ambiguous"; composition: Composition; candidates?: AttachmentCandidate[] }>(
      `${BASE}/${conversation}/runs/${run}/composition/attachments`, { method: "POST", json: body }),
  removeAttachment: (conversation: string, run: string, fileId: string, version?: number) =>
    request<{ composition: Composition }>(
      `${BASE}/${conversation}/runs/${run}/composition/attachments/${encodeURIComponent(fileId)}${version ? `?version=${version}` : ""}`, { method: "DELETE" }),
  /**
   * Modification d'une réponse automatique : la demande en attente est annulée, le contenu est réanalysé (Guard C, Guard D, moteur)
   * et une nouvelle demande d'approbation est créée. L'approbation elle-même passe par /api/approvals (source unique de vérité).
   */
  editAutoReply: (conversation: string, run: string, body: string, version?: number, removeAttachments?: string[]) =>
    request<{ autoReply: AutoReply }>(`${BASE}/${conversation}/runs/${run}/auto-reply`, { method: "PUT", json: { body, version, removeAttachments } }),
  /** État réel d'une demande d'approbation pour son demandeur (tous rôles). */
  /** « Mes demandes » : celles du compte connecté uniquement (le backend lit l'identité dans la session). */
  myApprovals: (page: number, size: number, signal?: AbortSignal) => request<ApprovalPage>(`/api/workspace/approvals?page=${page}&size=${size}`, {}, signal),
  approval: (id: string, signal?: AbortSignal) => request<import("../types").Approval>(`/api/workspace/approvals/${id}`, {}, signal),
};
