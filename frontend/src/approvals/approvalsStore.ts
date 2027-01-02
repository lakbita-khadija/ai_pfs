import { useEffect, useSyncExternalStore } from "react";
import { invalidate } from "../lib/dataVersion";
import { approvalsService } from "../services/approvals.service";
import { ApiError } from "../services/http";
import type { Approval, ApprovalBlock, SessionUser } from "../types";

/**
 * État partagé des demandes d'approbation, pour que la carte affichée dans le chat et l'Approval Center restent
 * synchronisés : toute décision prise d'un côté incrémente `version`, ce qui recharge l'autre côté.
 * Le backend reste la seule source de vérité (statut, rôle, empreinte des paramètres) : rien n'est déduit ici.
 */
type State = { version: number; pendingCount: number | null };

let state: State = { version: 0, pendingCount: null };
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

function set(next: Partial<State>) {
  state = { ...state, ...next };
  emit();
}

export const approvalsStore = {
  subscribe(listener: () => void) {
    listeners.add(listener);
    return () => listeners.delete(listener);
  },
  get: () => state,
  /** À appeler après toute décision (chat ou Approval Center) : les deux vues se rechargent. */
  changed() {
    set({ version: state.version + 1 });
    invalidate("approvals", "events");
    void refreshPendingCount();
  },
};

/** Rôles autorisés par le backend à décider (SecurityConfig : /api/approvals/** → APPROVER, ADMIN). */
export function canApprove(user: SessionUser | null | undefined): boolean {
  const role = String(user?.role ?? "").toUpperCase().replace(/^ROLE_/, "");
  return role === "APPROVER" || role === "ADMIN";
}

/** Statut montré au demandeur tant qu'un autre compte habilité n'a pas décidé. */
export const INDEPENDENT_PENDING = "En attente d'une approbation indépendante";

const BLOCK_NOTE: Record<ApprovalBlock, string> = {
  OWN_REQUEST: `${INDEPENDENT_PENDING} : un autre compte approbateur ou administrateur doit décider. Vous pouvez retirer votre demande.`,
  EDITED_CONTENT: "Vous avez modifié le contenu de cette demande : un autre compte approbateur ou administrateur doit l'approuver. Vous pouvez la refuser.",
  UNKNOWN_REQUESTER: "Le demandeur est inconnu : cette demande ne peut pas être approuvée. Vous pouvez la refuser.",
  NOT_AUTHORIZED: `${INDEPENDENT_PENDING}. Votre compte ne peut pas décider.`,
};

/** Ce que le backend autorise pour ce compte (il revérifie à la décision) : rien n'est déduit du rôle ni du nom dans le navigateur. */
export function approvalGate(approval: Pick<Approval, "status" | "approvalBlock"> | null | undefined): { blocked: boolean; note: string | null } {
  const block = approval?.status === "PENDING" ? approval.approvalBlock : null;
  return block ? { blocked: true, note: BLOCK_NOTE[block] ?? BLOCK_NOTE.NOT_AUTHORIZED } : { blocked: false, note: null };
}

async function refreshPendingCount(signal?: AbortSignal) {
  try {
    const page = await approvalsService.list({ status: "PENDING", page: 0, size: 1, scope: "decidable" }, signal);
    if (!signal?.aborted && typeof page?.total === "number") set({ pendingCount: page.total });
  } catch (e) {
    if (signal?.aborted) return;
    if (e instanceof ApiError && e.status === 403) set({ pendingCount: null });
  }
}

export function useApprovalsVersion(): number {
  return useSyncExternalStore(approvalsStore.subscribe, () => state.version);
}

/** Nombre de demandes en attente (approbateurs uniquement, rafraîchi toutes les 15 s). `null` si inconnu ou non autorisé. */
export function usePendingApprovalsCount(enabled: boolean): number | null {
  const count = useSyncExternalStore(approvalsStore.subscribe, () => state.pendingCount);
  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    void refreshPendingCount(controller.signal);
    const timer = window.setInterval(() => void refreshPendingCount(controller.signal), 15000);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [enabled]);
  return enabled ? count : null;
}

/** Message affiché pour une erreur de décision : jamais de détail interne, seulement ce que l'approbateur peut faire. */
export function decisionErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 403) return "Droits insuffisants : il faut un compte approbateur ou administrateur, différent de celui qui a fait la demande.";
    if (error.status === 401) return "Session expirée : reconnectez-vous.";
    if (error.status === 404) return "Cette demande n'existe plus.";
    if (error.status === 409) return "Décision refusée : la demande a déjà été traitée, a expiré ou ses paramètres ont changé. Actualisez la liste.";
    if (error.status === 502) return "Service IA indisponible : la demande reste en attente, réessayez plus tard.";
  }
  return "La décision n'a pas pu être enregistrée.";
}

/** Libellés lisibles des outils sensibles (noms issus de ai-service/config/policy.yaml). */
export const TOOL_ACTION_LABEL: Record<string, string> = {
  send_email: "Envoyer un e-mail",
  reply_email: "Répondre à un e-mail",
  forward_email: "Transférer un e-mail",
  create_draft: "Créer un brouillon",
  label_email: "Étiqueter un e-mail",
  archive_email: "Archiver un e-mail",
  upload_drive_file: "Déposer un fichier dans Drive",
  save_attachment_to_drive: "Enregistrer une pièce jointe dans Drive",
  upload_attachment_to_drive: "Importer un document",
  share_drive_file: "Partager un document",
  delete_file: "Supprimer un fichier",
  create_calendar_event: "Créer une réunion",
  reply_all_email: "Répondre à tous",
  mark_email_read: "Marquer comme lu / non lu",
  remove_email_label: "Retirer une étiquette",
};

export const TOOL_APP: Record<string, string> = {
  send_email: "Gmail", reply_email: "Gmail", forward_email: "Gmail", create_draft: "Gmail", label_email: "Gmail", archive_email: "Gmail",
  read_email: "Gmail", list_emails: "Gmail", read_attachment: "Gmail", read_email_thread: "Gmail",
  reply_all_email: "Gmail", mark_email_read: "Gmail", remove_email_label: "Gmail", semantic_search_drive: "Drive",
  upload_drive_file: "Drive", save_attachment_to_drive: "Drive", upload_attachment_to_drive: "Drive", share_drive_file: "Drive", list_drive_files: "Drive", read_drive_file: "Drive",
  create_calendar_event: "Agenda", list_calendar_events: "Agenda",
  delete_file: "Fichiers",
};

/** Libellés des paramètres connus (les valeurs restent celles, masquées, renvoyées par le backend). */
export const PARAM_LABEL: Record<string, string> = {
  to: "Destinataire", subject: "Objet", body: "Aperçu du message", note: "Note", email_id: "E-mail", name: "Nom", content: "Contenu",
  path: "Chemin", file_id: "Fichier", role: "Rôle", label: "Étiquette", summary: "Titre", start: "Début", end: "Fin",
  attendees: "Participants", description: "Description", attachment_id: "Pièce jointe",
  mime_type: "Format", size_bytes: "Taille", folder_name: "Dossier", folder_id: "Dossier (identifiant)", sha256: "Empreinte SHA-256",
  attachments: "Pièces jointes", cc: "Copie (calculée par AgentShield)", read: "Marquer comme lu",
};

/** Outil d'importation d'un document joint du Workspace vers le dossier Drive autorisé. */
export const UPLOAD_TOOL = "upload_attachment_to_drive";

export const FORMAT_LABEL: Record<string, string> = {
  "application/pdf": "PDF",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "Word (DOCX)",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "Excel (XLSX)",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation": "PowerPoint (PPTX)",
  "text/plain": "Texte (TXT)", "text/markdown": "Markdown (MD)", "text/csv": "CSV",
};

/** Pièce jointe réelle d'un e-mail à approuver : « CV.pdf (PDF, 240 Ko, SHA 3f3f3f3f) », jamais du JSON brut. */
export function attachmentText(v: unknown): string | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const a = v as Record<string, unknown>;
  if (typeof a.name !== "string" || typeof a.sha256 !== "string") return null;
  const size = typeof a.size_bytes === "number" ? `${Math.max(1, Math.round(a.size_bytes / 1024))} Ko` : "";
  const fmt = typeof a.mime_type === "string" ? FORMAT_LABEL[a.mime_type] ?? a.mime_type : "";
  const src = typeof a.export_from === "string" ? "export Google" : "";
  return `${a.name} (${[fmt, size, src, `SHA ${a.sha256.slice(0, 8)}`].filter(Boolean).join(", ")})`;
}

export function formatBytes(n: unknown): string {
  const v = typeof n === "number" ? n : Number(n);
  if (!Number.isFinite(v) || v < 0) return "—";
  if (v < 1024) return `${v} o`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1).replace(".", ",")} Ko`;
  return `${(v / (1024 * 1024)).toFixed(1).replace(".", ",")} Mo`;
}

/**
 * Résumé lisible d'une importation de document (carte d'approbation) : nom, format, taille, dossier et empreinte abrégée. Les
 * identifiants techniques restent dans l'Approval Center ; la décision porte toujours sur l'empreinte EXACTE des paramètres.
 */
export function uploadSummary(p: Record<string, unknown> | null | undefined): [string, string][] {
  const x = p ?? {};
  const mime = typeof x.mime_type === "string" ? x.mime_type : "";
  const sha = typeof x.sha256 === "string" ? x.sha256 : "";
  return [
    ["Action", "Importer un document"],
    ["Nom du fichier", typeof x.name === "string" ? x.name : "—"],
    ["Format", FORMAT_LABEL[mime] ?? (mime || "—")],
    ["Taille", formatBytes(x.size_bytes)],
    ["Dossier de destination", typeof x.folder_name === "string" ? `Google Drive · ${x.folder_name}` : "Dossier Drive autorisé"],
    ["Empreinte SHA-256", sha ? `${sha.slice(0, 12)}…` : "—"],
  ];
}

/** Lien Drive présent dans le détail d'exécution (seuls les liens Google sont reconnus). */
export function driveLink(detail: string | null | undefined): string | null {
  const m = /(https:\/\/(?:drive|docs)\.google\.com\/[A-Za-z0-9/_?=&.-]+)/.exec(detail ?? "");
  return m ? m[1] : null;
}

export const APPROVAL_STATUS_LABEL: Record<string, string> = {
  PENDING: "En attente d'approbation",
  APPROVED: "Approuvée",
  REJECTED: "Refusée",
  EXPIRED: "Expirée",
  CANCELLED: "Annulée (brouillon modifié)",
};

/** Résultat réel de l'exécution, affiché à côté de la décision humaine. */
export const EXECUTION_STATUS_LABEL: Record<string, string> = {
  NOT_STARTED: "Non exécutée",
  EXECUTING: "Exécution en cours",
  EXECUTED: "Exécutée avec succès",
  FAILED: "Échec technique : rien n'a été confirmé",
  BLOCKED: "Bloquée par la politique au moment de l'exécution",
};
