import { useEffect, useSyncExternalStore } from "react";
import { invalidate } from "../lib/dataVersion";
import { approvalsService } from "../services/approvals.service";
import { ApiError } from "../services/http";
import type { SessionUser } from "../types";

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

async function refreshPendingCount(signal?: AbortSignal) {
  try {
    const page = await approvalsService.list({ status: "PENDING", page: 0, size: 1 }, signal);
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
    if (error.status === 403) return "Droits insuffisants : seuls les approbateurs peuvent décider.";
    if (error.status === 401) return "Session expirée : reconnectez-vous.";
    if (error.status === 404) return "Cette demande n'existe plus.";
    if (error.status === 409) return "Décision refusée : la demande a déjà été traitée, a expiré ou ses paramètres ont changé. Actualisez la liste.";
    if (error.status === 502) return "Service IA indisponible : la demande reste en attente, réessayez plus tard.";
  }
  return "La décision n'a pas pu être enregistrée.";
}

/** Libellés lisibles des outils sensibles (noms issus de ai-service/config/policy.yaml). */
export const TOOL_ACTION_LABEL: Record<string, string> = {
  send_email: "Envoyer un email",
  reply_email: "Répondre à un email",
  forward_email: "Transférer un email",
  create_draft: "Créer un brouillon",
  label_email: "Étiqueter un email",
  archive_email: "Archiver un email",
  upload_drive_file: "Déposer un fichier sur Drive",
  save_attachment_to_drive: "Enregistrer une pièce jointe sur Drive",
  share_drive_file: "Partager un document",
  delete_file: "Supprimer un fichier",
  create_calendar_event: "Créer une réunion",
};

export const TOOL_APP: Record<string, string> = {
  send_email: "Gmail", reply_email: "Gmail", forward_email: "Gmail", create_draft: "Gmail", label_email: "Gmail", archive_email: "Gmail",
  read_email: "Gmail", list_emails: "Gmail", read_attachment: "Gmail",
  upload_drive_file: "Drive", save_attachment_to_drive: "Drive", share_drive_file: "Drive", list_drive_files: "Drive", read_drive_file: "Drive",
  create_calendar_event: "Agenda", list_calendar_events: "Agenda",
  delete_file: "Fichiers",
};

/** Libellés des paramètres connus (les valeurs restent celles, masquées, renvoyées par le backend). */
export const PARAM_LABEL: Record<string, string> = {
  to: "Destinataire", subject: "Objet", body: "Aperçu du message", note: "Note", email_id: "Email", name: "Nom", content: "Contenu",
  path: "Chemin", file_id: "Fichier", role: "Rôle", label: "Étiquette", summary: "Titre", start: "Début", end: "Fin",
  attendees: "Participants", description: "Description", attachment_id: "Pièce jointe",
};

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
