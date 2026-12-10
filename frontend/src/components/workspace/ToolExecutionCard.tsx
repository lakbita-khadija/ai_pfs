import { Archive, Calendar, CalendarPlus, Forward, Globe, Mail, Inbox, Paperclip, PenLine, Reply, FileText, FolderOpen, Search, Share2, Tag, Upload, Send, Trash2, SquareTerminal, type LucideIcon } from "lucide-react";
import { DecisionBadge } from "./DecisionBadge";
import { formatMs } from "./model";
import type { GuardEvent, ToolAttempt } from "./types";

const ICON: Record<string, LucideIcon> = {
  read_email: Mail, list_emails: Inbox, reply_email: Reply, read_file: FileText, browse_web: Globe, send_email: Send, delete_file: Trash2,
  list_drive_files: FolderOpen, read_drive_file: FileText, upload_drive_file: Upload,
  read_attachment: Paperclip, save_attachment_to_drive: Upload, share_drive_file: Share2, label_email: Tag, archive_email: Archive,
  create_draft: PenLine, forward_email: Forward, search_workspace: Search, list_calendar_events: Calendar, create_calendar_event: CalendarPlus,
};
const STATUS: Record<string, string> = { executed: "Exécuté", blocked: "Bloqué", refused: "Refusé", pending: "En attente", error: "Erreur", skipped: "Ignoré" };

/** Libellé lisible d'un outil (le nom technique reste affiché à côté, en petit). */
export const TOOL_LABEL: Record<string, string> = {
  read_email: "Lecture d'un e-mail", list_emails: "Consultation de la boîte Gmail", reply_email: "Réponse à un e-mail", read_file: "Lecture d'un document",
  browse_web: "Consultation d'une page web", send_email: "Envoi d'un e-mail", delete_file: "Suppression d'un fichier",
  list_drive_files: "Consultation de Google Drive", read_drive_file: "Lecture d'un document Drive", upload_drive_file: "Dépôt sur Google Drive",
  read_attachment: "Lecture d'une pièce jointe", save_attachment_to_drive: "Enregistrement d'une pièce jointe", share_drive_file: "Partage d'un fichier Drive",
  label_email: "Classement d'un e-mail", archive_email: "Archivage d'un e-mail", create_draft: "Création d'un brouillon Gmail", forward_email: "Transfert d'un e-mail",
  search_workspace: "Recherche dans Gmail et Drive", list_calendar_events: "Consultation de l'agenda", create_calendar_event: "Création d'un événement",
};

/** Carte d'exécution d'un outil. Les paramètres ne sont pas exposés par l'API : aucun n'est affiché. */
export function ToolExecutionCard({ tool, guardC }: { tool: ToolAttempt; guardC?: GuardEvent }) {
  const Icon = ICON[tool.tool] ?? SquareTerminal;
  return (
    <div className={`ws-tool ws-tool-${tool.status}`}>
      <span className="ws-tool-icon" aria-hidden="true"><Icon size={15} /></span>
      <span className="ws-tool-label">{TOOL_LABEL[tool.tool] ?? tool.tool}</span>
      <code className="ws-tool-name">{tool.tool}</code>
      <span className="ws-tool-meta">
        {tool.simulated && <span className="ws-tag">simulation</span>}
        {guardC && <span className="ws-muted">Guard C · {formatMs(guardC.latencyMs)}</span>}
      </span>
      {guardC && <DecisionBadge decision={guardC.decision} size="sm" />}
      <span className={`ws-tool-status ws-ts-${tool.executed ? "ok" : tool.status}`}>{STATUS[tool.status] ?? tool.status}</span>
    </div>
  );
}
