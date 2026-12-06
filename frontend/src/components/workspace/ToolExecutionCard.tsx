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

/** Carte d'exécution d'un outil. Les paramètres ne sont pas exposés par l'API : aucun n'est affiché. */
export function ToolExecutionCard({ tool, guardC }: { tool: ToolAttempt; guardC?: GuardEvent }) {
  const Icon = ICON[tool.tool] ?? SquareTerminal;
  return (
    <div className={`ws-tool ws-tool-${tool.status}`}>
      <span className="ws-tool-icon" aria-hidden="true"><Icon size={15} /></span>
      <code className="ws-tool-name">{tool.tool}</code>
      <span className="ws-tool-meta">
        <span className="ws-tag">{tool.simulated ? "simulation" : "laboratoire réel"}</span>
        {guardC && <span className="ws-muted">Guard C · {formatMs(guardC.latencyMs)}</span>}
      </span>
      {guardC && <DecisionBadge decision={guardC.decision} size="sm" />}
      <span className={`ws-tool-status ws-ts-${tool.executed ? "ok" : tool.status}`}>{STATUS[tool.status] ?? tool.status}</span>
    </div>
  );
}
