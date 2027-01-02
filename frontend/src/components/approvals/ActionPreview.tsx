import { CalendarDays, Clock, FileText, FolderOpen, Paperclip, UsersRound } from "lucide-react";
import type { ReactNode } from "react";
import { actionKind, documentFormat, eventTime, list, str, type Params } from "../../approvals/actionView";
import { PARAM_LABEL, TOOL_APP, attachmentText, formatBytes } from "../../approvals/approvalsStore";
import { UserAvatar } from "../ds/identity";

/** Valeur d'un paramètre en clair : jamais de JSON brut pour une pièce jointe. */
export function paramText(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "boolean") return v ? "Oui" : "Non";
  if (Array.isArray(v)) return v.length ? v.map((x) => attachmentText(x) ?? (typeof x === "string" ? x : JSON.stringify(x))).join(" ; ") : "Aucune";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return <div className="ap-row"><dt>{label}</dt><dd>{children}</dd></div>;
}
const People = ({ items }: { items: string[] }) => <span className="ap-people">{items.map((t) => <span key={t}><UserAvatar name={t} size={20} /><span>{t}</span></span>)}</span>;

function MailPreview({ p, draft }: { p: Params; draft: boolean }) {
  const to = list(p.to);
  const cc = list(p.cc);
  const bcc = list(p.bcc);
  const files = Array.isArray(p.attachments) ? p.attachments : [];
  const body = str(p.body) ?? str(p.content) ?? str(p.note);
  return (
    <div className="ap-mail">
      <dl>
        <Row label="À">{to.length ? <People items={to} /> : <span className="ap-missing">{str(p.email_id) ? "Destinataire(s) du fil d'origine" : "Non renseigné"}</span>}</Row>
        {cc.length > 0 && <Row label="Cc"><People items={cc} /></Row>}
        {bcc.length > 0 && <Row label="Cci"><People items={bcc} /></Row>}
        <Row label="Objet"><strong>{str(p.subject) ?? <span className="ap-missing">{str(p.email_id) ? "Objet du fil d'origine" : "Sans objet"}</span>}</strong></Row>
      </dl>
      <div className="ap-mail-body" tabIndex={0} role="group" aria-label="Contenu de l'e-mail">{body ?? <span className="ap-missing">Aucun contenu textuel.</span>}</div>
      <div className="ap-files">
        <Paperclip size={14} aria-hidden="true" />
        {files.length === 0 ? <span>Aucune pièce jointe</span> : (
          <ul aria-label="Pièces jointes">{files.map((f, i) => <li key={i}>{attachmentText(f) ?? paramText([f])}</li>)}</ul>
        )}
      </div>
      {draft && <p className="ap-foot">Brouillon uniquement : aucun envoi.</p>}
    </div>
  );
}

function DocumentPreview({ p, tool }: { p: Params; tool: string }) {
  const name = str(p.name) ?? str(p.file_id) ?? str(p.attachment_id);
  const format = documentFormat(p);
  const share = tool === "share_drive_file";
  const people = list(p.to);
  const content = str(p.content);
  return (
    <div className="ap-doc">
      <div className="ap-doc-head">
        <span className="ap-doc-icon" aria-hidden="true"><FileText size={24} strokeWidth={1.6} /><b>{/^[A-Z]{2,5}$/.test(format ?? "") ? format : ""}</b></span>
        <div>
          <strong>{name ?? "Document sans nom"}</strong>
          <span>{[format ? `Format ${format}` : null, p.size_bytes !== undefined ? formatBytes(p.size_bytes) : null].filter(Boolean).join(" · ") || "Format et taille non renseignés"}</span>
        </div>
      </div>
      <div className="ap-doc-dest">
        {share ? <UsersRound size={16} aria-hidden="true" /> : <FolderOpen size={16} aria-hidden="true" />}
        <span><small>{share ? "Partagé avec" : "Destination"}</small>
          <b>{share ? `${people.join(", ") || "Non renseigné"}${str(p.role) ? ` (rôle : ${str(p.role)})` : ""}` : str(p.folder_name) ? `Google Drive · ${str(p.folder_name)}` : "Dossier Drive autorisé"}</b></span>
      </div>
      {content && <div className="ap-mail-body" tabIndex={0} role="group" aria-label="Contenu du document">{content}</div>}
    </div>
  );
}

function EventPreview({ p }: { p: Params }) {
  const t = eventTime(p.start, p.end);
  const people = list(p.attendees);
  return (
    <div className="ap-event">
      <div className="ap-event-head">
        {t ? <span className="ap-date" aria-hidden="true"><small>{t.month}</small><b>{t.day}</b><small>{t.weekday}</small></span> : <span className="ap-date" aria-hidden="true"><CalendarDays size={22} /></span>}
        <div>
          <strong>{str(p.summary) ?? "Réunion sans titre"}</strong>
          <span>{t ? t.date : `Début : ${paramText(p.start)}`}</span>
          <span className="ap-hours"><Clock size={14} aria-hidden="true" />{t ? [t.hours, t.duration && `durée ${t.duration}`, t.offset].filter(Boolean).join(" · ") : `Fin : ${paramText(p.end)}`}</span>
        </div>
      </div>
      <div className="ap-doc-dest"><UsersRound size={16} aria-hidden="true" />
        <span><small>{people.length ? `${people.length} participant${people.length > 1 ? "s" : ""}` : "Participants"}</small>{people.length ? <People items={people} /> : <b>Aucun participant invité</b>}</span></div>
      {str(p.description) && <div className="ap-mail-body" tabIndex={0} role="group" aria-label="Description de la réunion">{str(p.description)}</div>}
    </div>
  );
}

/** Aperçu de l'action telle qu'elle sera exécutée. Les valeurs sont celles renvoyées (et masquées) par le backend. */
export function ActionPreview({ toolName, parameters }: { toolName: string; parameters: Params | null | undefined }) {
  const p = parameters ?? {};
  const kind = actionKind(toolName);
  if (kind === "mail") return <MailPreview p={p} draft={toolName === "create_draft"} />;
  if (kind === "document") return <DocumentPreview p={p} tool={toolName} />;
  if (kind === "event") return <EventPreview p={p} />;
  const entries = Object.entries(p);
  return (
    <div className="ap-mail">
      <dl>
        <Row label="Application">{TOOL_APP[toolName] ?? "Non précisée"}</Row>
        {entries.map(([k, v]) => <Row key={k} label={PARAM_LABEL[k] ?? k}>{paramText(v)}</Row>)}
      </dl>
      {entries.length === 0 && <p className="ap-foot">Aucun paramètre.</p>}
    </div>
  );
}
