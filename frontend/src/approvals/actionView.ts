import { FORMAT_LABEL } from "./approvalsStore";

/** Lecture des paramètres (déjà masqués par le backend) d'une action : rien n'est complété ni deviné. */
export type Params = Record<string, unknown>;
export const str = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v : null);
export const list = (v: unknown): string[] => (Array.isArray(v) ? v.map((x) => (typeof x === "string" ? x : JSON.stringify(x))) : str(v) ? [String(v)] : []);

export type ActionKind = "mail" | "document" | "event" | "other";
const MAIL = new Set(["send_email", "reply_email", "reply_all_email", "forward_email", "create_draft"]);
const DOCUMENT = new Set(["upload_attachment_to_drive", "upload_drive_file", "save_attachment_to_drive", "share_drive_file"]);
export const actionKind = (tool: string): ActionKind => (MAIL.has(tool) ? "mail" : DOCUMENT.has(tool) ? "document" : tool === "create_calendar_event" ? "event" : "other");

/** Objet concret de l'action, pour reconnaître une demande dans une liste : objet de l'e-mail, nom du document, titre de la réunion. */
export function actionSubject(p: Params | null | undefined): string | null {
  const x = p ?? {};
  return str(x.subject) ?? str(x.name) ?? str(x.summary) ?? str(x.path) ?? str(x.label) ?? str(x.file_id) ?? str(x.email_id);
}
export function actionTarget(p: Params | null | undefined): string | null {
  const x = p ?? {};
  const to = list(x.to ?? x.attendees);
  return to.length ? (to.length > 1 ? `${to[0]} et ${to.length - 1} autre${to.length > 2 ? "s" : ""}` : to[0]) : str(x.folder_name);
}

/** Paramètres affichés en clair par l'aperçu de chaque type d'action. Les autres sont TOUJOURS listés à part : rien n'est passé sous silence. */
const PREVIEWED: Record<ActionKind, readonly string[]> = {
  mail: ["to", "cc", "bcc", "subject", "body", "attachments"],
  document: ["name", "mime_type", "size_bytes", "folder_name", "content"],
  event: ["summary", "start", "end", "attendees", "description"],
  other: [],
};
export function otherParams(tool: string, p: Params | null | undefined): [string, unknown][] {
  const kind = actionKind(tool);
  const shown = new Set([...PREVIEWED[kind], ...(tool === "share_drive_file" ? ["to", "role"] : [])]);
  return kind === "other" ? [] : Object.entries(p ?? {}).filter(([k]) => !shown.has(k));
}

export function documentFormat(p: Params): string | null {
  const mime = str(p.mime_type);
  if (mime) return FORMAT_LABEL[mime] ?? mime;
  const ext = /\.([A-Za-z0-9]{1,5})$/.exec(str(p.name) ?? "")?.[1];
  return ext ? ext.toUpperCase() : null;
}

/** Date ISO telle qu'elle sera transmise à l'agenda : l'heure écrite, dans son propre décalage horaire (pas celui du navigateur). */
export function eventTime(start: unknown, end: unknown): { day: string; weekday: string; month: string; date: string; hours: string; duration: string | null; offset: string | null } | null {
  const re = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::\d{2}(?:\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$/;
  const s = re.exec(str(start) ?? "");
  const e = re.exec(str(end) ?? "");
  if (!s) return null;
  const day = new Date(Date.UTC(+s[1], +s[2] - 1, +s[3]));
  if (day.getUTCDate() !== +s[3]) return null;
  const f = (o: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat("fr-FR", { timeZone: "UTC", ...o }).format(day);
  const min = e ? Math.round((Date.parse(String(end)) - Date.parse(String(start))) / 60_000) : NaN;
  const duration = min > 0 ? [Math.floor(min / 60) && `${Math.floor(min / 60)} h`, min % 60 && `${min % 60} min`].filter(Boolean).join(" ") : null;
  const sameDay = e && s.slice(1, 4).join() === e.slice(1, 4).join();
  return {
    day: String(+s[3]), weekday: f({ weekday: "short" }).replace(".", ""), month: f({ month: "short" }).replace(".", ""),
    date: f({ weekday: "long", day: "numeric", month: "long", year: "numeric" }),
    hours: `${s[4]}:${s[5]}${e ? ` à ${sameDay ? "" : `${e[3]}/${e[2]} `}${e[4]}:${e[5]}` : ""}`, duration,
    offset: s[6] ? (s[6] === "Z" ? "UTC" : `UTC${s[6]}`) : null,
  };
}
