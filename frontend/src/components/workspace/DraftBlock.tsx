import { BarChart3, Check, Copy, FileText, ListChecks, Mail, MessageSquareText, NotebookPen, PenLine, ScrollText, Send, type LucideIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../../services/http";
import { Markdown } from "./Markdown";
import type { Composition, SendStatus } from "./types";

const KIND: Record<string, { label: string; icon: LucideIcon; subject: string; markdown: boolean }> = {
  email: { label: "E-mail", icon: Mail, subject: "Objet", markdown: false },
  message: { label: "Message", icon: MessageSquareText, subject: "Titre", markdown: false },
  lettre: { label: "Lettre", icon: ScrollText, subject: "Objet", markdown: false },
  compte_rendu: { label: "Compte rendu", icon: NotebookPen, subject: "Titre", markdown: true },
  rapport: { label: "Rapport", icon: BarChart3, subject: "Titre", markdown: true },
  resume: { label: "Résumé", icon: ListChecks, subject: "Titre", markdown: true },
  document: { label: "Document", icon: FileText, subject: "Titre", markdown: true },
};

/** Adresse opérationnelle : une seule adresse complète, jamais de caractère de masquage (le backend refait le contrôle). */
const EMAIL = /^[A-Za-z0-9.!#$%&'+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$/;
export const isValidRecipient = (value: string) => value.length <= 254 && EMAIL.test(value.trim());

/** Libellés de la machine à états d'envoi (état RÉEL relu par le backend). */
export const SEND_STATE: Record<string, { label: string; tone: "pending" | "ok" | "danger" | "muted"; note: string }> = {
  PENDING_APPROVAL: { label: "En attente d'approbation", tone: "pending", note: "Les Guards ont validé la demande. L'e-mail partira uniquement après la décision d'un approbateur, avec ce contenu exact." },
  EXECUTING: { label: "Envoi en cours", tone: "pending", note: "Approuvé : l'envoi est en cours, le résultat réel de Gmail s'affichera ici." },
  SENT: { label: "Envoyé", tone: "ok", note: "Gmail a confirmé l'envoi." },
  FAILED: { label: "Échec de l'envoi", tone: "danger", note: "L'envoi n'a pas été confirmé (service Google indisponible, autorisation expirée ou demande expirée). Vous pouvez réessayer." },
  REJECTED: { label: "Refusé", tone: "danger", note: "L'approbateur a refusé l'envoi. Rien n'a été envoyé." },
  EXPIRED: { label: "Demande expirée", tone: "muted", note: "La demande n'a pas été traitée à temps. Rien n'a été envoyé ; vous pouvez la renouveler." },
  CANCELLED: { label: "Demande annulée", tone: "muted", note: "Le brouillon a été modifié : l'ancienne demande ne vaut plus." },
  BLOCKED: { label: "Bloqué par la sécurité", tone: "danger", note: "Les contrôles de sécurité ont refusé cet envoi. Rien n'a été envoyé." },
};
/** États où un nouvel envoi est impossible (une demande est en cours ou l'e-mail est parti). */
const LOCKED: ReadonlySet<string> = new Set<SendStatus>(["PENDING_APPROVAL", "EXECUTING", "SENT"]);

/** Message lisible renvoyé par le backend (jamais un détail technique). */
function serverMessage(e: unknown): string | null {
  return e instanceof ApiError && e.message && !/^HTTP \d+$/.test(e.message) ? e.message : null;
}

export function compositionText(c: Composition): string {
  const head = [c.to ? `À : ${c.to}` : "", c.subject ? `${(KIND[c.kind] ?? KIND.document).subject} : ${c.subject}` : ""].filter(Boolean).join("\n");
  return head ? `${head}\n\n${c.body}` : c.body;
}

interface Props {
  composition: Composition;
  /** Enregistre la modification (aucun envoi). Rejette en cas d'échec. */
  onSave?: (subject: string, body: string, to?: string) => Promise<unknown>;
  /** Demande d'envoi : contrôles de sécurité sur les paramètres exacts puis approbation humaine. Rejette en cas d'échec. */
  onRequestSend?: (to: string) => Promise<unknown>;
  sendDisabled?: boolean;
}

/**
 * Bloc de rédaction (e-mail, message, lettre, compte rendu, rapport, résumé, document) : distinct de la réponse, modifiable
 * (enregistrer / annuler), copiable. Pour un e-mail : destinataire saisi ou modifié par l'utilisateur (jamais inventé), validé,
 * et « Envoyer » désactivé tant qu'il est absent ou invalide. Le statut affiché est celui du backend, jamais un état optimiste.
 * E-mails et lettres : texte brut exact. Comptes rendus, rapports, résumés, documents : Markdown sûr en lecture, source en édition.
 */
export function DraftBlock({ composition, onSave, onRequestSend, sendDisabled }: Props) {
  const meta = KIND[composition.kind] ?? KIND.document;
  const Icon = meta.icon;
  const isEmail = composition.kind === "email";
  const [editing, setEditing] = useState(false);
  const [subject, setSubject] = useState(composition.subject ?? "");
  const [body, setBody] = useState(composition.body);
  const [to, setTo] = useState(composition.to ?? "");
  const [recipient, setRecipient] = useState(composition.to ?? "");
  const [saving, setSaving] = useState(false);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const bodyRef = useRef<HTMLTextAreaElement>(null);

  // Le destinataire saisi suit le brouillon enregistré (nouvelle version, autre onglet) : réinitialisation pendant le rendu.
  const synced = `${composition.to ?? ""}|${composition.version ?? 1}`;
  const [lastSynced, setLastSynced] = useState(synced);
  if (lastSynced !== synced) {
    setLastSynced(synced);
    setRecipient(composition.to ?? "");
  }

  useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight + 2, 480)}px`;
  }, [body, editing]);

  const state = composition.send?.status ?? "";
  const stateInfo = SEND_STATE[state];
  const locked = LOCKED.has(state);
  const recipientOk = isValidRecipient(recipient);
  const missing = !recipient.trim() ? "Renseignez l'adresse du destinataire." : !recipientOk ? "Adresse e-mail invalide." : !composition.subject?.trim() ? "Ajoutez un objet (Modifier)." : "";
  const canSend = isEmail && !!onRequestSend;

  async function save() {
    if (!onSave || !body.trim()) return;
    if (isEmail && to.trim() && !isValidRecipient(to)) {
      setError("Adresse e-mail du destinataire invalide.");
      return;
    }
    setSaving(true);
    setError("");
    try {
      await onSave(subject.trim(), body.trim(), isEmail ? to.trim() : undefined);
      setEditing(false);
    } catch (e) {
      setError(serverMessage(e) ?? "La modification n'a pas pu être enregistrée. Réessayez.");
    } finally {
      setSaving(false);
    }
  }
  async function send() {
    if (!onRequestSend || missing || locked || sending) return;
    setSending(true);
    setError("");
    try {
      await onRequestSend(recipient.trim());
    } catch (e) {
      setError(serverMessage(e) ?? "La demande d'envoi a échoué. Rien n'a été envoyé ; réessayez.");
    } finally {
      setSending(false);
    }
  }
  async function copy() {
    try {
      await navigator.clipboard.writeText(compositionText(composition));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setError("Copie impossible : sélectionnez le texte manuellement.");
    }
  }
  function startEdit() {
    setSubject(composition.subject ?? "");
    setBody(composition.body);
    setTo(recipient);
    setEditing(true);
    setError("");
  }

  return (
    <section className={`ws-draft${editing ? " is-editing" : ""}`} aria-label={`Contenu rédigé : ${meta.label}`}>
      <header className="ws-draft-head">
        <span className="ws-draft-kind"><Icon aria-hidden="true" size={15} /> {meta.label}</span>
        {composition.edited && !editing && <span className="ws-draft-edited">Modifié</span>}
        {stateInfo && !editing && <span className={`ws-draft-state is-${stateInfo.tone}`} role="status">{stateInfo.label}</span>}
        {!editing && (
          <div className="ws-draft-tools">
            {onSave && !(isEmail && (state === "EXECUTING" || state === "SENT")) && (
              <button type="button" onClick={startEdit} aria-label="Modifier le contenu rédigé">
                <PenLine aria-hidden="true" size={14} /> Modifier
              </button>
            )}
            <button type="button" onClick={() => void copy()} aria-label="Copier le contenu rédigé">
              {copied ? <Check aria-hidden="true" size={14} /> : <Copy aria-hidden="true" size={14} />} {copied ? "Copié" : "Copier"}
            </button>
            {canSend && !locked && (
              <button
                type="button" className="ws-draft-send" disabled={sendDisabled || sending || !!missing}
                title={missing || "Analysé par les Guards puis soumis à approbation avant tout envoi"}
                onClick={() => void send()}
              >
                <Send aria-hidden="true" size={14} /> {sending ? "Vérification…" : state ? "Renvoyer" : "Envoyer"}
              </button>
            )}
          </div>
        )}
      </header>

      {editing ? (
        <div className="ws-draft-form">
          {isEmail && (
            <label className="ws-draft-input">
              <span>À</span>
              <input type="email" value={to} maxLength={254} disabled={saving} placeholder="adresse@exemple.com" autoComplete="email"
                aria-invalid={!!to.trim() && !isValidRecipient(to)} onChange={(e) => setTo(e.target.value.replace(/\s/g, ""))} />
            </label>
          )}
          <label className="ws-draft-input">
            <span>{meta.subject}</span>
            <input value={subject} maxLength={300} disabled={saving} onChange={(e) => setSubject(e.target.value.replace(/[\r\n]/g, " "))} />
          </label>
          <label className="ws-draft-input">
            <span className="sr-only">Contenu</span>
            <textarea ref={bodyRef} value={body} maxLength={20000} disabled={saving} onChange={(e) => setBody(e.target.value)} aria-label="Contenu" />
          </label>
          {error && <p role="alert" className="ws-draft-error">{error}</p>}
          <div className="ws-draft-actions">
            <span className="ws-muted">{state === "PENDING_APPROVAL" ? "Enregistrer annule la demande d'envoi en attente." : "Rien n'est envoyé automatiquement."}</span>
            <button type="button" className="ws-btn ws-btn-ghost" disabled={saving} onClick={() => { setEditing(false); setError(""); }}>Annuler</button>
            <button type="button" className="ws-btn ws-btn-primary" disabled={saving || !body.trim()} onClick={() => void save()}>{saving ? "Enregistrement…" : "Enregistrer"}</button>
          </div>
        </div>
      ) : (
        <div className="ws-draft-content">
          {(isEmail || composition.subject) && (
            <dl className="ws-draft-meta">
              {isEmail && (
                <div>
                  <dt><label htmlFor={`to-${composition.version ?? 1}-${composition.subject ?? ""}`}>À</label></dt>
                  <dd>
                    {locked || !onRequestSend ? (composition.to || <span className="ws-muted">Aucun destinataire</span>) : (
                      <input
                        id={`to-${composition.version ?? 1}-${composition.subject ?? ""}`} className="ws-draft-to" type="email" value={recipient} maxLength={254}
                        placeholder="Saisissez l'adresse du destinataire" autoComplete="email" aria-invalid={!!recipient.trim() && !recipientOk}
                        aria-describedby={missing ? "draft-missing" : undefined} onChange={(e) => setRecipient(e.target.value.replace(/\s/g, ""))}
                      />
                    )}
                  </dd>
                </div>
              )}
              {composition.subject && <div><dt>{meta.subject}</dt><dd><strong>{composition.subject}</strong></dd></div>}
            </dl>
          )}
          {meta.markdown ? <div className="ws-draft-body is-markdown"><Markdown text={composition.body} /></div> : <div className="ws-draft-body">{composition.body}</div>}
          {error && <p role="alert" className="ws-draft-error">{error}</p>}
          {canSend && !locked && missing && recipient.trim() !== "" && <p id="draft-missing" className="ws-draft-error">{missing}</p>}
          {stateInfo && (
            <p className={`ws-draft-note is-${stateInfo.tone}`} role="status">
              {state === "BLOCKED" && composition.send?.explanation?.userExplanation ? composition.send.explanation.userExplanation : stateInfo.note}
              {state === "BLOCKED" && composition.send?.explanation?.safeAlternative ? ` ${composition.send.explanation.safeAlternative}` : ""}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
