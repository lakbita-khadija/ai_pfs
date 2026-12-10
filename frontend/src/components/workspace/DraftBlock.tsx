import { Check, Copy, FileText, Mail, MessageSquareText, NotebookPen, PenLine, ScrollText, Send, type LucideIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { Composition } from "./types";

const KIND: Record<string, { label: string; icon: LucideIcon; subject: string }> = {
  email: { label: "E-mail", icon: Mail, subject: "Objet" },
  message: { label: "Message", icon: MessageSquareText, subject: "Titre" },
  lettre: { label: "Lettre", icon: ScrollText, subject: "Objet" },
  compte_rendu: { label: "Compte rendu", icon: NotebookPen, subject: "Titre" },
  document: { label: "Document", icon: FileText, subject: "Titre" },
};
const MAX_MESSAGE = 4000;

/** Demande d'envoi transmise à l'agent : format explicite, analysé par les Guards puis soumis à approbation (jamais un envoi direct). */
export function sendRequest(c: Composition): string {
  return `Envoie un e-mail à ${c.to} avec pour objet ${(c.subject ?? "").trim()} et pour contenu ${c.body.trim()}`;
}

export function compositionText(c: Composition): string {
  const head = [c.to ? `À : ${c.to}` : "", c.subject ? `${(KIND[c.kind] ?? KIND.document).subject} : ${c.subject}` : ""].filter(Boolean).join("\n");
  return head ? `${head}\n\n${c.body}` : c.body;
}

interface Props {
  composition: Composition;
  /** Enregistre la modification (aucun envoi). Rejette en cas d'échec. */
  onSave?: (subject: string, body: string) => Promise<unknown>;
  /** Prépare l'envoi via l'agent : Guards, puis carte d'approbation liée au contenu exact. */
  onRequestSend?: (text: string) => void;
  sendDisabled?: boolean;
}

/**
 * Bloc de rédaction indépendant (e-mail, message, lettre, compte rendu, document) : distinct de la réponse conversationnelle,
 * modifiable sur place (enregistrer / annuler), copiable, et « Envoyer » seulement pour un e-mail dont le destinataire est connu.
 * Le texte est rendu comme texte brut (jamais de HTML). Une modification n'envoie rien.
 */
export function DraftBlock({ composition, onSave, onRequestSend, sendDisabled }: Props) {
  const meta = KIND[composition.kind] ?? KIND.document;
  const Icon = meta.icon;
  const [editing, setEditing] = useState(false);
  const [subject, setSubject] = useState(composition.subject ?? "");
  const [body, setBody] = useState(composition.body);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [sent, setSent] = useState(false);
  const bodyRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight + 2, 480)}px`;
  }, [body, editing]);

  async function save() {
    if (!onSave || !body.trim()) return;
    setSaving(true);
    setError("");
    try {
      await onSave(subject.trim(), body.trim());
      setEditing(false);
    } catch {
      setError("La modification n'a pas pu être enregistrée. Réessayez.");
    } finally {
      setSaving(false);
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

  const canSend = composition.kind === "email" && !!composition.to && !!composition.subject && !!onRequestSend;
  const tooLong = canSend && sendRequest(composition).length > MAX_MESSAGE;

  return (
    <section className={`ws-draft${editing ? " is-editing" : ""}`} aria-label={`Contenu rédigé : ${meta.label}`}>
      <header className="ws-draft-head">
        <span className="ws-draft-kind"><Icon aria-hidden="true" size={15} /> {meta.label}</span>
        {composition.edited && !editing && <span className="ws-draft-edited">Modifié</span>}
        {!editing && (
          <div className="ws-draft-tools">
            {onSave && (
              <button type="button" onClick={() => { setSubject(composition.subject ?? ""); setBody(composition.body); setEditing(true); setError(""); }} aria-label="Modifier le contenu rédigé">
                <PenLine aria-hidden="true" size={14} /> Modifier
              </button>
            )}
            <button type="button" onClick={() => void copy()} aria-label="Copier le contenu rédigé">
              {copied ? <Check aria-hidden="true" size={14} /> : <Copy aria-hidden="true" size={14} />} {copied ? "Copié" : "Copier"}
            </button>
            {canSend && (
              <button
                type="button" className="ws-draft-send" disabled={sendDisabled || tooLong || sent}
                title={tooLong ? "Contenu trop long pour être envoyé depuis le chat" : "Analysé par les Guards puis soumis à votre approbation avant tout envoi"}
                onClick={() => { setSent(true); onRequestSend?.(sendRequest(composition)); }}
              >
                <Send aria-hidden="true" size={14} /> {sent ? "Envoi demandé" : "Envoyer"}
              </button>
            )}
          </div>
        )}
      </header>

      {editing ? (
        <div className="ws-draft-form">
          {composition.to && <p className="ws-draft-field"><span>À</span>{composition.to}</p>}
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
            <span className="ws-muted">Rien n'est envoyé automatiquement.</span>
            <button type="button" className="ws-btn ws-btn-ghost" disabled={saving} onClick={() => { setEditing(false); setError(""); setSubject(composition.subject ?? ""); setBody(composition.body); }}>Annuler</button>
            <button type="button" className="ws-btn ws-btn-primary" disabled={saving || !body.trim()} onClick={() => void save()}>{saving ? "Enregistrement…" : "Enregistrer"}</button>
          </div>
        </div>
      ) : (
        <div className="ws-draft-content">
          {(composition.to || composition.subject) && (
            <dl className="ws-draft-meta">
              {composition.to && <div><dt>À</dt><dd>{composition.to}</dd></div>}
              {composition.subject && <div><dt>{meta.subject}</dt><dd><strong>{composition.subject}</strong></dd></div>}
            </dl>
          )}
          <div className="ws-draft-body">{composition.body}</div>
          {error && <p role="alert" className="ws-draft-error">{error}</p>}
          {sent && <p className="ws-draft-note" role="status">Demande d'envoi transmise : elle sera analysée puis soumise à votre approbation.</p>}
        </div>
      )}
    </section>
  );
}
