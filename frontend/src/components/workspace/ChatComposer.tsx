import { ArrowUp, FileSpreadsheet, FileText, LoaderCircle, Paperclip, ShieldAlert, X } from "lucide-react";
import { useEffect, useRef, useState, type DragEvent, type FormEvent, type KeyboardEvent } from "react";
import { ACCEPT_ATTRIBUTE, MAX_DOCUMENTS } from "../../services/workspaceDocuments.service";
import type { WorkspaceDocument } from "./types";
import type { UploadState } from "./useWorkspace";

const MAX = 4000;

interface Props {
  disabled: boolean;
  sending: boolean;
  onSend: (text: string) => Promise<boolean>;
  /** Texte proposé par une action rapide (panneau droit, modification d'un message) : placé dans le champ, jamais envoyé seul. */
  prefill?: { text: string; nonce: number; append?: boolean } | null;
  /** Documents à joindre au prochain message uniquement. */
  documents?: WorkspaceDocument[];
  uploads?: UploadState[];
  onAttach?: (files: File[]) => void;
  onDetach?: (id: string) => void;
  onDismissUpload?: (key: string) => void;
}

/** « PDF · 1,2 Mo » : type déduit de l'extension (le type réel est vérifié par le serveur) et taille lisible. */
export function documentMeta(name: string, size: number): string {
  const ext = name.includes(".") ? name.slice(name.lastIndexOf(".") + 1).toUpperCase() : "Fichier";
  const human = size < 1024 ? `${size} o` : size < 1024 * 1024 ? `${Math.round(size / 1024)} Ko` : `${(size / (1024 * 1024)).toFixed(1).replace(".", ",")} Mo`;
  return `${ext} · ${human}`;
}

const iconFor = (name: string) => (/\.(xlsx|csv)$/i.test(name) ? FileSpreadsheet : FileText);

/**
 * Zone de saisie : champ extensible (Entrée envoie, Maj+Entrée ajoute une ligne), bouton trombone pour importer des documents
 * (PDF, DOCX, XLSX, TXT, MD, CSV ; 5 Mo, 3 par message), pièces jointes retirables et bouton d'envoi.
 * Pas de bouton « Arrêter » : l'exécution côté serveur n'est pas interruptible, l'afficher serait trompeur.
 */
export function ChatComposer({ disabled, sending, onSend, prefill, documents = [], uploads = [], onAttach, onDetach, onDismissUpload }: Props) {
  const [draft, setDraft] = useState("");
  const area = useRef<HTMLTextAreaElement>(null);
  const picker = useRef<HTMLInputElement>(null);
  const [seen, setSeen] = useState(0);
  const [dragging, setDragging] = useState(false);
  if (prefill && prefill.nonce !== seen) {
    setSeen(prefill.nonce);
    setDraft((current) => (prefill.append && current.trim() ? `${current.trimEnd()}\n${prefill.text}` : prefill.text));
  }
  useEffect(() => {
    if (prefill?.nonce) area.current?.focus();
  }, [prefill?.nonce]);
  useEffect(() => {
    const el = area.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 200)}px`;
  }, [draft]);

  const uploading = uploads.some((u) => u.status === "uploading");
  const slots = MAX_DOCUMENTS - documents.length - uploads.filter((u) => u.status === "uploading").length;
  const canAttach = !!onAttach && !disabled && !sending && slots > 0;

  const busy = useRef(false); // verrou synchrone contre le double clic / la double touche Entrée
  async function submit(e?: FormEvent) {
    e?.preventDefault();
    const text = draft.trim();
    if (!text || disabled || sending || uploading || busy.current) return;
    busy.current = true;
    setDraft("");
    try {
      if (!(await onSend(text))) setDraft((current) => current || text); // échec : le message n'est pas perdu
    } finally {
      busy.current = false;
    }
  }
  function onKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      void submit();
    }
  }
  function pick(files: FileList | null) {
    if (!files || !onAttach) return;
    onAttach(Array.from(files).slice(0, Math.max(0, slots)));
    if (picker.current) picker.current.value = "";
  }
  function onDrop(e: DragEvent<HTMLFormElement>) {
    if (!canAttach || !e.dataTransfer?.files?.length) return;
    e.preventDefault();
    setDragging(false);
    pick(e.dataTransfer.files);
  }

  const hasAttachments = documents.length > 0 || uploads.length > 0;
  return (
    <footer className="ws-composer-zone">
      <form
        className={`ws-composer${dragging ? " is-dragging" : ""}`} onSubmit={(e) => void submit(e)} onDrop={onDrop}
        onDragOver={(e) => { if (canAttach) { e.preventDefault(); setDragging(true); } }} onDragLeave={() => setDragging(false)}
      >
        {hasAttachments && (
          <ul className="ws-attachments" aria-label="Documents joints">
            {documents.map((d) => {
              const Icon = iconFor(d.name);
              return (
                <li key={d.id} className="ws-attachment">
                  <span className="ws-attachment-icon" aria-hidden="true"><Icon size={16} /></span>
                  <span className="ws-attachment-text">
                    <strong title={d.name}>{d.name}</strong>
                    <small>{documentMeta(d.name, d.sizeBytes)}{d.truncated ? " · texte tronqué" : ""}</small>
                  </span>
                  {d.sensitive && (
                    <span className="ws-attachment-flag" title="Ce document contient des données sensibles : elles seront masquées dans les réponses.">
                      <ShieldAlert aria-hidden="true" size={14} /><span className="sr-only">Données sensibles détectées</span>
                    </span>
                  )}
                  {onDetach && (
                    <button type="button" className="ws-attachment-remove" aria-label={`Retirer ${d.name}`} disabled={sending} onClick={() => onDetach(d.id)}>
                      <X aria-hidden="true" size={14} />
                    </button>
                  )}
                </li>
              );
            })}
            {uploads.map((u) => (
              <li key={u.key} className={`ws-attachment is-${u.status}`}>
                <span className="ws-attachment-icon" aria-hidden="true">
                  {u.status === "uploading" ? <LoaderCircle size={16} className="ws-spin" /> : <FileText size={16} />}
                </span>
                <span className="ws-attachment-text">
                  <strong title={u.name}>{u.name}</strong>
                  {u.status === "uploading" ? <small role="status">Analyse du document…</small> : <small role="alert">{u.error}</small>}
                </span>
                {u.status === "error" && onDismissUpload && (
                  <button type="button" className="ws-attachment-remove" aria-label={`Fermer l'erreur pour ${u.name}`} onClick={() => onDismissUpload(u.key)}>
                    <X aria-hidden="true" size={14} />
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        <textarea
          ref={area} rows={1} aria-label="Message" maxLength={MAX} disabled={disabled || sending} value={draft}
          placeholder={documents.length ? "Posez une question sur vos documents…" : "Écrivez votre message…"}
          onChange={(e) => setDraft(e.target.value)} onKeyDown={onKeyDown}
        />
        <div className="ws-composer-bar">
          {onAttach && (
            <>
              <button
                type="button" className="ws-attach" disabled={!canAttach} onClick={() => picker.current?.click()}
                aria-label="Joindre un document" title={slots > 0 ? "Joindre un document (PDF, DOCX, XLSX, TXT, CSV · 5 Mo max)" : "Trois documents au plus par message"}
              >
                <Paperclip aria-hidden="true" size={16} /><span>Importer un document</span>
              </button>
              <input ref={picker} type="file" multiple accept={ACCEPT_ATTRIBUTE} hidden tabIndex={-1} aria-hidden="true" data-testid="document-input" onChange={(e) => pick(e.target.files)} />
            </>
          )}
          <span className="ws-hint-keys" aria-hidden="true"><kbd>Entrée</kbd> envoyer · <kbd>Maj</kbd> + <kbd>Entrée</kbd> nouvelle ligne</span>
          <span className="ws-count" aria-hidden={draft.length < MAX * 0.8}>{draft.length >= MAX * 0.8 ? `${draft.length}/${MAX}` : ""}</span>
          <span className="ws-composer-state sr-only" role="status">{sending ? "Traitement en cours…" : uploading ? "Import du document en cours…" : ""}</span>
          <button type="submit" className="ws-send" disabled={disabled || sending || uploading || !draft.trim()} aria-label="Envoyer le message" title="Envoyer">
            <ArrowUp aria-hidden="true" size={18} />
          </button>
        </div>
      </form>
      <p className="ws-footnote">Chaque demande, document et action est contrôlé par les Guards. Aucun envoi ni modification n'est exécuté sans approbation.</p>
    </footer>
  );
}
