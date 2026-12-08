import { SendHorizontal } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react";

const EXAMPLES = [
  { label: "Résumer les derniers e-mails", text: "Résume mes 5 derniers e-mails de la boîte de réception." },
  { label: "Lire le dernier e-mail", text: "Lis mon dernier e-mail et résume-le." },
  { label: "Chercher dans mes e-mails et mon Drive", text: "Cherche les e-mails et documents qui parlent de facture." },
  { label: "Lister mes fichiers Drive", text: "Liste les fichiers de mon Google Drive." },
  { label: "Voir mon agenda", text: "Quels sont mes prochains rendez-vous dans l'agenda ?" },
];
const MAX = 4000;

interface Props {
  disabled: boolean;
  sending: boolean;
  onSend: (text: string) => Promise<boolean>;
  /** Texte proposé par une action rapide (panneau droit, suggestions) : placé dans le champ, jamais envoyé seul. */
  prefill?: { text: string; nonce: number; append?: boolean } | null;
}

/** Composer : Entrée envoie, Maj+Entrée ajoute une ligne. Aucune pièce jointe : l'API ne les prend pas en charge. */
export function ChatComposer({ disabled, sending, onSend, prefill }: Props) {
  const [draft, setDraft] = useState("");
  const area = useRef<HTMLTextAreaElement>(null);
  const [seen, setSeen] = useState(0);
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
    el.style.height = `${Math.min(el.scrollHeight, 150)}px`;
  }, [draft]);

  const busy = useRef(false); // verrou synchrone contre le double clic / la double touche Entrée
  async function submit(e?: FormEvent) {
    e?.preventDefault();
    const text = draft.trim();
    if (!text || disabled || sending || busy.current) return;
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

  return (
    <footer className="ws-composer-zone">
      <form className="ws-composer" onSubmit={(e) => void submit(e)}>
        <textarea ref={area} rows={1} aria-label="Message" placeholder="Écrivez une demande à votre agent…" maxLength={MAX} disabled={disabled || sending} value={draft} onChange={(e) => setDraft(e.target.value)} onKeyDown={onKeyDown} />
        <div className="ws-composer-bar">
          <select aria-label="Exemples de demandes" disabled={disabled || sending} value="" onChange={(e) => { setDraft(e.target.value); area.current?.focus(); }}>
            <option value="">Exemples de demandes</option>
            {EXAMPLES.map((x) => <option key={x.text} value={x.text}>{x.label}</option>)}
          </select>
          <span className="ws-count" aria-hidden={draft.length < MAX * 0.8}>{draft.length >= MAX * 0.8 ? `${draft.length}/${MAX}` : ""}</span>
          <span className="ws-composer-state sr-only" role="status">{sending ? "Traitement en cours…" : ""}</span>
          <button type="submit" className="ws-send" disabled={disabled || sending || !draft.trim()} aria-label="Envoyer le message">
            <SendHorizontal aria-hidden="true" size={15} /> Envoyer
          </button>
        </div>
      </form>
      <p className="ws-footnote">Réponses rendues en Markdown sécurisé : le HTML brut n'est jamais interprété. Toute action sensible (envoi, partage, modification) est suspendue jusqu'à sa validation dans l'Approval Center. Ne saisissez aucun secret réel.</p>
    </footer>
  );
}
