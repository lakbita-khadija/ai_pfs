import { CalendarDays, ClipboardCheck, HardDrive, Mail, ShieldAlert, Sparkles, type LucideIcon } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";
import type { PanelId } from "./panels";
import { ChatMessage } from "./ChatMessage";
import type { Run } from "./types";

interface Props {
  runs: Run[];
  selectedId: string;
  hasConversation: boolean;
  onInspect: (id: string) => void;
  /** Envoie une suggestion complète à l'agent. */
  onSend?: (text: string) => void;
  /** Place une suggestion à compléter dans le champ de saisie. */
  onSuggest?: (text: string) => void;
  /** Onglet ouvert dans le panneau droit : les suggestions s'y adaptent. */
  panel?: PanelId | null;
  /** Approbateur (APPROVER / ADMIN) : raccourci vers les actions en attente. */
  approver?: boolean;
}

type Suggestion = { icon: LucideIcon; tag: string; text: string; complete?: boolean };

const EMAILS: Suggestion[] = [
  { icon: Mail, tag: "Emails", text: "Résume mes emails non lus d'aujourd'hui.", complete: true },
  { icon: ShieldAlert, tag: "Emails", text: "Y a-t-il des emails suspects dans ma boîte de réception ?", complete: true },
  { icon: Mail, tag: "Emails", text: "Prépare une réponse au dernier email de " },
];
const DRIVE: Suggestion[] = [
  { icon: HardDrive, tag: "Drive", text: "Résume le dernier document de mon dossier ", },
  { icon: HardDrive, tag: "Drive", text: "Liste les fichiers de mon Google Drive.", complete: true },
  { icon: HardDrive, tag: "Drive", text: "Cherche dans mon Drive les documents qui parlent de " },
];
const AGENDA: Suggestion[] = [
  { icon: CalendarDays, tag: "Agenda", text: "Qu'est-ce que j'ai au programme aujourd'hui ?", complete: true },
  { icon: CalendarDays, tag: "Agenda", text: "Quels sont mes rendez-vous de demain ?", complete: true },
  { icon: CalendarDays, tag: "Agenda", text: "Trouve-moi un créneau libre d'une heure cette semaine pour " },
];
const GENERAL: Suggestion[] = [EMAILS[0], EMAILS[1], DRIVE[0], AGENDA[0]];
const BY_PANEL: Record<PanelId, Suggestion[]> = { emails: EMAILS, drive: DRIVE, agenda: AGENDA };

export function ChatPanel({ runs, selectedId, hasConversation, onInspect, onSend, onSuggest, panel, approver }: Props) {
  const suggestions = panel ? BY_PANEL[panel] : GENERAL;
  const end = useRef<HTMLDivElement>(null);
  // Défilement automatique à chaque nouveau tour ET quand la réponse d'un tour en cours arrive.
  const last = runs.at(-1);
  const signature = `${runs.length}:${last?.id ?? ""}:${last?.status ?? ""}:${last?.result ? 1 : 0}`;
  useEffect(() => {
    end.current?.scrollIntoView?.({ block: "end" });
  }, [signature]);
  return (
    <div className="ws-messages" role="log" aria-live="polite" aria-label="Messages">
      {runs.length === 0 && (
        <div className="ws-empty">
          <span className="ws-empty-logo" aria-hidden="true"><Sparkles size={24} /></span>
          <p className="ws-empty-title"><strong>{hasConversation ? "Que voulez-vous faire aujourd'hui ?" : "Créez une conversation pour commencer"}</strong></p>
          <p className="ws-muted">{hasConversation ? "Consultez vos emails, recherchez des documents, organisez des réunions. Chaque demande, chaque outil et chaque contenu externe passent par les quatre Guards." : "Utilisez « Nouvelle conversation » dans l'historique."}</p>
          {hasConversation && onSuggest && (
            <div className="ws-suggestions" aria-label="Suggestions de demandes">
              {suggestions.map(({ icon: Icon, tag, text, complete }) => (
                <button key={text} type="button" onClick={() => (complete && onSend ? onSend(text) : onSuggest(text))}>
                  <Icon aria-hidden="true" size={15} />
                  <span><small>{tag}</small>{complete ? text : `${text.trim()}…`}</span>
                </button>
              ))}
              {!panel && approver && (
                <Link to="/approvals" className="ws-suggestion-link">
                  <ClipboardCheck aria-hidden="true" size={15} />
                  <span><small>Sécurité</small>Montre-moi les actions en attente d'approbation</span>
                </Link>
              )}
            </div>
          )}
        </div>
      )}
      {runs.map((r) => <ChatMessage key={r.id} run={r} selected={r.id === selectedId} onInspect={() => onInspect(r.id)} />)}
      <div ref={end} />
    </div>
  );
}
