import { Sparkles } from "lucide-react";
import { useEffect, useRef } from "react";
import { ChatMessage } from "./ChatMessage";
import type { Composition, Run } from "./types";

interface Props {
  runs: Run[];
  selectedId: string;
  hasConversation: boolean;
  onInspect: (id: string) => void;
  /** Envoie une demande à l'agent (régénération, envoi d'un e-mail rédigé). */
  onSend?: (text: string) => void;
  /** Place un texte dans la zone de saisie (modification d'une demande). */
  onSuggest?: (text: string) => void;
  onSaveComposition?: (runId: string, subject: string, body: string) => Promise<Composition>;
  sending?: boolean;
}

/**
 * Fil de la conversation. La liste de demandes suggérées a été retirée : le Workspace reste centré sur la conversation.
 * Les actions en attente d'approbation restent accessibles dans les cartes de la conversation et dans l'Approval Center.
 */
export function ChatPanel({ runs, selectedId, hasConversation, onInspect, onSend, onSuggest, onSaveComposition, sending = false }: Props) {
  const end = useRef<HTMLDivElement>(null);
  // Défilement automatique à chaque nouveau tour ET quand la réponse d'un tour en cours arrive.
  const last = runs.at(-1);
  const signature = `${runs.length}:${last?.id ?? ""}:${last?.status ?? ""}:${last?.result ? 1 : 0}`;
  useEffect(() => {
    end.current?.scrollIntoView?.({ block: "end" });
  }, [signature]);
  const lastDone = [...runs].reverse().find((r) => !r.pending && r.result);
  return (
    <div className="ws-messages" role="log" aria-live="polite" aria-label="Messages">
      {runs.length === 0 && (
        <div className="ws-empty">
          <span className="ws-empty-logo" aria-hidden="true"><Sparkles size={22} /></span>
          <p className="ws-empty-title"><strong>{hasConversation ? "Comment puis-je vous aider ?" : "Créez une conversation pour commencer"}</strong></p>
          <p className="ws-muted">{hasConversation ? "Posez une question, rédigez un e-mail, importez un document ou consultez votre agenda, en toute sécurité." : "Utilisez « Nouvelle conversation » dans l'historique."}</p>
        </div>
      )}
      {runs.map((r) => (
        <ChatMessage
          key={r.id} run={r} selected={r.id === selectedId} onInspect={() => onInspect(r.id)} busy={sending}
          onRegenerate={onSend && r.id === lastDone?.id ? onSend : undefined}
          onEditMessage={onSuggest} onSaveComposition={onSaveComposition} onSend={onSend}
        />
      ))}
      <div ref={end} />
    </div>
  );
}
