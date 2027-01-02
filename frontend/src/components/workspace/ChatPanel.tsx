import { ShieldCheck } from "lucide-react";
import { useEffect, useRef } from "react";
import { ChatMessage } from "./ChatMessage";
import type { AttachmentChange, AttachmentChangeResult, Composition, Run, AutoReply } from "./types";
import { ProactiveSuggestions } from "./ProactiveSuggestions";

interface Props {
  runs: Run[];
  selectedId: string;
  hasConversation: boolean;
  onInspect: (id: string) => void;
  /** Envoie une demande à l'agent (régénération, envoi d'un e-mail rédigé). */
  onSend?: (text: string) => void;
  /** Place un texte dans la zone de saisie (modification d'une demande). */
  onSuggest?: (text: string) => void;
  onSaveComposition?: (runId: string, subject: string, body: string, to?: string) => Promise<Composition>;
  /** Demande d'envoi d'un e-mail rédigé (contrôles de sécurité puis approbation humaine). */
  onSendComposition?: (runId: string, to: string) => Promise<Composition>;
  onChangeAttachment?: (runId: string, change: AttachmentChange) => Promise<AttachmentChangeResult>;
  /** Modification d'une réponse automatique (annule la demande en attente, réanalyse, nouvelle demande). */
  onEditAutoReply?: (runId: string, body: string, removeAttachments: string[]) => Promise<AutoReply>;
  sending?: boolean;
}

/**
 * Fil de la conversation. La liste de demandes suggérées a été retirée : le Workspace reste centré sur la conversation.
 * Les actions en attente d'approbation restent accessibles dans les cartes de la conversation et dans le Centre d'approbation.
 */
export function ChatPanel({ runs, selectedId, hasConversation, onInspect, onSend, onSuggest, onSaveComposition, onSendComposition, onChangeAttachment, onEditAutoReply, sending = false }: Props) {
  const end = useRef<HTMLDivElement>(null);
  const log = useRef<HTMLDivElement>(null);
  const pinned = useRef(true); // l'utilisateur lit le bas du fil : on suit les nouveaux messages
  // Défilement automatique intelligent : on suit le fil seulement si l'utilisateur est déjà en bas ou vient d'envoyer un
  // message ; s'il est remonté lire une réponse longue, sa position de lecture est conservée.
  const last = runs.at(-1);
  const signature = `${runs.length}:${last?.id ?? ""}:${last?.status ?? ""}:${last?.result ? 1 : 0}`;
  useEffect(() => {
    if (pinned.current || last?.pending) end.current?.scrollIntoView?.({ block: "end" });
  }, [signature, last?.pending]);
  const onScroll = () => {
    const el = log.current;
    if (el) pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 160;
  };
  const lastDone = [...runs].reverse().find((r) => !r.pending && r.result);
  return (
    <div className="ws-messages" role="log" aria-live="polite" aria-label="Messages" ref={log} onScroll={onScroll}>
      {runs.length === 0 && (
        <div className="ws-empty">
          <span className="ws-empty-logo" aria-hidden="true"><ShieldCheck size={26} strokeWidth={1.8} /></span>
          <p className="ws-empty-title"><strong>{hasConversation ? "Comment puis-je vous aider ?" : "Créez une conversation pour commencer"}</strong></p>
          <p className="ws-muted">{hasConversation ? "Posez une question, rédigez un e-mail, importez un document ou consultez votre agenda, en toute sécurité." : "Utilisez « Nouvelle conversation » dans l'historique."}</p>
          {hasConversation && onSuggest && <ProactiveSuggestions onUse={onSuggest} />}
        </div>
      )}
      {runs.map((r) => (
        <ChatMessage
          key={r.id} run={r} selected={r.id === selectedId} onInspect={() => onInspect(r.id)} busy={sending}
          onRegenerate={onSend && r.id === lastDone?.id ? onSend : undefined}
          onEditMessage={onSuggest} onSaveComposition={onSaveComposition} onSendComposition={onSendComposition} onChangeAttachment={onChangeAttachment} onEditAutoReply={onEditAutoReply}
        />
      ))}
      <div ref={end} />
    </div>
  );
}
