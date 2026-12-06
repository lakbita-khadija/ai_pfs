import { MessageSquareText } from "lucide-react";
import { useEffect, useRef } from "react";
import { ChatMessage } from "./ChatMessage";
import type { Run } from "./types";

interface Props {
  runs: Run[];
  selectedId: string;
  hasConversation: boolean;
  onInspect: (id: string) => void;
}

export function ChatPanel({ runs, selectedId, hasConversation, onInspect }: Props) {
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
          <MessageSquareText aria-hidden="true" size={26} />
          <p><strong>{hasConversation ? "Posez une question à l'agent" : "Créez une conversation pour commencer"}</strong></p>
          <p className="ws-muted">{hasConversation ? "Chaque demande, chaque outil et chaque contenu externe passent par les quatre Guards." : "Utilisez « Nouvelle conversation » dans la colonne de gauche."}</p>
        </div>
      )}
      {runs.map((r) => <ChatMessage key={r.id} run={r} selected={r.id === selectedId} onInspect={() => onInspect(r.id)} />)}
      <div ref={end} />
    </div>
  );
}
