import { Bot, Check, Copy, LoaderCircle, ScanSearch } from "lucide-react";
import { useState } from "react";
import { DecisionExplanationCard } from "./DecisionExplanationCard";
import { Markdown } from "./Markdown";
import { SecurityEventCard } from "./SecurityEventCard";
import { ToolExecutionCard } from "./ToolExecutionCard";
import { chatExplanation, guardCForTools, securityNotices } from "./model";
import type { Run } from "./types";

interface Props {
  run: Run;
  selected: boolean;
  onInspect: () => void;
}

/** Un tour de conversation : demande à droite, puis outils, événements de sécurité et réponse à gauche. */
export function ChatMessage({ run, selected, onInspect }: Props) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const result = run.result;
  const running = run.pending || run.status === "RUNNING";
  const guardC = result ? guardCForTools(result) : [];
  // Explication déterministe de la décision finale (SANITIZE, CONFIRM, BLOCK) ; sinon, notices génériques (exécutions antérieures).
  const explanation = result ? chatExplanation(result) : null;
  const notices = result && !explanation ? securityNotices(result) : [];

  async function copy() {
    try {
      await navigator.clipboard.writeText(result?.response ?? "");
      setCopied(true);
      setCopyError(false);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopyError(true);
    }
  }

  return (
    <article className={`ws-turn${selected ? " is-selected" : ""}`} aria-label="Échange avec l'agent">
      <div className="ws-user"><p>{run.message}</p></div>
      {running && !result && (
        <p role="status" className="ws-working"><LoaderCircle aria-hidden="true" size={15} className="ws-spin" /> Exécution en cours — analyse des Guards et appels d'outils…</p>
      )}
      {result && (
        <>
          {result.tools.length > 0 && (
            <div className="ws-tools">
              {result.tools.map((t, i) => <ToolExecutionCard key={i} tool={t} guardC={guardC[i]} />)}
            </div>
          )}
          {explanation && <DecisionExplanationCard explanation={explanation} />}
          {notices.map((n) => <SecurityEventCard key={n.key} notice={n} />)}
          <div className="ws-assistant">
            <span className="ws-avatar" aria-hidden="true"><Bot size={15} /></span>
            <div className="ws-bubble">
              {result.response ? <Markdown text={result.response} /> : (
                <p className="ws-muted">Aucune réponse n'a été délivrée pour cette exécution. Voir l'explication ci-dessus et le Security Inspector.</p>
              )}
              <div className="ws-bubble-actions">
                <button type="button" onClick={onInspect} aria-pressed={selected}><ScanSearch aria-hidden="true" size={13} /> Inspecter</button>
                {result.response && (
                  <button type="button" onClick={() => void copy()} aria-label="Copier la réponse">
                    {copied ? <Check aria-hidden="true" size={13} /> : <Copy aria-hidden="true" size={13} />} {copied ? "Copié" : copyError ? "Copie impossible" : "Copier"}
                  </button>
                )}
              </div>
            </div>
          </div>
        </>
      )}
      {!result && !running && (
        <p className="ws-muted ws-note">Résultat indisponible (statut : {run.status}). Rechargez l'historique avant de renvoyer le message.</p>
      )}
    </article>
  );
}
