import { Check, Copy, LoaderCircle, ScanSearch, Sparkles } from "lucide-react";
import { useState } from "react";
import { useOptionalUser } from "../../auth/AuthContext";
import { ApprovalCard } from "./ApprovalCard";
import { GuardChecklist } from "./GuardChecklist";
import { Markdown } from "./Markdown";
import { VerdictCard } from "./VerdictCard";
import { chatExplanation } from "./model";
import type { Run } from "./types";

/**
 * Libellé de l'indicateur d'exécution unique. L'API ne diffuse pas les étapes en direct : le libellé décrit le SUJET
 * de la demande (mots-clés du message), jamais une étape que l'agent n'aurait pas réellement atteinte.
 */
export function workingLabel(message: string): string {
  const m = message.toLowerCase();
  if (/e-?mails?|courriels?|boîte de réception|mails?\b/.test(m)) return "l'agent travaille sur vos emails…";
  if (/drive|documents?|fichiers?|dossiers?/.test(m)) return "l'agent travaille sur vos documents Drive…";
  if (/agenda|réunions?|rendez-vous|créneaux?|programme|calendrier/.test(m)) return "l'agent travaille sur votre agenda…";
  return "l'agent traite votre demande…";
}

interface Props {
  run: Run;
  selected: boolean;
  onInspect: () => void;
}

/**
 * Un tour de conversation : demande de l'utilisateur, puis réponse d'AgentShield avec le résumé des contrôles,
 * la décision expliquée (si elle restreint l'exécution), la réponse et, le cas échéant, la carte d'approbation.
 */
export function ChatMessage({ run, selected, onInspect }: Props) {
  const user = useOptionalUser();
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const result = run.result;
  const running = run.pending || run.status === "RUNNING";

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
      <div className="ws-user">
        <span className="ws-user-avatar" aria-hidden="true">{user?.username.slice(0, 2).toUpperCase()}</span>
        <p>{run.message}</p>
      </div>
      {running && !result && (
        <p role="status" className="ws-working"><LoaderCircle aria-hidden="true" size={15} className="ws-spin" /> Exécution en cours : {workingLabel(run.message)} <span className="ws-muted">Les Guards contrôlent chaque étape.</span></p>
      )}
      {result && (
        <div className="ws-assistant">
          <span className="ws-avatar" aria-hidden="true"><Sparkles size={16} /></span>
          <div className="ws-assistant-body">
            <p className="ws-assistant-name">AgentShield</p>
            <GuardChecklist result={result} />
            {result.finalDecision !== "ALLOW" && !result.pendingAction?.approvalId && <VerdictCard result={result} onDetails={onInspect} detailsOpen={selected} />}
            <div className="ws-bubble">
              {result.response ? <Markdown text={result.response} /> : (
                <p className="ws-muted">Aucune réponse n'a été délivrée pour cette exécution. Voir la décision ci-dessus et les détails de sécurité.</p>
              )}
            </div>
            {result.pendingAction?.approvalId && <ApprovalCard action={result.pendingAction} explanation={chatExplanation(result)} onDetails={onInspect} />}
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
      )}
      {!result && !running && (
        <p className="ws-muted ws-note">Résultat indisponible (statut : {run.status}). Rechargez l'historique avant de renvoyer le message.</p>
      )}
    </article>
  );
}
