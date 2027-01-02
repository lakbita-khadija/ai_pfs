import { Check, Copy, X } from "lucide-react";
import { useState } from "react";
import { DecisionSummary } from "./DecisionSummary";
import { ExecutionTimeline } from "./ExecutionTimeline";
import { ExplanationPanel } from "./ExplanationPanel";
import { GuardStatusCard } from "./GuardStatusCard";
import { GUARDS } from "./model";
import type { Run } from "./types";

interface Props {
  run: Run | undefined;
  position: number;
  open: boolean;
  onClose?: () => void;
}

export function SecurityInspector({ run, position, open, onClose }: Props) {
  const result = run?.result ?? null;
  const [copied, setCopied] = useState(false);
  async function copyId() {
    try {
      await navigator.clipboard.writeText(result?.correlationId ?? "");
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* presse-papiers indisponible : l'identifiant reste sélectionnable */
    }
  }
  return (
    <aside className={`ws-inspector${open ? " is-open" : ""}`} aria-label="Détails de sécurité">
      <header className="ws-inspector-head">
        <h2>Détails de sécurité</h2>
        {result && <span className="ws-tag" title="Rang de l'exécution dans cette conversation">Exécution n°{position}</span>}
        {onClose && <button type="button" className="ws-icon" onClick={onClose} aria-label="Fermer les détails de sécurité"><X aria-hidden="true" size={17} /></button>}
      </header>
      {!result ? (
        <div className="ws-inspector-empty">
          <p><strong>Aucune exécution sélectionnée</strong></p>
          <p className="ws-muted">Envoyez un message ou choisissez « Détails » sur une réponse pour voir les verdicts des Guards et du moteur de décision.</p>
        </div>
      ) : (
        <>
          <div className="ws-inspector-scroll">
            <DecisionSummary result={result} />
            <ExplanationPanel result={result} />
            <div className="ws-guards">
              {GUARDS.map((g) => <GuardStatusCard key={g.module} guard={g} events={result.events.filter((e) => e.module === g.module)} />)}
            </div>
            <ExecutionTimeline result={result} />
          </div>
          <footer className="ws-inspector-foot">
            <p className="ws-muted">Le score est un indicateur du détecteur, pas une probabilité d'attaque garantie. Les explications sont générées de façon déterministe à partir des verdicts réels ; les règles de détection, seuils et contenus analysés ne sont jamais exposés.</p>
            <div className="ws-corr"><span>Identifiant de corrélation</span><code>{result.correlationId}</code>
              <button type="button" onClick={() => void copyId()} aria-label="Copier l'identifiant de corrélation">{copied ? <Check aria-hidden="true" size={13} /> : <Copy aria-hidden="true" size={13} />}</button>
            </div>
          </footer>
        </>
      )}
    </aside>
  );
}
