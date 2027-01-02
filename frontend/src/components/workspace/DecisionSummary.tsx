import { DecisionBadge } from "./DecisionBadge";
import { RISK_LABEL, decisionReason, formatMs, highestRisk } from "./model";
import type { RunResult } from "./types";

export function DecisionSummary({ result }: { result: RunResult }) {
  const risk = highestRisk(result.events);
  return (
    <div className="ws-decision">
      <p className="ws-kicker">Décision finale du moteur</p>
      <div className="ws-decision-row">
        <DecisionBadge decision={result.finalDecision} size="lg" />
        <span className="ws-muted">{formatMs(result.totalMs)} au total{risk ? ` · risque ${RISK_LABEL[risk]}` : ""}</span>
      </div>
      <p className="ws-reason">{decisionReason(result)}</p>
      {result.halted && <p className="ws-muted ws-code-line">Arrêt : <code>{result.halted}</code></p>}
    </div>
  );
}
