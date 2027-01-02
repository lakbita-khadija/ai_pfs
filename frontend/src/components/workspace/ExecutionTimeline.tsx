import { DecisionBadge } from "./DecisionBadge";
import { STAGE_LABEL, formatMs, formatScore } from "./model";
import type { RunResult } from "./types";

/** Trace des verdicts réellement enregistrés, dans l'ordre. Ce n'est pas une trace complète du modèle ou des outils. */
export function ExecutionTimeline({ result }: { result: RunResult }) {
  return (
    <details className="ws-trace">
      <summary>Trace des verdicts ({result.events.length})</summary>
      {result.events.length === 0 ? (
        <p className="ws-muted">Aucun verdict enregistré.</p>
      ) : (
        <ol>
          {result.events.map((e, i) => (
            <li key={i}>
              <span className="ws-trace-module">{e.module === "ENGINE" ? "Moteur" : `Guard ${e.module}`}</span>
              <span>{STAGE_LABEL[e.stage] ?? e.stage}</span>
              <DecisionBadge decision={e.decision} size="sm" />
              <span className="ws-num ws-muted">{formatScore(e.score)} · {formatMs(e.latencyMs)}</span>
            </li>
          ))}
        </ol>
      )}
    </details>
  );
}
