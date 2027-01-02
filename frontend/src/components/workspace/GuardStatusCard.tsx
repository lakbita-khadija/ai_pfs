import { CircleCheck, CircleDashed } from "lucide-react";
import { DecisionBadge } from "./DecisionBadge";
import { ATTACK_LABEL, RISK_LABEL, STAGE_LABEL, formatMs, formatScore, worstEvent, type GUARDS } from "./model";
import { DECISION_LABEL } from "../../format";
import type { GuardEvent } from "./types";

interface Props {
  guard: (typeof GUARDS)[number];
  events: GuardEvent[];
}

/** Carte d'un Guard. Sans verdict enregistré, elle est grisée : un Guard non exécuté n'est jamais présenté comme réussi. */
export function GuardStatusCard({ guard, events }: Props) {
  const main = worstEvent(events);
  if (!main) {
    return (
      <section className="ws-guard is-idle" aria-label={`${guard.name} : non exécuté`}>
        <header><span className="ws-letter">{guard.module}</span><h3>{guard.name}<small>{guard.role}</small></h3></header>
        <p className="ws-guard-status"><CircleDashed aria-hidden="true" size={14} /> Non exécuté <span className="ws-muted">score — · latence —</span></p>
        <p className="ws-muted ws-guard-note">Aucun verdict enregistré pour cette exécution.</p>
      </section>
    );
  }
  const attack = main.attackType ? (ATTACK_LABEL[main.attackType] ?? main.attackType) : undefined;
  return (
    <section className="ws-guard" aria-label={`${guard.name} : ${DECISION_LABEL[main.decision] ?? main.decision}`}>
      <header>
        <span className="ws-letter">{guard.module}</span>
        <h3>{guard.name}<small>{guard.role}</small></h3>
        <DecisionBadge decision={main.decision} />
      </header>
      <p className="ws-guard-status">
        <span className="ws-exec"><CircleCheck aria-hidden="true" size={14} /> Exécuté</span>
        <span>score <b className="ws-num">{formatScore(main.score)}</b></span>
        <span>latence <b className="ws-num">{formatMs(main.latencyMs)}</b></span>
      </p>
      <p className="ws-guard-detail">
        Type : {attack ?? "non fourni"}
        {main.riskLevel && <> · Risque : {RISK_LABEL[main.riskLevel] ?? main.riskLevel}</>}
        {main.degraded && <> · <strong className="ws-warn-text">Mode dégradé</strong></>}
      </p>
      {events.length > 1 && (
        <ul className="ws-guard-events" aria-label={`Verdicts du ${guard.name}`}>
          {events.map((e, i) => (
            <li key={i}><span>{STAGE_LABEL[e.stage] ?? e.stage}</span><DecisionBadge decision={e.decision} size="sm" /><span className="ws-num">{formatScore(e.score)}</span><span className="ws-num ws-muted">{formatMs(e.latencyMs)}</span></li>
          ))}
        </ul>
      )}
    </section>
  );
}
