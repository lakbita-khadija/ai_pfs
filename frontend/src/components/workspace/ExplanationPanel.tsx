import type { ReactNode } from "react";
import { DecisionBadge } from "./DecisionBadge";
import { ATTACK_LABEL, EXECUTION_LABEL, RISK_LABEL, STAGE_LABEL, finalExplanation, formatScore } from "./model";
import type { RunResult, SecurityExplanation } from "./types";

const MODULE_LABEL: Record<string, string> = { A: "Guard A", B: "Guard B", C: "Guard C", D: "Guard D", ENGINE: "Moteur" };

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </>
  );
}

const threatOf = (e: SecurityExplanation) =>
  e.attackType && e.attackType !== "none" ? `${e.detectedThreat} (${ATTACK_LABEL[e.attackType] ?? e.attackType})` : e.detectedThreat;

/**
 * Présentation technique de l'explication (analyste SOC) : uniquement les champs réellement renvoyés.
 * Un champ absent est affiché « non fourni » : aucun score, aucune preuve, aucun résultat n'est inventé.
 */
export function ExplanationPanel({ result }: { result: RunResult }) {
  const e = finalExplanation(result);
  const steps = result.explanations ?? [];
  if (!e) {
    return (
      <section className="ws-xp" aria-label="Explication de la décision">
        <p className="ws-kicker">Explication de la décision</p>
        <p className="ws-muted">Aucune explication détaillée n'est disponible pour cette exécution.</p>
      </section>
    );
  }
  return (
    <section className="ws-xp" aria-label="Explication de la décision">
      <p className="ws-kicker">Explication de la décision</p>
      <dl className="ws-xp-grid">
        <Row label="Décision finale"><DecisionBadge decision={e.decision} size="sm" /></Row>
        <Row label="Guard responsable">{e.guard}</Row>
        <Row label="Type de menace">{threatOf(e)}</Row>
        <Row label="Score de risque réel"><span className="ws-num">{e.score === undefined ? "non fourni" : formatScore(e.score)}</span></Row>
        <Row label="Niveau de risque">{e.riskLevel ? (RISK_LABEL[e.riskLevel] ?? e.riskLevel) : "non fourni"}</Row>
        <Row label="Code de raison"><code>{e.reasonCode}</code>{e.policyRule && <> · règle <code>{e.policyRule}</code></>}</Row>
        <Row label="Raison de la décision">{e.technicalExplanation}</Row>
        <Row label="Impact potentiel">{e.securityImpact}</Row>
        <Row label="Mesure appliquée">{e.enforcementAction}</Row>
        <Row label="Statut réel d'exécution">{EXECUTION_LABEL[e.executionStatus] ?? e.executionStatus}</Row>
        <Row label="Action externe exécutée">{e.externalActionExecuted ? "Oui" : "Non"}</Row>
        {e.tool && <Row label="Outil">{e.tool}</Row>}
      </dl>
      {steps.length > 1 && (
        <div className="ws-xp-steps">
          <p className="ws-kicker">Verdicts individuels par étape</p>
          <ol>
            {steps.map((s, i) => (
              <li key={i} className={s.decision === e.decision && s.reasonCode === e.reasonCode ? "is-final" : undefined}>
                <div className="ws-xp-step-head">
                  <span>{STAGE_LABEL[s.stage] ?? s.stage}{s.tool ? ` · ${s.tool}` : ""}</span>
                  <DecisionBadge decision={s.decision} size="sm" />
                </div>
                <p className="ws-muted"><code>{s.reasonCode}</code> · {EXECUTION_LABEL[s.executionStatus] ?? s.executionStatus}</p>
                {s.verdicts.length > 0 && (
                  <ul aria-label="Verdicts des modules">
                    {s.verdicts.map((v, j) => (
                      <li key={j}>
                        <span>{MODULE_LABEL[v.module] ?? v.module}</span>
                        <DecisionBadge decision={v.decision} size="sm" />
                        <span className="ws-num">{formatScore(v.score)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            ))}
          </ol>
          <p className="ws-muted ws-xp-note">Le verdict « Moteur » de chaque étape est la décision du Decision Engine ; les verdicts des Guards sont leurs contributions individuelles.</p>
        </div>
      )}
    </section>
  );
}
