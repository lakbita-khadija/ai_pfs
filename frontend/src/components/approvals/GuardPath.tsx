import { Check, CircleDashed, CircleSlash, Eraser, FileSearch, Gavel, Hand, LockKeyhole, MessageSquareText, OctagonX, Route, UserRoundCheck, type LucideIcon } from "lucide-react";
import { guardPath, STEP_STATE_LABEL, type PathStep, type StepId, type StepState } from "../../approvals/guardPath";
import { ATTACK_LABEL, SEVERITY_LABEL, STAGE_LABEL, formatDateTime } from "../../format";
import type { Approval } from "../../types";
import { DecisionBadge } from "../ds";
import { Disclosure } from "../ds/identity";

const STEP_ICON: Record<StepId, LucideIcon> = { A: MessageSquareText, B: FileSearch, C: Route, D: LockKeyhole, ENGINE: Gavel };
const STATE_ICON: Record<StepState, LucideIcon> = { ALLOW: Check, SANITIZE: Eraser, CONFIRM: Hand, BLOCK: OctagonX, NOT_APPLICABLE: CircleSlash, NOT_EVALUATED: CircleDashed };
const cls = (s: StepState) => s.toLowerCase().replace("_", "-");

function Step({ step }: { step: PathStep }) {
  const Icon = STEP_ICON[step.id];
  const State = STATE_ICON[step.state];
  return (
    <li className={`gp-step ${cls(step.state)}${step.executed ? "" : " off"}${step.determining ? " determining" : ""}`}>
      <span className="gp-node" aria-hidden="true"><Icon size={17} /></span>
      <div className="gp-body">
        <div className="gp-head">
          <span className="gp-name"><strong>{step.name}</strong><small>{step.role}</small></span>
          <span className={`gp-state ${cls(step.state)}`}><State size={12} strokeWidth={2.4} aria-hidden="true" />{STEP_STATE_LABEL[step.state]}</span>
        </div>
        <p>{step.text}</p>
        {step.verdicts.length > 0 && (
          <Disclosure className="slim" title="Détail technique">
            <ul className="gp-verdicts">
              {step.verdicts.map((v, i) => (
                <li key={i}>
                  <DecisionBadge decision={v.decision} />
                  {/* Type, gravité et motif n'ont de sens que pour une alerte : un verdict ALLOW garde la catégorie testée, pas une détection. */}
                  <span>{[v.stage && (STAGE_LABEL[v.stage] ?? v.stage), ...(v.decision === "ALLOW" ? [] : [
                    v.attackType && v.attackType !== "none" && (ATTACK_LABEL[v.attackType] ?? v.attackType),
                    v.riskLevel && `gravité ${(SEVERITY_LABEL[v.riskLevel] ?? v.riskLevel).toLowerCase()}`])].filter(Boolean).join(" · ") || "Étape non précisée"}</span>
                  {v.decision !== "ALLOW" && v.reasonCode && <code>{v.reasonCode}</code>}
                </li>
              ))}
            </ul>
          </Disclosure>
        )}
      </div>
    </li>
  );
}

const HUMAN: Record<string, { label: string; state: string; text: (a: Approval) => string }> = {
  PENDING: { label: "En attente", state: "waiting", text: () => "Rien ne sera exécuté sans cette décision." },
  APPROVED: { label: "Approuvée", state: "allow", text: (a) => who(a, "Approuvée") },
  REJECTED: { label: "Refusée", state: "block", text: (a) => `${who(a, "Refusée")} L'action n'a pas été exécutée.` },
  EXPIRED: { label: "Expirée", state: "off", text: () => "Aucune décision dans le délai : l'action n'a pas été exécutée." },
  CANCELLED: { label: "Annulée", state: "off", text: () => "Demande retirée : l'action n'a pas été exécutée." },
};
const who = (a: Approval, verb: string) => `${verb}${a.decidedBy ? ` par ${a.decidedBy}` : ""}${a.decidedAt ? ` le ${formatDateTime(a.decidedAt)}` : ""}.`;

/** Parcours vertical des contrôles, puis décision humaine. Un lien plein relie deux étapes réellement exécutées ; un lien pointillé, sinon. */
export function GuardPath({ approval }: { approval: Approval }) {
  const decisions = approval.guardDecisions ?? approval.guardAlerts ?? null;
  const steps = guardPath(decisions, true);
  const human = HUMAN[approval.status] ?? HUMAN.PENDING;
  return (
    <>
      {!decisions?.length && <p className="gp-none" role="note">Aucune décision des Guards n'a été enregistrée pour cette demande : aucun contrôle n'est présenté comme réussi.</p>}
      <ol className="gp" aria-label="Décisions des Guards">
        {steps.map((s) => <Step key={s.id} step={s} />)}
        <li className={`gp-step human ${human.state}`}>
          <span className="gp-node" aria-hidden="true"><UserRoundCheck size={17} /></span>
          <div className="gp-body">
            <div className="gp-head">
              <span className="gp-name"><strong>Décision humaine</strong><small>Approbation indépendante</small></span>
              <span className={`gp-state ${human.state}`}>{human.label}</span>
            </div>
            <p>{human.text(approval)}</p>
          </div>
        </li>
      </ol>
    </>
  );
}
