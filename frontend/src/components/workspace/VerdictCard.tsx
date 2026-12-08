import { ChevronRight, Hand, OctagonX, ShieldCheck, WandSparkles, type LucideIcon } from "lucide-react";
import { DecisionBadge } from "./DecisionBadge";
import { SecurityEventCard } from "./SecurityEventCard";
import { chatExplanation, decisionReason, isDecision, securityNotices } from "./model";
import type { RunResult, SecurityExplanation } from "./types";

const META: Record<string, { title: string; icon: LucideIcon }> = {
  ALLOW: { title: "Autorisé", icon: ShieldCheck },
  SANITIZE: { title: "Contenu sécurisé", icon: WandSparkles },
  CONFIRM: { title: "Confirmation nécessaire", icon: Hand },
  BLOCK: { title: "Action bloquée", icon: OctagonX },
};

const LABELS = {
  fr: { guard: "Guard responsable", threat: "Menace détectée", why: "Pourquoi ?", measure: "Mesure de protection appliquée", alternative: "Alternative proposée", external: "Aucune action externe n'a été exécutée.", externalDone: "Une action externe a été exécutée." },
  en: { guard: "Responsible guard", threat: "Detected threat", why: "Why?", measure: "Protection applied", alternative: "Suggested alternative", external: "No external action was executed.", externalDone: "An external action was executed." },
};

/**
 * Justification claire de la décision, affichée dans la conversation pour SANITIZE, CONFIRM et BLOCK :
 * quel Guard, ce qui a été détecté, pourquoi, ce qui a été protégé, ce que l'utilisateur peut faire.
 * Les textes viennent de la couche d'explication DÉTERMINISTE (verdicts réels et statut d'exécution réel, filtrés par le
 * backend), jamais du LLM. Pour une exécution antérieure sans explication, les messages génériques déduits des verdicts restent.
 */
export function ExplanationBody({ explanation }: { explanation: SecurityExplanation }) {
  const t = explanation.language === "en" ? LABELS.en : LABELS.fr;
  return (
    <div className="ws-explain-body">
      <p className="ws-explain-lead">{explanation.userExplanation}</p>
      <dl className="ws-explain-grid">
        <div><dt>{t.guard}</dt><dd>{explanation.guard}</dd></div>
        {explanation.detectedThreat && <div><dt>{t.threat}</dt><dd>{explanation.detectedThreat}</dd></div>}
        <div><dt>{t.why}</dt><dd>{explanation.why}</dd></div>
        <div><dt>{t.measure}</dt><dd>{explanation.enforcementAction}</dd></div>
        {explanation.safeAlternative && <div><dt>{t.alternative}</dt><dd>{explanation.safeAlternative}</dd></div>}
      </dl>
      <p className={`ws-explain-external${explanation.externalActionExecuted ? " is-done" : ""}`}>
        {explanation.externalActionExecuted ? t.externalDone : t.external}
      </p>
    </div>
  );
}

export function VerdictCard({ result, onDetails, detailsOpen }: { result: RunResult; onDetails: () => void; detailsOpen: boolean }) {
  const d = isDecision(result.finalDecision) ? result.finalDecision : null;
  const explanation = chatExplanation(result);
  const meta = d ? META[d] : { title: "Décision indisponible", icon: ShieldCheck };
  const title = explanation?.title ?? meta.title;
  const notices = explanation ? [] : securityNotices(result);
  const Icon = meta.icon;
  return (
    <section className={`ws-verdict ws-e-${d ? d.toLowerCase() : "none"}`} aria-label={`Décision du Guard : ${title}`}>
      <header>
        <Icon aria-hidden="true" size={18} />
        <strong>{title}</strong>
        <DecisionBadge decision={result.finalDecision} size="sm" />
      </header>
      {explanation ? <ExplanationBody explanation={explanation} /> : <p className="ws-verdict-reason">{decisionReason(result)}</p>}
      {notices.length > 0 && <div className="ws-verdict-notices">{notices.map((n) => <SecurityEventCard key={n.key} notice={n} />)}</div>}
      <button type="button" className="ws-link-btn" onClick={onDetails} aria-pressed={detailsOpen}>
        Voir les détails techniques <ChevronRight aria-hidden="true" size={14} />
      </button>
    </section>
  );
}
