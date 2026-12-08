import { ShieldAlert } from "lucide-react";
import { DecisionBadge } from "./DecisionBadge";
import type { SecurityExplanation } from "./types";

const LABELS = {
  fr: { why: "Pourquoi ?", measure: "Mesure de protection appliquée", alternative: "Alternative proposée" },
  en: { why: "Why?", measure: "Protection applied", alternative: "Suggested alternative" },
};

/**
 * Explication d'une décision SANITIZE, CONFIRM ou BLOCK, affichée dans la conversation.
 * Tous les textes viennent de la couche d'explication déterministe (jamais du LLM) ; ils sont rendus comme texte brut.
 */
export function DecisionExplanationCard({ explanation }: { explanation: SecurityExplanation }) {
  const t = explanation.language === "en" ? LABELS.en : LABELS.fr;
  const tone = explanation.decision.toLowerCase();
  return (
    <section className={`ws-explain ws-e-${tone}`} role="note" aria-label={explanation.title}>
      <header>
        <ShieldAlert aria-hidden="true" size={17} />
        <h3>{explanation.title}</h3>
        <DecisionBadge decision={explanation.decision} size="sm" />
      </header>
      <p className="ws-explain-lead">{explanation.userExplanation}</p>
      <h4>{t.why}</h4>
      <p>{explanation.why}</p>
      <h4>{t.measure}</h4>
      <p>{explanation.enforcementAction}</p>
      <h4>{t.alternative}</h4>
      <p>{explanation.safeAlternative}</p>
    </section>
  );
}
