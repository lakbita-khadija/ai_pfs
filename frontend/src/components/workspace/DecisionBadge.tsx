import { Check, CircleDashed, Hand, OctagonX, WandSparkles, type LucideIcon } from "lucide-react";
import { DECISION_LABEL } from "../../format";
import { isDecision } from "./model";

const META: Record<string, { icon: LucideIcon; label: string }> = {
  ALLOW: { icon: Check, label: DECISION_LABEL.ALLOW },
  SANITIZE: { icon: WandSparkles, label: DECISION_LABEL.SANITIZE },
  CONFIRM: { icon: Hand, label: DECISION_LABEL.CONFIRM },
  BLOCK: { icon: OctagonX, label: DECISION_LABEL.BLOCK },
};

/** Pastille de décision : l'icône et le libellé portent le sens (jamais la couleur seule). */
export function DecisionBadge({ decision, size = "md" }: { decision: string | null | undefined; size?: "sm" | "md" | "lg" }) {
  const known = isDecision(decision);
  const { icon: Icon, label } = known ? META[decision] : { icon: CircleDashed, label: decision || "—" };
  return (
    <span className={`ws-badge ws-badge-${size} ws-d-${known ? decision.toLowerCase() : "none"}`}>
      <Icon aria-hidden="true" size={size === "lg" ? 15 : 12} strokeWidth={2.2} />
      {label}
    </span>
  );
}
