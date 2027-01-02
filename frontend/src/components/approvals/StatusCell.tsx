import { APPROVAL_STATUS_LABEL, EXECUTION_STATUS_LABEL } from "../../approvals/approvalsStore";
import type { Approval } from "../../types";
import { Badge } from "../ds";
import { EXEC_TONE, STATUS_TONE } from "./meta";

/** Libellés courts d'une liste : le contexte (colonne « Statut ») suffit. */
const SHORT: Record<string, string> = { PENDING: "En attente", CANCELLED: "Annulée" };

/** Décision et exécution sont deux informations distinctes : une demande approuvée n'est jamais montrée comme exécutée sans confirmation de l'outil. */
export function StatusCell({ a, inline = false }: { a: Approval; inline?: boolean }) {
  const exec = a.status === "APPROVED" && a.executionStatus ? a.executionStatus : null;
  return (
    <span className={inline ? "ac-status inline" : "ac-status"}>
      <Badge tone={STATUS_TONE[a.status]} dot>{SHORT[a.status] ?? APPROVAL_STATUS_LABEL[a.status] ?? a.status}</Badge>
      {exec && exec !== "NOT_STARTED" && <span className={`ac-exec ${EXEC_TONE[exec] ?? "neutral"}`}>{EXECUTION_STATUS_LABEL[exec] ?? exec}</span>}
    </span>
  );
}
