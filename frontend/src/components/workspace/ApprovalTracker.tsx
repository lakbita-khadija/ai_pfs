import { Ban, Check, Clock, LoaderCircle, TriangleAlert, X, type LucideIcon } from "lucide-react";
import { formatDateTime } from "../../format";
import type { Approval } from "../../types";
import { TimeLeft } from "../ds/identity";

export type TrackState = "done" | "current" | "failed" | "waiting" | "cancelled";
export interface TrackStep { label: string; state: TrackState; detail: string | null }

const when = (iso?: string | null) => (iso ? formatDateTime(iso) : null);

/**
 * Suivi d'une demande, déduit UNIQUEMENT de l'état renvoyé par le backend. Une étape n'est « faite » que si le backend l'a enregistrée :
 * une demande approuvée n'est pas une action exécutée, et une exécution sans statut reste « non confirmée ».
 */
export function trackSteps(a: Approval): TrackStep[] {
  const execution = a.executionStatus;
  const controls = new Set((a.guardDecisions ?? []).map((d) => d.module)).size;
  const approval: TrackStep =
    a.status === "PENDING" ? { label: "Approbation indépendante en attente", state: "current", detail: null }
      : a.status === "APPROVED" ? { label: "Demande approuvée", state: "done", detail: [a.decidedBy && `par ${a.decidedBy}`, when(a.decidedAt)].filter(Boolean).join(", ") || null }
        : a.status === "REJECTED" ? { label: "Demande refusée", state: "failed", detail: [a.decidedBy && `par ${a.decidedBy}`, when(a.decidedAt)].filter(Boolean).join(", ") || null }
          : a.status === "EXPIRED" ? { label: "Délai dépassé", state: "cancelled", detail: "Sans décision" }
            : { label: "Demande annulée", state: "cancelled", detail: null };
  const run: TrackStep =
    a.status === "PENDING" ? { label: "Exécution", state: "waiting", detail: "Après approbation" }
      : a.status !== "APPROVED" ? { label: "Exécution", state: "cancelled", detail: "Aucune action effectuée" }
        : execution === "EXECUTED" ? { label: "Action exécutée", state: "done", detail: when(a.executedAt) }
          : execution === "EXECUTING" ? { label: "Exécution", state: "current", detail: "Lancée" }
            : execution === "FAILED" ? { label: "Échec de l'exécution", state: "failed", detail: when(a.executedAt) }
              : execution === "BLOCKED" ? { label: "Exécution bloquée", state: "failed", detail: when(a.executedAt) }
                : { label: "Exécution", state: "waiting", detail: execution ? "Pas encore lancée" : "Non confirmée" };
  return [
    { label: "Demande créée", state: "done", detail: when(a.createdAt) },
    { label: "Contrôles de sécurité effectués", state: "done", detail: controls ? `${controls} contrôle${controls > 1 ? "s" : ""} enregistré${controls > 1 ? "s" : ""}` : "Décision humaine exigée" },
    approval,
    run,
  ];
}

const ICON: Record<TrackState, LucideIcon> = { done: Check, current: LoaderCircle, failed: X, waiting: Clock, cancelled: Ban };
const STATE_LABEL: Record<TrackState, string> = { done: "terminé", current: "en cours", failed: "non abouti", waiting: "à venir", cancelled: "sans suite" };

export function ApprovalTracker({ approval }: { approval: Approval }) {
  return (
    <ol className="wt" aria-label="Suivi de la demande">
      {trackSteps(approval).map((s, i) => {
        const Icon = s.state === "failed" && i === 3 ? TriangleAlert : s.state === "current" && i === 2 ? Clock : ICON[s.state];
        return (
          <li key={i} className={`wt-step is-${s.state}`} aria-current={s.state === "current" ? "step" : undefined}>
            <span className="wt-dot" aria-hidden="true"><Icon size={13} strokeWidth={2.6} className={s.state === "current" && i === 3 ? "ws-spin" : undefined} /></span>
            <span className="wt-text">
              <b>{s.label}</b><span className="sr-only"> ({STATE_LABEL[s.state]})</span>
              {i === 2 && s.state === "current" ? <TimeLeft expiresAt={approval.expiresAt} /> : s.detail && <small>{s.detail}</small>}
            </span>
          </li>
        );
      })}
    </ol>
  );
}
