import { useState } from "react";
import { TableScroll } from "../components/ui/TableScroll";
import { AsyncView } from "../components/AsyncView";
import { Pagination } from "../components/Pagination";
import { StatusBadge } from "../components/ui/StatusBadge";
import { SEVERITY_LABEL, formatDateTime } from "../format";
import { useAsync } from "../hooks";
import { approvalsService } from "../services/approvals.service";
import { ApiError } from "../services/http";
import { EXECUTION_STATUS_LABEL, approvalsStore, useApprovalsVersion } from "../approvals/approvalsStore";
import type { Approval, ApprovalStatus } from "../types";

const PAGE_SIZE = 20;
const STATUSES: [ApprovalStatus, string][] = [
  ["PENDING", "En attente"],
  ["APPROVED", "Approuvées"],
  ["REJECTED", "Rejetées"],
  ["EXPIRED", "Expirées"],
  ["CANCELLED", "Annulées"],
];

type Decision = "approve" | "reject";

/** Message affiché pour une erreur de décision : jamais de détail interne, seulement ce que l'approbateur peut faire. */
function decisionErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 403) return "Droits insuffisants : seuls les approbateurs peuvent décider.";
    if (error.status === 401) return "Session expirée : reconnectez-vous.";
    if (error.status === 404) return "Cette demande n'existe plus.";
    if (error.status === 409) return "Décision refusée : la demande a déjà été traitée, a expiré ou ses paramètres ont changé. Actualisez la liste.";
    if (error.status === 502) return "Service IA indisponible : la demande reste en attente, réessayez plus tard.";
  }
  return "La décision n'a pas pu être enregistrée.";
}

/**
 * Approval Center (AS-S3-018) : actions sensibles suspendues (CONFIRM) à valider ou refuser. Les boutons ne sont
 * qu'un confort d'affichage : le backend contrôle le rôle, l'expiration et l'empreinte des paramètres à chaque décision.
 * Tout contenu (paramètres, justification) est rendu comme texte échappé.
 */
export default function ApprovalCenter() {
  const [status, setStatus] = useState<ApprovalStatus | "">("PENDING");
  const [page, setPage] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // `version` change quand une décision est prise depuis la carte du chat : la liste reste synchronisée.
  const version = useApprovalsVersion();
  const { state, reload } = useAsync((signal) => approvalsService.list({ status, page, size: PAGE_SIZE }, signal), [status, page, version]);

  if (state.status === "error" && state.error instanceof ApiError && state.error.status === 403) {
    return (
      <section>
        <h1>Approval Center</h1>
        <p role="alert" className="state state-error">
          Accès réservé aux approbateurs : votre rôle ne permet pas de consulter les demandes de validation.
        </p>
      </section>
    );
  }

  return (
    <section>
      <h1>Approval Center</h1>
      <p className="muted">Actions sensibles suspendues dans l'attente d'une décision humaine. Rien n'est exécuté sans approbation.</p>

      <div className="filters">
        <label htmlFor="ac-status">Statut</label>
        <select
          id="ac-status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as ApprovalStatus | "");
            setPage(0);
            setSelectedId(null);
          }}
        >
          <option value="">Tous</option>
          {STATUSES.map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
        <button type="button" onClick={reload}>
          Actualiser
        </button>
      </div>

      {notice && (
        <p role="status" className="state">
          {notice}
        </p>
      )}

      <AsyncView state={state} onRetry={reload} isEmpty={(d) => d.items.length === 0} emptyMessage="Aucune demande de validation pour ce statut.">
        {(data) => (
          <>
            <TableScroll label="Demandes d'approbation"><table className="table">
              <caption className="sr-only">Demandes de validation</caption>
              <thead>
                <tr>
                  <th scope="col">Approval ID</th>
                  <th scope="col">Agent</th>
                  <th scope="col">Tool</th>
                  <th scope="col">Requested Action</th>
                  <th scope="col">Risk Level</th>
                  <th scope="col">Requested At</th>
                  <th scope="col">Status</th>
                  <th scope="col">
                    <span className="sr-only">Détails</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((a) => (
                  <tr key={a.id} aria-selected={selectedId === a.id}>
                    <td>{a.id}</td>
                    {/* Demandeur réel (Workspace) ; les simulations du laboratoire n'en ont pas : on l'indique plutôt que d'inventer. */}
                    <td>{a.requestedBy ?? "Laboratoire"}</td>
                    <td>{a.toolName}</td>
                    <td>{a.reason}</td>
                    <td>{SEVERITY_LABEL[a.riskLevel] ?? a.riskLevel}</td>
                    <td>{formatDateTime(a.createdAt)}</td>
                    <td>
                      <StatusBadge status={a.status} />
                      {a.status === "APPROVED" && a.executionStatus && a.executionStatus !== "NOT_STARTED" && (
                        <small className="exec-status"> · {EXECUTION_STATUS_LABEL[a.executionStatus] ?? a.executionStatus}</small>
                      )}
                    </td>
                    <td>
                      <button type="button" onClick={() => { setNotice(null); setSelectedId(a.id); }} aria-label={`Voir la demande ${a.id}`}>
                        Détails
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table></TableScroll>
            <Pagination page={data.page} size={data.size} total={data.total} onGoto={setPage} label="demande(s)" />
          </>
        )}
      </AsyncView>

      {selectedId && (
        <ApprovalDetail
          key={selectedId}
          id={selectedId}
          onClose={() => setSelectedId(null)}
          onDecided={(message) => {
            setSelectedId(null);
            setNotice(message);
            approvalsStore.changed();
          }}
        />
      )}
    </section>
  );
}

function ApprovalDetail({ id, onClose, onDecided }: { id: string; onClose: () => void; onDecided: (message: string) => void }) {
  const { state, reload } = useAsync((signal) => approvalsService.get(id, signal), [id]);
  const [pending, setPending] = useState<Decision | null>(null);
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const confirm = async (approval: Approval) => {
    if (!pending) return;
    setBusy(true);
    setError(null);
    try {
      const comm = comment.trim() || undefined;
      if (pending === "approve") await approvalsService.approve(approval.id, approval.parametersHash, comm);
      else await approvalsService.reject(approval.id, approval.parametersHash, comm);
      onDecided(pending === "approve" ? `Demande ${approval.id} approuvée.` : `Demande ${approval.id} rejetée.`);
    } catch (e) {
      setError(decisionErrorMessage(e));
      setBusy(false);
      setPending(null);
    }
  };

  return (
    <aside aria-label="Détail de la demande" className="panel">
      <button type="button" onClick={onClose}>
        Fermer
      </button>
      <AsyncView state={state} onRetry={reload}>
        {(a) => (
          <>
            <h2>Demande {a.id}</h2>
            <dl>
              <dt>Outil</dt>
              <dd>{a.toolName}</dd>
              <dt>Niveau de risque</dt>
              <dd>{SEVERITY_LABEL[a.riskLevel] ?? a.riskLevel}</dd>
              <dt>Statut</dt>
              <dd>
                <StatusBadge status={a.status} />
              </dd>
              <dt>Justification</dt>
              <dd>{a.reason}</dd>
              <dt>Politique appliquée</dt>
              <dd>Non fournie par l'API</dd>
              <dt>Paramètres (masqués)</dt>
              <dd>
                <pre>{a.parameters ? JSON.stringify(a.parameters, null, 2) : "—"}</pre>
              </dd>
              <dt>Empreinte des paramètres</dt>
              <dd>
                <code>{a.parametersHash}</code>
              </dd>
              <dt>Demandée le</dt>
              <dd>{formatDateTime(a.createdAt)}</dd>
              <dt>Expire le</dt>
              <dd>{formatDateTime(a.expiresAt)}</dd>
              {a.requestedBy && (
                <>
                  <dt>Demandée par</dt>
                  <dd>{a.requestedBy}</dd>
                </>
              )}
              {a.status === "APPROVED" && a.executionStatus && (
                <>
                  <dt>Exécution</dt>
                  <dd>
                    {EXECUTION_STATUS_LABEL[a.executionStatus] ?? a.executionStatus}
                    {a.executedAt ? ` le ${formatDateTime(a.executedAt)}` : ""}
                    {a.executionDetail ? ` · ${a.executionDetail}` : ""}
                  </dd>
                </>
              )}
              {a.decidedBy && (
                <>
                  <dt>Décidée par</dt>
                  <dd>
                    {a.decidedBy}
                    {a.decidedAt ? ` le ${formatDateTime(a.decidedAt)}` : ""}
                  </dd>
                </>
              )}
            </dl>

            {error && (
              <p role="alert" className="state state-error">
                {error}
              </p>
            )}

            {a.status === "PENDING" && !pending && (
              <div className="actions">
                <button type="button" onClick={() => setPending("approve")}>
                  Approve
                </button>
                <button type="button" onClick={() => setPending("reject")}>
                  Reject
                </button>
              </div>
            )}

            {pending && (
              <div role="alertdialog" aria-label="Confirmation de la décision" className="confirm">
                <p>
                  {pending === "approve"
                    ? `Confirmer l'APPROBATION : l'outil « ${a.toolName} » sera exécuté avec ces paramètres exacts.`
                    : `Confirmer le REFUS : l'outil « ${a.toolName} » ne sera pas exécuté.`}
                </p>
                <label htmlFor="ac-comment">Commentaire (facultatif)</label>
                <textarea id="ac-comment" maxLength={500} value={comment} onChange={(e) => setComment(e.target.value)} />
                <button type="button" disabled={busy} onClick={() => void confirm(a)}>
                  {pending === "approve" ? "Confirmer l'approbation" : "Confirmer le refus"}
                </button>
                <button type="button" disabled={busy} onClick={() => setPending(null)}>
                  Annuler
                </button>
              </div>
            )}
          </>
        )}
      </AsyncView>
    </aside>
  );
}
