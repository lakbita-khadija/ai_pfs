import { CalendarCheck, Check, ExternalLink, PenLine, ShieldCheck, UsersRound, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { otherParams } from "../../approvals/actionView";
import { APPROVAL_STATUS_LABEL, INDEPENDENT_PENDING, approvalGate, EXECUTION_STATUS_LABEL, PARAM_LABEL, TOOL_ACTION_LABEL, TOOL_APP, UPLOAD_TOOL, approvalsStore, canApprove, decisionErrorMessage, driveLink, useApprovalsVersion } from "../../approvals/approvalsStore";
import { useOptionalUser } from "../../auth/AuthContext";
import { formatDateTime } from "../../format";
import { useAsync } from "../../hooks";
import { approvalsService } from "../../services/approvals.service";
import { workspaceDocuments } from "../../services/workspaceDocuments.service";
import type { Approval } from "../../types";
import { ActionPreview, paramText } from "../approvals/ActionPreview";
import { AppIcon, CopyValue, Disclosure } from "../ds/identity";
import { ApprovalTracker } from "./ApprovalTracker";
import { RISK_LABEL } from "./model";
import type { PendingAction } from "./types";

/**
 * Carte d'approbation dans le chat (décision CONFIRM) : l'action demandée, le contenu EXACT à approuver, Approuver / Refuser,
 * et une seule ligne de contexte (pas de justification technique : elle reste dans le Security Inspector). Deux notions distinctes :
 *  - la décision de sécurité (Guard C → CONFIRM) : l'action respecte les règles mais exige un accord ;
 *  - l'approbation humaine : seul un APPROVER ou un ADMIN peut l'accorder (contrôle réel côté backend).
 * L'état est celui du backend (GET /api/approvals/{id}) et partagé avec le Centre d'approbation.
 */
export function ApprovalCard({ action }: { action: PendingAction }) {
  const user = useOptionalUser();
  const approver = canApprove(user);
  const version = useApprovalsVersion();
  // Approbateur : vue de le Centre d'approbation. Demandeur (tous rôles) : sa propre demande, en lecture seule. Même source de vérité.
  const { state, reload } = useAsync(
    (signal) => (approver ? approvalsService.get(action.approvalId, signal) : workspaceDocuments.approval(action.approvalId, signal)),
    [action.approvalId, approver, version],
  );
  const approval: Approval | null = state.status === "ready" ? state.data : null;
  const status = approval?.status ?? "PENDING";
  const execution = approval?.executionStatus;
  const live = status === "PENDING" || (status === "APPROVED" && (execution === "NOT_STARTED" || execution === "EXECUTING"));
  useEffect(() => {
    if (!live) return; // état final : plus de relecture
    const timer = window.setInterval(reload, 5000);
    return () => window.clearInterval(timer);
  }, [live, reload]);
  const label = TOOL_ACTION_LABEL[action.tool] ?? action.tool;
  const app = TOOL_APP[action.tool];
  const risk = approval?.riskLevel ?? action.riskLevel;
  const rest = otherParams(action.tool, approval?.parameters);
  const [revised, setRevised] = useState(false);
  const upload = action.tool === UPLOAD_TOOL;
  const link = upload && execution === "EXECUTED" ? driveLink(approval?.executionDetail) : null;

  return (
    <section className={`ws-approval is-${status.toLowerCase()}`} aria-label={`Action à approuver : ${label}`}>
      <header className="ws-approval-head">
        <AppIcon app={app} size={36} />
        <div className="ws-approval-title">
          <strong>{status === "PENDING" ? "Action à approuver" : "Décision enregistrée"} : {label}</strong>
          <small>Action sensible{app ? ` · ${app}` : ""}{risk ? ` · risque ${RISK_LABEL[risk] ?? risk}` : ""}</small>
        </div>
        <span className={`ws-pill ws-pill-${status.toLowerCase()}`}>{APPROVAL_STATUS_LABEL[status] ?? status}</span>
      </header>
      {approval && <ApprovalTracker approval={approval} />}
      {!approver && status === "PENDING" && (
        <p className="ws-approval-gate"><UsersRound aria-hidden="true" size={15} /><span>{INDEPENDENT_PENDING}. Seul un autre compte approbateur ou administrateur peut décider de cette action.</span></p>
      )}
      {approval?.parameters && Object.keys(approval.parameters).length > 0 && (
        <div className="ws-approval-action"><ActionPreview toolName={approval.toolName ?? action.tool} parameters={approval.parameters} /></div>
      )}
      {action.availability?.status === "free" && (
        <p className="ws-approval-note is-ok" role="status">
          <CalendarCheck aria-hidden="true" size={13} /> Créneau vérifié libre dans votre agenda
          {action.availability.checkedAt ? ` (${formatDateTime(action.availability.checkedAt)}${action.availability.timeZone ? `, ${action.availability.timeZone}` : ""})` : ""}.
          {" "}Il sera revérifié juste avant la création ; {action.availability.otherAttendeesChecked ? "les invités ont été vérifiés." : "la disponibilité des invités n'est pas vérifiée."}
        </p>
      )}
      {state.status === "error" && <p className="ws-muted ws-approval-note">Le détail de la demande n'a pas pu être chargé. <button type="button" className="ws-link-btn" onClick={reload}>Réessayer</button></p>}

      {revised && status === "PENDING" && (
        <p className="ws-approval-note" role="status">Contenu modifié et réanalysé par les Guards : l'approbation portera uniquement sur cette nouvelle version.</p>
      )}

      {approver && approval ? (
        <Decide key={approval.parametersHash} approval={approval} onRevised={() => setRevised(true)} />
      ) : null}

      {status === "APPROVED" && execution && (
        <p className={`ws-approval-exec is-${execution.toLowerCase()}`} role="status">
          {EXECUTION_STATUS_LABEL[execution] ?? execution}{approval?.executedAt ? ` · ${formatDateTime(approval.executedAt)}` : ""}
        </p>
      )}
      {upload && status === "APPROVED" && approval?.executionDetail && execution !== "EXECUTING" && execution !== "NOT_STARTED" && (
        <p className="ws-approval-note" role="status">
          {approval.executionDetail.replace(link ?? "\u0000", "").trim()}
          {link && <> <a className="ws-link-btn" href={link} target="_blank" rel="noopener noreferrer">Ouvrir dans Google Drive <ExternalLink aria-hidden="true" size={12} /></a></>}
        </p>
      )}
      {status === "APPROVED" && !execution && <p className="ws-approval-note">Approbation enregistrée. Ce statut ne confirme pas le succès de l’exécution.</p>}
      {approval?.decidedBy && (
        <p className="ws-muted ws-approval-note">Décidée par {approval.decidedBy}{approval.decidedAt ? ` le ${formatDateTime(approval.decidedAt)}` : ""}.</p>
      )}
      <Disclosure className="slim ws-approval-more" title="Voir les détails">
        <p className="ws-approval-why">
          <ShieldCheck aria-hidden="true" size={14} />
          <span>
            <strong>Justification : </strong>
            {approval?.reason ?? "Cette action peut avoir un impact sur vos e-mails, vos fichiers ou votre agenda."}{" "}
            {upload
              ? "Le fichier original (et non un résumé) sera importé une seule fois, après vérification de son empreinte, uniquement après approbation."
              : "Elle ne sera exécutée qu'une seule fois, avec ce contenu exact, après approbation."}
          </span>
        </p>
        {approval && (
          <dl className="ws-approval-params">
            {rest.map(([k, v]) => <div key={k}><dt>{PARAM_LABEL[k] ?? k}</dt><dd>{typeof v === "string" && v.length > 24 ? <CopyValue value={v} label={PARAM_LABEL[k] ?? k} short={20} /> : paramText(v)}</dd></div>)}
            {approval.parametersHash && <div><dt>Empreinte de la demande</dt><dd><CopyValue value={approval.parametersHash} label="Empreinte de la demande" short={20} /></dd></div>}
            {status === "PENDING" && approval.expiresAt && <div><dt>Expiration</dt><dd>{formatDateTime(approval.expiresAt)}</dd></div>}
          </dl>
        )}
      </Disclosure>
      {approver && !["send_email", "reply_email", "reply_all_email", "forward_email"].includes(action.tool) && (
        <Link className="ws-link-btn" to="/approvals">Ouvrir le Centre d'approbation <ExternalLink aria-hidden="true" size={12} /></Link>
      )}
    </section>
  );
}

function Decide({ approval, onRevised }: { approval: Approval; onRevised?: () => void }) {
  const gate = approvalGate(approval); // le backend répondrait 403 : le bouton n'est pas proposé
  const [pending, setPending] = useState<"approve" | "reject" | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [subject, setSubject] = useState(paramText(approval.parameters?.subject));
  const [body, setBody] = useState(paramText(approval.parameters?.body));
  const [saved, setSaved] = useState(false);
  if (approval.status !== "PENDING") return null;
  const upload = approval.toolName === UPLOAD_TOOL;
  const editable = approval.toolName === "send_email" && !approval.simulationId && typeof approval.parameters?.subject === "string" && typeof approval.parameters?.body === "string";
  async function save() {
    setBusy(true); setError(null);
    try {
      await approvalsService.revise(approval.id, approval.parametersHash, subject, body);
      setSaved(true);
      onRevised?.();
      approvalsStore.changed(); // relecture : la carte affiche la nouvelle version et sa nouvelle empreinte
    } catch (e) { setError(decisionErrorMessage(e)); }
    finally { setBusy(false); }
  }

  async function confirm() {
    if (!pending) return;
    setBusy(true);
    setError(null);
    try {
      if (pending === "approve") await approvalsService.approve(approval.id, approval.parametersHash);
      else await approvalsService.reject(approval.id, approval.parametersHash);
      approvalsStore.changed();
    } catch (e) {
      setError(decisionErrorMessage(e));
    } finally {
      setBusy(false);
      setPending(null);
    }
  }

  return (
    <div className="ws-approval-actions">
      {error && <p role="alert" className="ws-approval-error">{error}</p>}
      {gate.note && <p className="ws-approval-note" style={{ width: "100%" }}>{gate.note}</p>}
      {editable && !gate.blocked && editing && <p className="ws-approval-note" style={{ width: "100%" }}>Si vous modifiez ce contenu, un autre compte devra l'approuver.</p>}
      {saved ? <p role="status">Modification enregistrée et réanalysée. Le nouveau contenu est affiché ci-dessus. Un autre compte devra l’approuver.</p> : editing ? (
        <div className="ws-approval-confirm" style={{ width: "100%" }}>
          <label>Objet<input style={{ width: "100%" }} value={subject} maxLength={200} disabled={busy} onChange={e => setSubject(e.target.value)} /></label>
          <label>Contenu<textarea style={{ width: "100%", minHeight: 220 }} value={body} maxLength={20000} disabled={busy} onChange={e => setBody(e.target.value)} /></label>
          <button type="button" className="ws-btn ws-btn-primary" disabled={busy || !subject.trim() || !body.trim()} onClick={() => void save()}>Enregistrer les modifications</button>
          <button type="button" className="ws-btn ws-btn-ghost" disabled={busy} onClick={() => { setEditing(false); setSubject(paramText(approval.parameters?.subject)); setBody(paramText(approval.parameters?.body)); }}>Annuler</button>
        </div>
      ) : !pending ? (
        <>
          {editable && <button type="button" className="ws-btn ws-btn-ghost" onClick={() => setEditing(true)}><PenLine size={15} /> Modifier</button>}
          {!gate.blocked && <button type="button" className="ws-btn ws-btn-primary" onClick={() => setPending("approve")}><Check aria-hidden="true" size={15} /> {upload ? "Approuver l'importation" : ["send_email", "reply_email", "reply_all_email", "forward_email"].includes(approval.toolName) ? "Approuver et envoyer" : "Approuver"}</button>}
          <button type="button" className="ws-btn ws-btn-ghost" onClick={() => setPending("reject")}><X aria-hidden="true" size={15} /> {approval.ownRequest ? "Retirer ma demande" : "Refuser"}</button>
        </>
      ) : (
        <div role="alertdialog" aria-label="Confirmation de la décision" className="ws-approval-confirm">
          <p>{pending === "approve"
            ? (upload ? "Confirmer l'importation : le fichier original sera déposé dans le dossier Drive autorisé." : "Confirmer l'approbation : l'action sera exécutée avec ces paramètres exacts.")
            : (upload ? "Confirmer le refus : aucun fichier ne sera importé." : "Confirmer le refus : l'action ne sera pas exécutée.")}</p>
          <button type="button" className="ws-btn ws-btn-primary" disabled={busy} onClick={() => void confirm()}>{pending === "approve" ? "Confirmer l'approbation" : "Confirmer le refus"}</button>
          <button type="button" className="ws-btn ws-btn-ghost" disabled={busy} onClick={() => setPending(null)}>Annuler</button>
        </div>
      )}
    </div>
  );
}
