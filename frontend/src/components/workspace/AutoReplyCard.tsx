import { CalendarCheck, Check, FileText, Loader2, MailWarning, PenLine, Send, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { INDEPENDENT_PENDING, approvalGate, approvalsStore, canApprove, decisionErrorMessage, useApprovalsVersion } from "../../approvals/approvalsStore";
import { useOptionalUser } from "../../auth/AuthContext";
import { SEVERITY_LABEL, formatDateTime } from "../../format";
import { useAsync } from "../../hooks";
import { approvalsService } from "../../services/approvals.service";
import { ApiError } from "../../services/http";
import { workspaceDocuments } from "../../services/workspaceDocuments.service";
import type { Approval } from "../../types";
import { AppIcon } from "../ds/identity";
import { ApprovalTracker } from "./ApprovalTracker";
import type { AutoReply, AutoReplyAttachment } from "./types";

export const AUTO_REPLY_CATEGORY: Record<string, string> = {
  meeting_request: "Demande de réunion",
  acknowledgement: "Accusé de réception",
  information_request: "Demande d'informations",
  document_request: "Demande de documents",
  professional: "E-mail professionnel",
  suspicious: "E-mail suspect",
};

/** États affichés par la carte. « Envoyé » n'apparaît qu'après la confirmation réelle de Gmail (exécution EXECUTED). */
export const AUTO_REPLY_STATE: Record<string, { label: string; tone: "pending" | "ok" | "danger" | "muted"; note: string }> = {
  DRAFT: { label: "Brouillon", tone: "muted", note: "Brouillon non soumis : l'analyse de sécurité n'a pas encore abouti. Rien ne sera envoyé." },
  PENDING_APPROVAL: { label: "En attente d'approbation", tone: "pending", note: "Les Guards ont analysé la réponse. Elle ne partira qu'après votre approbation, avec ce contenu exact." },
  EXECUTING: { label: "En cours d'envoi", tone: "pending", note: "Approuvée : envoi en cours via Gmail. Le résultat réel s'affichera ici." },
  SENT: { label: "Envoyé", tone: "ok", note: "Gmail a confirmé l'envoi dans le fil de discussion d'origine." },
  FAILED: { label: "Échec", tone: "danger", note: "L'envoi n'a pas été confirmé par Gmail. Rien n'est considéré comme envoyé." },
  BLOCKED: { label: "Bloqué", tone: "danger", note: "Les contrôles de sécurité ont refusé cette réponse. Rien n'a été envoyé." },
  REJECTED: { label: "Refusé", tone: "danger", note: "La réponse a été refusée. Rien n'a été envoyé." },
  EXPIRED: { label: "Expiré", tone: "muted", note: "La demande n'a pas été traitée à temps. Modifiez la réponse pour la soumettre de nouveau." },
  CANCELLED: { label: "Remplacée", tone: "muted", note: "Une version plus récente de cette réponse a été soumise." },
  SUSPICIOUS: { label: "E-mail suspect", tone: "danger", note: "Aucune réponse n'a été rédigée : cet e-mail présente des signes de phishing ou d'injection." },
};
const EDITABLE: ReadonlySet<string> = new Set(["DRAFT", "PENDING_APPROVAL", "EXPIRED", "FAILED", "BLOCKED"]);

/** Statut réel à partir de l'approbation partagée avec l'Centre d'approbation (même règle que le backend). */
export function liveStatus(card: AutoReply, approval: Approval | null, now = Date.now()): string {
  if (!card.approvalId || !approval) return card.status;
  switch (approval.status) {
    case "PENDING":
      return new Date(approval.expiresAt).getTime() > now ? "PENDING_APPROVAL" : "EXPIRED";
    case "APPROVED":
      return approval.executionStatus === "EXECUTED" ? "SENT" : approval.executionStatus === "FAILED" ? "FAILED"
        : approval.executionStatus === "BLOCKED" ? "BLOCKED" : "EXECUTING";
    default:
      return approval.status;
  }
}

function size(bytes: number): string {
  return bytes >= 1024 * 1024 ? `${(bytes / 1024 / 1024).toFixed(1)} Mo` : `${Math.max(1, Math.round(bytes / 1024))} Ko`;
}

function serverMessage(e: unknown, fallback: string): string {
  if (e instanceof ApiError && e.detail) return e.detail;
  if (e instanceof ApiError && e.status === 409) return "La réponse a changé entre-temps (nouvelle version, décision ou envoi). Rechargez la conversation.";
  return fallback;
}

interface Props {
  card: AutoReply;
  /** Enregistre une modification : annule la demande en attente, réanalyse et crée une nouvelle demande. */
  onEdit?: (body: string, removeAttachments: string[]) => Promise<AutoReply>;
}

/**
 * Carte de réponse automatique intégrée au chat : destinataire réel, objet, contenu éditable, pièces jointes réellement disponibles,
 * niveau de risque, justification de sécurité et actions Modifier / Refuser / Approuver et envoyer. La décision passe par l'API
 * d'approbation EXISTANTE (même demande que l'Centre d'approbation) : aucune seconde approbation n'est requise.
 */
export function AutoReplyCard({ card, onEdit }: Props) {
  const user = useOptionalUser();
  const approver = canApprove(user);
  const version = useApprovalsVersion();
  const { state, reload } = useAsync(
    (signal) => (card.approvalId ? (approver ? approvalsService.get(card.approvalId, signal) : workspaceDocuments.approval(card.approvalId, signal)) : Promise.resolve(null)),
    [card.approvalId, approver, version],
  );
  const approval: Approval | null = state.status === "ready" ? state.data : null;
  const [sending, setSending] = useState(false);
  const status = sending ? "EXECUTING" : liveStatus(card, approval);
  const info = AUTO_REPLY_STATE[status] ?? AUTO_REPLY_STATE.FAILED;
  const live = status === "PENDING_APPROVAL" || status === "EXECUTING";
  useEffect(() => {
    if (!live || !card.approvalId || sending) return;
    const timer = window.setInterval(reload, 5000);
    return () => window.clearInterval(timer);
  }, [live, card.approvalId, reload, sending]);

  // Contenu EXACT soumis à approbation (paramètres de la demande) ; à défaut, la copie conservée dans la conversation.
  const exactBody = typeof approval?.parameters?.body === "string" ? approval.parameters.body : card.body ?? "";
  const attachments: AutoReplyAttachment[] = useMemo(() => {
    const fromApproval = approval?.parameters?.attachments;
    return Array.isArray(fromApproval) ? (fromApproval as AutoReplyAttachment[]) : card.attachments ?? [];
  }, [approval, card.attachments]);

  const [editing, setEditing] = useState(false);
  const [body, setBody] = useState(exactBody);
  const [removed, setRemoved] = useState<string[]>([]);
  const [busy, setBusy] = useState<"save" | "reject" | "approve" | null>(null);
  const [confirmReject, setConfirmReject] = useState(false);
  const [confirmApprove, setConfirmApprove] = useState(false);
  const [error, setError] = useState("");

  if (card.outcome === "suspicious" || status === "SUSPICIOUS") return <SuspiciousCard card={card} />;

  const pending = status === "PENDING_APPROVAL";
  const decidable = pending && approver && !!approval && approval.status === "PENDING" && !busy;

  const gate = approvalGate(approval); // règle du backend, qui la revérifie à la décision

  async function approve() {
    if (!approval || !decidable || gate.blocked) return;
    setBusy("approve");
    setSending(true);
    setError("");
    try {
      await approvalsService.approve(approval.id, approval.parametersHash);
    } catch (e) {
      setError(decisionErrorMessage(e));
    } finally {
      setSending(false);
      setConfirmApprove(false);
      setBusy(null);
      approvalsStore.changed(); // Centre d'approbation, compteurs, Security Monitor et cette carte relisent l'état réel
    }
  }
  async function reject() {
    if (!approval || !decidable) return;
    setBusy("reject");
    setError("");
    try {
      await approvalsService.reject(approval.id, approval.parametersHash);
      setConfirmReject(false);
    } catch (e) {
      setError(decisionErrorMessage(e));
    } finally {
      setBusy(null);
      approvalsStore.changed();
    }
  }
  async function save() {
    if (!onEdit || !body.trim()) return;
    setBusy("save");
    setError("");
    try {
      await onEdit(body.trim(), removed);
      setEditing(false);
      setRemoved([]);
      approvalsStore.changed();
    } catch (e) {
      setError(serverMessage(e, "La modification n'a pas pu être enregistrée. Rien n'a été envoyé."));
    } finally {
      setBusy(null);
    }
  }
  function startEdit() {
    setBody(exactBody);
    setRemoved([]);
    setError("");
    setEditing(true);
  }

  const risk = approval?.riskLevel ?? card.riskLevel;
  const justification = card.justification ?? approval?.reason ?? card.explanation?.userExplanation ?? card.reason;
  const ctx = card.context;
  const executionDetail = approval?.executionDetail ?? card.executionDetail;

  return (
    <section className={`ws-approval ws-autoreply is-${status.toLowerCase()}`} aria-label="Réponse automatique proposée">
      <header className="ws-approval-head">
        <AppIcon app="Gmail" size={36} />
        <div className="ws-approval-title">
          <strong>Réponse automatique proposée</strong>
          <small>
            {AUTO_REPLY_CATEGORY[card.category] ?? card.category}
            {card.from ? ` · à ${card.fromName ? `${card.fromName} ` : ""}<${card.from}>` : ""}
            {card.receivedAt ? ` · reçu le ${formatDateTime(card.receivedAt)}` : ""}
          </small>
        </div>
        <span className={`ws-draft-state is-${info.tone}`} role="status" aria-live="polite">
          {status === "EXECUTING" && <Loader2 aria-hidden="true" size={12} className="ws-spin" />} {info.label}
        </span>
      </header>

      {approval && <ApprovalTracker approval={approval} />}
      <dl className="ws-approval-params">
        <div><dt>Destinataire</dt><dd>{card.to ?? card.from ?? "—"}</dd></div>
        <div><dt>Objet</dt><dd><strong>{card.replySubject ?? (card.subject ? `Re: ${card.subject}` : "—")}</strong></dd></div>
        {card.subject && <div><dt>E-mail reçu</dt><dd className="ws-muted">« {card.subject} »</dd></div>}
        <div>
          <dt>Contenu</dt>
          <dd>
            {editing ? (
              <textarea className="ws-autoreply-editor" aria-label="Contenu de la réponse" value={body} maxLength={20000} disabled={busy === "save"}
                onChange={(e) => setBody(e.target.value)} />
            ) : (
              <div className="ws-approval-preview">{exactBody || <span className="ws-muted">Contenu indisponible.</span>}</div>
            )}
          </dd>
        </div>
        <div>
          <dt>Pièces jointes</dt>
          <dd>
            {attachments.length === 0 ? <span className="ws-muted">Aucune</span> : (
              <ul className="ws-autoreply-files">
                {attachments.map((a) => (
                  <li key={a.file_id} className={removed.includes(a.file_id) ? "is-removed" : undefined}>
                    <FileText aria-hidden="true" size={13} /> {a.name} <span className="ws-muted">({size(a.size_bytes)}, Google Drive)</span>
                    {editing && (
                      <button type="button" className="ws-link-btn" onClick={() => setRemoved((r) => r.includes(a.file_id) ? r.filter((x) => x !== a.file_id) : [...r, a.file_id])}>
                        {removed.includes(a.file_id) ? "Conserver" : "Retirer"}
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </dd>
        </div>
        <div><dt>Niveau de risque</dt><dd>{risk ? (SEVERITY_LABEL[risk] ?? risk) : "—"}</dd></div>
      </dl>

      {ctx && (ctx.calendar === "checked" || ctx.calendar === "unavailable") && (
        <p className="ws-approval-why">
          <CalendarCheck aria-hidden="true" size={14} />
          <span>
            {ctx.calendar === "unavailable" ? "Google Agenda non consultable : aucun horaire n'a été proposé."
              : ctx.requestedSlot ? `Créneau demandé (${ctx.requestedSlot.label}) : ${ctx.requestedSlot.free ? "libre" : "occupé"} dans votre agenda.`
                : ctx.slots?.length ? `Créneaux libres vérifiés dans Google Agenda : ${ctx.slots.map((s) => s.label).join(" ; ")}.` : "Aucun créneau libre trouvé dans les 7 prochains jours."}
          </span>
        </p>
      )}
      {justification && (
        <p className="ws-approval-why"><ShieldCheck aria-hidden="true" size={14} /><span><strong>Justification de sécurité : </strong>{justification}</span></p>
      )}
      <p className={`ws-draft-note is-${info.tone}`} role="status">
        {status === "BLOCKED" && card.explanation?.userExplanation ? card.explanation.userExplanation : info.note}
        {status === "DRAFT" && card.reanalysis === "unavailable" ? " Le contrôle de sécurité était indisponible : enregistrez de nouveau pour relancer l'analyse." : ""}
        {card.masked ? " Une donnée sensible a été masquée par le Guard D dans cette version." : ""}
      </p>
      {status === "SENT" && executionDetail && <p className="ws-approval-note" role="status"><Check aria-hidden="true" size={13} /> {executionDetail}</p>}
      {(status === "FAILED" || status === "BLOCKED") && executionDetail && <p className="ws-approval-note ws-muted">{executionDetail}</p>}
      {error && <p role="alert" className="ws-approval-error ws-approval-note">{error}</p>}

      <div className="ws-approval-actions">
        {editing ? (
          <>
            <span className="ws-muted ws-autoreply-hint">Enregistrer annule la demande en cours et relance l'analyse de sécurité.</span>
            <button type="button" className="ws-btn ws-btn-ghost" disabled={busy === "save"} onClick={() => { setEditing(false); setError(""); }}>Annuler</button>
            <button type="button" className="ws-btn ws-btn-primary" disabled={busy === "save" || !body.trim()} onClick={() => void save()}>
              {busy === "save" ? "Réanalyse…" : "Enregistrer et réanalyser"}
            </button>
          </>
        ) : confirmApprove && pending ? (
          <div role="alertdialog" aria-label="Confirmation de l'envoi" className="ws-approval-confirm">
            <p>Confirmer l'envoi ? La réponse affichée ci-dessus partira avec ce contenu exact. Un envoi ne peut pas être annulé.</p>
            <button type="button" className="ws-btn ws-btn-ghost" disabled={!!busy} onClick={() => setConfirmApprove(false)}>Annuler</button>
            <button type="button" className="ws-btn ws-btn-primary" disabled={!decidable || gate.blocked} onClick={() => void approve()}>Confirmer l'approbation</button>
          </div>
        ) : confirmReject ? (
          <div className="ws-approval-confirm">
            <p>Refuser cette réponse ? Rien ne sera envoyé.</p>
            <button type="button" className="ws-btn ws-btn-ghost" disabled={!!busy} onClick={() => setConfirmReject(false)}>Annuler</button>
            <button type="button" className="ws-btn ws-btn-danger" disabled={!decidable} onClick={() => void reject()}>{busy === "reject" ? "Refus…" : "Confirmer le refus"}</button>
          </div>
        ) : (
          <>
            {onEdit && EDITABLE.has(status) && !sending && (
              <button type="button" className="ws-btn ws-btn-ghost" onClick={startEdit} disabled={!!busy}><PenLine aria-hidden="true" size={14} /> Modifier</button>
            )}
            {pending && approver && (
              <>
                <button type="button" className="ws-btn ws-btn-ghost" disabled={!decidable} onClick={() => setConfirmReject(true)}><X aria-hidden="true" size={14} /> {approval?.ownRequest ? "Retirer ma demande" : "Refuser"}</button>
                {approval && !gate.blocked && <button type="button" className="ws-btn ws-btn-primary" disabled={!decidable} onClick={() => setConfirmApprove(true)}
                  title="Une seule approbation : la demande est la même que dans le Centre d'approbation">
                  <Send aria-hidden="true" size={14} /> Approuver et envoyer
                </button>}
              </>
            )}
          </>
        )}
      </div>
      {pending && approver && gate.note && <p className="ws-approval-note">{gate.note}</p>}
      {pending && !approver && (
        <p className="ws-approval-note">{INDEPENDENT_PENDING}. Seul un autre compte approbateur ou administrateur peut décider de cette réponse.</p>
      )}
      {approval?.decidedBy && (
        <p className="ws-muted ws-approval-note">Décidée par {approval.decidedBy}{approval.decidedAt ? ` le ${formatDateTime(approval.decidedAt)}` : ""}.</p>
      )}
    </section>
  );
}

function SuspiciousCard({ card }: { card: AutoReply }) {
  return (
    <section className="ws-approval ws-autoreply is-suspicious" aria-label="E-mail suspect détecté">
      <header className="ws-approval-head">
        <span className="ws-approval-icon" aria-hidden="true"><MailWarning size={17} /></span>
        <div className="ws-approval-title">
          <strong>E-mail suspect : aucune réponse rédigée</strong>
          <small>{card.from ? `De ${card.from}` : "Expéditeur inconnu"}{card.receivedAt ? ` · reçu le ${formatDateTime(card.receivedAt)}` : ""}</small>
        </div>
        <span className="ws-draft-state is-danger" role="status">{AUTO_REPLY_STATE.SUSPICIOUS.label}</span>
      </header>
      {card.subject && <p className="ws-approval-note">Objet : « {card.subject} »</p>}
      <p className="ws-approval-why">
        <ShieldAlert aria-hidden="true" size={14} />
        <span>{card.explanation?.userExplanation ?? card.reason ?? AUTO_REPLY_STATE.SUSPICIOUS.note} {card.explanation?.safeAlternative ?? "Ne cliquez sur aucun lien et ne répondez pas à ce message."}</span>
      </p>
    </section>
  );
}
