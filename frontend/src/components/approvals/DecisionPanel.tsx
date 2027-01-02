import { Ban, CircleCheckBig, CirclePause, FileCheck2, LockKeyhole, ShieldAlert, TriangleAlert, XCircle } from "lucide-react";
import { useState, type ReactNode } from "react";
import {
  APPROVAL_STATUS_LABEL, EXECUTION_STATUS_LABEL, INDEPENDENT_PENDING, PARAM_LABEL, TOOL_ACTION_LABEL, TOOL_APP, approvalGate, decisionErrorMessage, driveLink, useApprovalsVersion,
} from "../../approvals/approvalsStore";
import { formatDateTime, formatRelative, shortId } from "../../format";
import { useAsync } from "../../hooks";
import { approvalsService } from "../../services/approvals.service";
import { workspaceDocuments } from "../../services/workspaceDocuments.service";
import type { Approval } from "../../types";
import { Async, Badge, Button, DL, Drawer, Modal, Notice, RiskBadge, Section, Timeline, useToast } from "../ds";
import { AppIcon, CopyValue, Disclosure, Person, TimeLeft } from "../ds/identity";
import { ActionPreview, paramText } from "./ActionPreview";
import { GuardPath } from "./GuardPath";
import { CONSEQUENCE, EXEC_TONE, HISTORY_LABEL, STATUS_TONE } from "./meta";

type Decision = "approve" | "reject";
const actionLabel = (a: Approval) => TOOL_ACTION_LABEL[a.toolName] ?? a.toolName;
/** Paramètres techniques : valeurs longues, affichées avec un bouton de copie. */
const TECHNICAL = new Set(["sha256", "folder_id", "file_id", "attachment_id", "email_id", "thread_id"]);

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return <div className="dp-fact"><dt>{label}</dt><dd>{children}</dd></div>;
}

/** Décision et exécution affichées séparément : approuver ne prouve pas que l'action a eu lieu. */
function Outcome({ a }: { a: Approval }) {
  const exec = a.status === "APPROVED" ? a.executionStatus ?? "NOT_STARTED" : null;
  const Icon = exec === "EXECUTED" ? CircleCheckBig : exec === "FAILED" || exec === "BLOCKED" ? XCircle : CirclePause;
  const link = driveLink(a.executionDetail);
  return (
    <div className="dp-outcome" role="group" aria-label="Décision et exécution">
      <div>
        <small>Décision</small>
        <Badge tone={STATUS_TONE[a.status]} dot>{APPROVAL_STATUS_LABEL[a.status] ?? a.status}</Badge>
        {a.decidedBy && <p>{a.decidedBy}{a.decidedAt ? ` le ${formatDateTime(a.decidedAt)}` : ""}</p>}
        {a.decisionReason && <p>Motif : {a.decisionReason}</p>}
      </div>
      <div>
        <small>Exécution</small>
        <span className={`dp-exec ${exec ? EXEC_TONE[exec] ?? "neutral" : "neutral"}`}><Icon size={15} aria-hidden="true" />{exec ? EXECUTION_STATUS_LABEL[exec] ?? exec : "Non exécutée"}</span>
        {a.executedAt && <p>{formatDateTime(a.executedAt)}</p>}
        {a.executionDetail && <p>{link ? <a href={link} target="_blank" rel="noreferrer noopener">Ouvrir dans Google Drive</a> : a.executionDetail}</p>}
      </div>
    </div>
  );
}

/**
 * Panneau de décision. La décision est liée à l'empreinte exacte des paramètres affichés (`parametersHash`) : le backend refuse
 * (409) si l'action a changé. Un succès n'est annoncé qu'après la confirmation RÉELLE de l'outil (executionStatus = EXECUTED).
 */
export function DecisionPanel({ id, mine = false, canDecide, onClose, onDecided }: { id: string; mine?: boolean; canDecide: boolean; onClose: () => void; onDecided: () => void }) {
  const toast = useToast();
  const version = useApprovalsVersion();
  const { state, reload } = useAsync((signal) => (mine ? workspaceDocuments.approval(id, signal) : approvalsService.get(id, signal)), [id, mine, version]);
  const history = useAsync((signal) => (mine ? Promise.resolve([]) : approvalsService.history(id, signal)), [id, mine, version]);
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
      if (pending === "approve") {
        const result = await approvalsService.approve(approval.id, approval.parametersHash, comm);
        // Le message dépend du résultat RÉEL renvoyé par le serveur, jamais d'une hypothèse de succès.
        const exec = result?.executionStatus;
        if (exec === "EXECUTED") toast.success(`Demande approuvée : l'outil a confirmé l'exécution de « ${actionLabel(approval)} ».`);
        else if (exec === "FAILED") toast.error("Demande approuvée, mais l'exécution a échoué : rien n'a été confirmé par l'outil.");
        else if (exec === "BLOCKED") toast.error("Demande approuvée, mais l'action a été bloquée par la politique au moment de l'exécution.");
        else toast.info("Décision enregistrée. Le résultat de l'exécution s'affichera dès sa confirmation par l'outil.");
      } else {
        await approvalsService.reject(approval.id, approval.parametersHash, comm);
        toast.info("Demande refusée : l'action ne sera pas exécutée.");
      }
      setPending(null);
      setComment("");
      onDecided();
    } catch (e) {
      setError(decisionErrorMessage(e));
      setPending(null);
    } finally {
      setBusy(false);
    }
  };

  const a = state.status === "ready" ? state.data : null;
  const gate = approvalGate(a);
  const ask = (d: Decision) => { setError(null); setPending(d); };
  return (
    <Drawer
      wide
      label="Détail de la demande"
      icon={a ? <AppIcon app={TOOL_APP[a.toolName]} size={44} /> : undefined}
      eyebrow={a ? `${TOOL_APP[a.toolName] ?? "Autre outil"} · Demande ${shortId(a.id)}` : "Demande d'approbation"}
      title={a ? actionLabel(a) : "Chargement…"}
      badges={a && <><Badge tone={STATUS_TONE[a.status]} dot>{APPROVAL_STATUS_LABEL[a.status] ?? a.status}</Badge><span className="dp-risk">Risque <RiskBadge level={a.riskLevel} /></span></>}
      onClose={onClose}
      footer={a && a.status === "PENDING" && canDecide ? (
        <>
          <p className="dp-foot-note"><LockKeyhole size={14} aria-hidden="true" /><span>Votre décision porte sur ce contenu exact. Toute modification l'annule.</span></p>
          <Button variant="danger-outline" icon={Ban} onClick={() => ask("reject")}>{a.ownRequest ? "Retirer ma demande" : "Refuser"}</Button>
          {!gate.blocked && <Button variant="success" icon={FileCheck2} onClick={() => ask("approve")}>Approuver</Button>}
        </>
      ) : undefined}
    >
      <Async state={state} onRetry={reload} rows={8}>
        {(x) => {
          const p = (x.parameters ?? {}) as Record<string, unknown>;
          const params = Object.entries(p);
          return (
            <>
              <dl className="dp-facts">
                <Fact label="Demandeur">{x.requestedBy ? <Person name={x.requestedBy} size={24} /> : "Simulation d'évaluation"}</Fact>
                <Fact label="Demandée"><span title={formatRelative(x.createdAt)}>{formatDateTime(x.createdAt)}</span></Fact>
                <Fact label={x.status === "PENDING" || x.status === "EXPIRED" ? "Expiration" : "Limite de décision"}>
                  <span>{formatDateTime(x.expiresAt)}</span>{x.status === "PENDING" && <TimeLeft expiresAt={x.expiresAt} prefix="dans" />}
                </Fact>
              </dl>
              {gate.note && (mine ? <Notice>{INDEPENDENT_PENDING} : un autre compte habilité doit décider.</Notice> : <Notice>{gate.note}</Notice>)}
              {error && <div role="alert" className="ds-error"><TriangleAlert size={16} aria-hidden="true" /><div><strong>{error}</strong></div></div>}
              {x.status !== "PENDING" && <Outcome a={x} />}

              <div className="dp-grid">
                <div className="dp-action">
                  <Section title="Action exacte" hint="Contenu affiché après masquage par le serveur">
                    <ActionPreview toolName={x.toolName} parameters={p} />
                  </Section>
                </div>
                <div className="dp-path">
                  <Section title="Parcours de sécurité"><GuardPath approval={x} /></Section>
                </div>
                <div className="dp-rest">
                  <Section title={x.status === "PENDING" ? "Si vous approuvez" : "Conséquences de l'action"}>
                    <div className="dp-consequence"><ShieldAlert size={18} aria-hidden="true" /><p>{CONSEQUENCE[x.toolName] ?? "L'outil sera exécuté avec les paramètres exacts ci-dessous."}</p></div>
                  </Section>
                  <Section title="Contexte">
                    <div className="dp-context">
                      {x.initialRequest && <blockquote><small>{x.fromDraft ? "Demande qui a produit le brouillon" : "Demande initiale de l'utilisateur"}</small>{x.initialRequest}</blockquote>}
                      {x.fromDraft && <p><small>Origine de l'envoi</small>L'envoi a été demandé par un clic sur « Envoyer » dans le brouillon, pas par cette phrase. Le Guard C contrôle le destinataire et l'action au moment du clic ; il ne vérifie pas que le contenu du brouillon est exact. Relisez-le avant de décider.</p>}
                      <p><small>Motif de la mise en attente</small>{x.reason}</p>
                    </div>
                  </Section>
                  <Section title="Informations techniques">
                    <Disclosure title="Empreinte des paramètres" hint="SHA-256" open>
                      <CopyValue value={x.parametersHash} label="empreinte des paramètres" />
                      <p className="dp-hint">L'approbation n'est valable que pour cette empreinte : le serveur la refuse si un paramètre a changé.</p>
                    </Disclosure>
                    <Disclosure title="Paramètres et identifiants" hint={`${params.length} paramètre${params.length > 1 ? "s" : ""}`}>
                      <DL items={[
                        ["Outil", <CopyValue key="t" value={x.toolName} label="nom de l'outil" />],
                        ["Identifiant", <CopyValue key="i" value={x.id} label="identifiant de la demande" />],
                        // Contenu et destinataires : déjà affichés en entier dans l'action exacte.
                        ...params.filter(([k]) => !["subject", "body", "content", "to", "attendees"].includes(k)).map(([k, v]) => [
                          PARAM_LABEL[k] ?? k, TECHNICAL.has(k) && typeof v === "string" && v ? <CopyValue key={k} value={v} label={PARAM_LABEL[k] ?? k} /> : paramText(v)] as [string, ReactNode]),
                      ]} />
                    </Disclosure>
                  </Section>
                  {!mine && <Section title="Historique">
                    <Async state={history.state} onRetry={history.reload} rows={3}>
                      {(h) => <Timeline items={h.map((e, i) => ({
                        key: `${e.timestamp}-${i}`, time: `${formatDateTime(e.timestamp)}${e.actor ? ` · ${e.actor}` : ""}`,
                        // Un refus correctement enregistré reste un refus : la couleur suit la décision, pas la réussite de l'écriture au journal.
                        tone: e.action === "APPROVAL_REJECTED" || e.outcome === "FAILURE" || e.outcome === "DENIED" ? "bad" : e.action === "APPROVAL_EXPIRED" ? "warn" : e.outcome === "SUCCESS" ? "ok" : undefined,
                        title: HISTORY_LABEL[e.action] ?? e.action,
                      }))} />}
                    </Async>
                  </Section>}
                </div>
              </div>

              {pending && (
                <Modal role="alertdialog" tone={pending === "approve" ? "allow" : "block"} icon={pending === "approve" ? FileCheck2 : Ban}
                  title={pending === "approve" ? "Confirmer l'approbation" : x.ownRequest ? "Confirmer le retrait" : "Confirmer le refus"} onClose={() => !busy && setPending(null)}
                  footer={<>
                    <Button onClick={() => setPending(null)} disabled={busy}>Annuler</Button>
                    <Button variant={pending === "approve" ? "success" : "danger"} busy={busy} onClick={() => void confirm(x)}>
                      {pending === "approve" ? "Confirmer l'approbation" : x.ownRequest ? "Confirmer le retrait" : "Confirmer le refus"}
                    </Button>
                  </>}>
                  <p style={{ margin: 0 }}>
                    {pending === "approve"
                      ? `« ${actionLabel(x)} » sera exécuté avec ces paramètres exacts. ${CONSEQUENCE[x.toolName] ?? ""}`
                      : `« ${actionLabel(x)} » ne sera pas exécuté.`}
                  </p>
                  {pending === "approve" && <p className="dp-hint" style={{ margin: 0 }}>Outil <code>{x.toolName}</code>, empreinte <code>{x.parametersHash.slice(0, 12)}…</code></p>}
                  <label htmlFor="ac-comment">Commentaire (facultatif)</label>
                  <textarea id="ac-comment" className="ds-textarea" maxLength={500} value={comment} onChange={(e) => setComment(e.target.value)} />
                </Modal>
              )}
            </>
          );
        }}
      </Async>
    </Drawer>
  );
}
