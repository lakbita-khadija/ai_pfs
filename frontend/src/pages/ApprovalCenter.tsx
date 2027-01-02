import { Ban, CheckCircle2, Clock, Hourglass, ShieldCheck, ThumbsDown, ThumbsUp, TriangleAlert, XCircle } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import {
  Async, Badge, Button, Card, Code, DL, DecisionBadge, Drawer, EmptyState, ErrorState, Kpi, Modal, Notice, PageHeader, Pagination, RiskBadge, SearchField,
  Section, SelectField, TableWrap, Tabs, Timeline, useToast,
} from "../components/ds";
import {
  APPROVAL_STATUS_LABEL, INDEPENDENT_PENDING, approvalGate, EXECUTION_STATUS_LABEL, PARAM_LABEL, attachmentText, TOOL_ACTION_LABEL, TOOL_APP, approvalsStore, decisionErrorMessage, useApprovalsVersion,
} from "../approvals/approvalsStore";
import { ATTACK_LABEL, GUARD_SHORT, SEVERITY_LABEL, STAGE_LABEL, formatDateTime, formatRelative, shortId } from "../format";
import { useAsync } from "../hooks";
import { useDataVersion } from "../lib/dataVersion";
import { can } from "../permissions";
import { approvalsService } from "../services/approvals.service";
import { workspaceDocuments } from "../services/workspaceDocuments.service";
import { ApiError } from "../services/http";
import type { Approval, ApprovalStatus, GuardAlert } from "../types";

const PAGE_SIZE = 20;
type TabId = ApprovalStatus | "ALL";
const TABS: { id: TabId; label: string }[] = [
  { id: "PENDING", label: "En attente" },
  { id: "APPROVED", label: "Approuvées" },
  { id: "REJECTED", label: "Rejetées" },
  { id: "EXPIRED", label: "Expirées" },
  { id: "CANCELLED", label: "Annulées" },
  { id: "ALL", label: "Toutes" },
];
const STATUS_TONE: Record<string, "sanitize" | "allow" | "block" | "neutral"> = { PENDING: "sanitize", APPROVED: "allow", REJECTED: "block", EXPIRED: "neutral", CANCELLED: "neutral" };
const EXEC_TONE: Record<string, "allow" | "block" | "sanitize" | "neutral"> = { EXECUTED: "allow", FAILED: "block", BLOCKED: "block", EXECUTING: "sanitize", NOT_STARTED: "neutral" };

/** Conséquences concrètes de l'action, affichées avant toute décision. */
const CONSEQUENCE: Record<string, string> = {
  send_email: "Un email sera envoyé depuis le compte connecté au destinataire indiqué. Un envoi ne peut pas être annulé.",
  reply_email: "Une réponse sera envoyée dans le fil de discussion d'origine. Un envoi ne peut pas être annulé.",
  forward_email: "L'email (et ses pièces jointes) sera transféré au destinataire indiqué.",
  create_draft: "Un brouillon sera créé dans la boîte du compte connecté ; rien ne sera envoyé.",
  label_email: "Une étiquette sera appliquée à l'email.",
  archive_email: "L'email sera retiré de la boîte de réception (archivé, non supprimé).",
  upload_drive_file: "Un fichier sera créé dans le dossier Drive autorisé.",
  save_attachment_to_drive: "La pièce jointe sera enregistrée dans le dossier Drive autorisé.",
  upload_attachment_to_drive: "Le fichier original joint dans le Workspace (et non un résumé ni une copie texte) sera importé dans le dossier Drive autorisé, après revérification de sa taille et de son empreinte SHA-256.",
  share_drive_file: "Le document sera partagé avec la personne indiquée, qui pourra y accéder.",
  delete_file: "Le fichier sera supprimé.",
  create_calendar_event: "Un événement sera créé dans l'agenda ; les participants indiqués peuvent recevoir une invitation.",
  reply_all_email: "Une réponse sera envoyée dans le fil d'origine à l'expéditeur ET à tous les destinataires du message d'origine (copie calculée par AgentShield, pas par l'IA). Un envoi ne peut pas être annulé.",
  mark_email_read: "L'état lu / non lu du message sera modifié dans Gmail.",
  remove_email_label: "L'étiquette indiquée sera retirée du message (le message n'est pas supprimé).",
};

/**
 * Approval Center : actions sensibles (CONFIRM) suspendues jusqu'à une décision humaine. La décision est liée à l'empreinte
 * exacte des paramètres affichés (`parametersHash`) : le backend refuse (409) si l'action a changé. Un succès n'est annoncé
 * qu'après la confirmation RÉELLE de l'outil (executionStatus = EXECUTED renvoyé par le serveur).
 */
export default function ApprovalCenter() {
  const { user } = useAuth();
  const approver = can(user, "approvals:view");
  const [view, setView] = useState<"decide" | "mine">("decide");
  if (!approver) return <MyRequests />;
  // Un approbateur n'utilise pas l'agent : il n'a pas de « Mes demandes ».
  if (!can(user, "approvals:own")) return <DecisionQueue />;
  const switcher = (
    <Tabs label="Vue des demandes" value={view} onChange={setView} tabs={[{ id: "decide", label: "À traiter" }, { id: "mine", label: "Mes demandes" }]} />
  );
  return view === "mine" ? <MyRequests switcher={switcher} /> : <DecisionQueue switcher={switcher} />;
}

/** Demandes du compte connecté et leur statut (tous les rôles) : aucune décision d'approbation n'est proposée ici. */
function MyRequests({ switcher }: { switcher?: ReactNode }) {
  const [page, setPage] = useState(0);
  const [params] = useSearchParams();
  const [selectedId, setSelectedId] = useState<string | null>(() => (!switcher && /^[0-9a-f-]{36}$/i.test(params.get("id") ?? "") ? params.get("id") : null));
  const version = useApprovalsVersion();
  const dv = useDataVersion("approvals");
  const list = useAsync((s) => workspaceDocuments.myApprovals(page, PAGE_SIZE, s), [page, version, dv]);
  return (
    <div className="ds-page">
      <PageHeader eyebrow="Opérations de sécurité" title="Mes demandes d'approbation"
        lead="Chaque action sensible que vous demandez est suspendue jusqu'à la décision d'un autre compte habilité. Personne n'approuve sa propre demande." />
      {switcher}
      <Card flush label="Mes demandes d'approbation">
        <Async state={list.state} onRetry={list.reload} rows={6} isEmpty={(d) => d.items.length === 0}
          empty={<EmptyState icon={ShieldCheck} title="Aucune demande">Les actions sensibles que vous demandez à l'agent apparaîtront ici.</EmptyState>}>
          {(data) => (
            <>
              <TableWrap label="Mes demandes d'approbation">
                <table className="ds-table">
                  <caption className="sr-only">Mes demandes d'approbation</caption>
                  <thead><tr><th scope="col">Action demandée</th><th scope="col">Risque</th><th scope="col">Demandée</th><th scope="col">Statut</th><th scope="col">Décidée par</th><th scope="col"><span className="sr-only">Détails</span></th></tr></thead>
                  <tbody>
                    {data.items.map((a) => (
                      <tr key={a.id} className="clickable" aria-selected={selectedId === a.id} onClick={() => setSelectedId(a.id)}>
                        <td><span className="ds-row-title">{TOOL_ACTION_LABEL[a.toolName] ?? a.toolName}</span><div className="ds-row-sub truncate" style={{ maxWidth: 360 }}>{a.reason}</div></td>
                        <td><RiskBadge level={a.riskLevel} /></td>
                        <td title={formatDateTime(a.createdAt)}>{formatRelative(a.createdAt)}</td>
                        <td>{a.status === "PENDING" ? <Badge tone="sanitize" dot>{INDEPENDENT_PENDING}</Badge> : <StatusCell a={a} />}</td>
                        <td>{a.decidedBy ?? <span className="muted">—</span>}</td>
                        <td><Button size="sm" variant="ghost" onClick={(e) => { e.stopPropagation(); setSelectedId(a.id); }} aria-label={`Voir la demande ${a.id}`}>Détails</Button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
              <Pagination page={data.page} size={data.size} total={data.total} onGoto={setPage} label="demande(s)" />
            </>
          )}
        </Async>
      </Card>
      {selectedId && <ApprovalDetail key={selectedId} id={selectedId} mine canDecide={false} onClose={() => setSelectedId(null)} onDecided={() => approvalsStore.changed()} />}
    </div>
  );
}

function DecisionQueue({ switcher }: { switcher?: ReactNode }) {
  const { user } = useAuth();
  const canDecide = can(user, "approvals:decide");
  const [search, setSearch] = useState("");
  const [q, setQ] = useState("");
  const [tool, setTool] = useState("");
  const [execution, setExecution] = useState("");
  const [page, setPage] = useState(0);
  const [params] = useSearchParams();
  const [tab, setTab] = useState<TabId>(() => TABS.find((t) => t.id === params.get("status"))?.id ?? "PENDING"); // lien de la vue d'ensemble
  // Lien d'une notification (?id=<approbation>) : la demande concernée s'ouvre directement.
  const [selectedId, setSelectedId] = useState<string | null>(() => (/^[0-9a-f-]{36}$/i.test(params.get("id") ?? "") ? params.get("id") : null));

  useEffect(() => {
    const t = window.setTimeout(() => { setQ(search.trim()); setPage(0); }, 300);
    return () => window.clearTimeout(t);
  }, [search]);

  // Synchronisation avec la carte d'approbation du Workspace : toute décision, d'un côté ou de l'autre, recharge les deux vues.
  const version = useApprovalsVersion();
  const dv = useDataVersion("approvals");
  const stats = useAsync((s) => approvalsService.stats(s), [version, dv]);
  const list = useAsync(
    (s) => approvalsService.list({ status: tab === "ALL" ? "" : tab, page, size: PAGE_SIZE, search: q || undefined, tool: tool || undefined, execution: execution || undefined, scope: tab === "PENDING" ? "decidable" : undefined }, s),
    [tab, page, q, tool, execution, version, dv],
  );

  const st = stats.state.status === "ready" ? stats.state.data : null;
  const kv = (v: number | undefined) => (stats.state.status === "error" ? null : st ? v ?? 0 : undefined);
  const failures = st ? (st.byExecution.FAILED ?? 0) + (st.byExecution.BLOCKED ?? 0) : undefined;

  if (list.state.status === "error" && list.state.error instanceof ApiError && list.state.error.status === 403) {
    return (
      <div className="ds-page">
        <PageHeader eyebrow="Opérations de sécurité" title="Approval Center" />
        <ErrorState error={list.state.error} title="Accès réservé aux approbateurs : votre rôle ne permet pas de consulter les demandes de validation." />
      </div>
    );
  }

  return (
    <div className="ds-page">
      <PageHeader
        eyebrow="Opérations de sécurité"
        title="Approval Center"
        lead="Actions sensibles de l'agent suspendues dans l'attente d'une décision humaine. Rien n'est exécuté sans approbation, et l'approbation porte sur le contenu exact affiché."
      />
      {switcher}
      <div className="ds-grid kpis">
        <Kpi label="En attente" value={kv(st?.byStatus.PENDING)} icon={Hourglass} tone="sanitize" foot={<span>{st?.decidable != null ? `dont ${st.decidable} à traiter par vous` : "non expirées"}</span>} />
        <Kpi label="Approuvées" value={kv(st?.byStatus.APPROVED)} icon={ThumbsUp} tone="allow" />
        <Kpi label="Rejetées" value={kv(st?.byStatus.REJECTED)} icon={ThumbsDown} tone="block" />
        <Kpi label="Expirées" value={kv(st?.byStatus.EXPIRED)} icon={Clock} />
        <Kpi label="Exécutées" value={kv(st?.byExecution.EXECUTED)} icon={CheckCircle2} tone="allow" foot={<span>confirmées par l'outil</span>} />
        <Kpi label="Échecs d'exécution" value={stats.state.status === "error" ? null : failures} icon={XCircle} tone="block"
          foot={st && (st.byExecution.BLOCKED ?? 0) > 0 ? <span>dont {st.byExecution.BLOCKED} bloquée(s) par la politique</span> : <span>échec technique ou politique</span>} />
      </div>

      {!canDecide && <Notice>Consultation seule : votre rôle ne permet pas de décider des demandes.</Notice>}

      <Card flush label="Demandes de validation">
        <div style={{ padding: "4px 16px 0" }}>
          <Tabs label="Statut des demandes" value={tab} onChange={(t) => { setTab(t); setPage(0); setSelectedId(null); if (t !== "APPROVED") setExecution(""); }}
            tabs={TABS.map((t) => ({ ...t, count: st ? (t.id === "ALL" ? st.total : t.id === "PENDING" && st.decidable != null ? st.decidable : st.byStatus[t.id] ?? 0) : null }))} />
        </div>
        <div className="ds-toolbar" style={{ padding: "12px 16px" }}>
          <SearchField label="Rechercher une demande" placeholder="Outil, identifiant, demandeur, justification…" value={search} onChange={setSearch} />
          <SelectField label="Action" value={tool} onChange={(v) => { setTool(v); setPage(0); }} options={[["", "Toutes"], ...Object.entries(TOOL_ACTION_LABEL)] as [string, string][]} />
          {(tab === "APPROVED" || tab === "ALL") && (
            <SelectField label="Exécution" value={execution} onChange={(v) => { setExecution(v); setPage(0); }}
              options={[["", "Toutes"], ["EXECUTED", "Exécutée"], ["FAILED", "Échec"], ["BLOCKED", "Bloquée"], ["EXECUTING", "En cours"], ["NOT_STARTED", "Non exécutée"]]} />
          )}
        </div>
        <Async state={list.state} onRetry={list.reload} rows={6} isEmpty={(d) => d.items.length === 0}
          empty={<EmptyState icon={ShieldCheck} title={tab === "PENDING" ? "Aucune demande en attente" : "Aucune demande pour ces critères"}>
            Les actions sensibles demandées par l'agent apparaissent ici avant toute exécution.</EmptyState>}>
          {(data) => (
            <>
              <TableWrap label="Demandes d'approbation">
                <table className="ds-table">
                  <caption className="sr-only">Demandes de validation</caption>
                  <thead>
                    <tr>
                      <th scope="col">Action demandée</th>
                      <th scope="col">Demandeur</th>
                      <th scope="col">Application</th>
                      <th scope="col">Risque</th>
                      <th scope="col">Demandée</th>
                      <th scope="col">Statut</th>
                      <th scope="col"><span className="sr-only">Détails</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((a) => (
                      <tr key={a.id} className="clickable" aria-selected={selectedId === a.id} onClick={() => setSelectedId(a.id)}>
                        <td><span className="ds-row-title">{TOOL_ACTION_LABEL[a.toolName] ?? a.toolName}</span><div className="ds-row-sub truncate" style={{ maxWidth: 360 }}>{a.reason}</div></td>
                        {/* Demandeur réel (Workspace) ; une simulation d'évaluation n'en a pas : on l'indique plutôt que d'inventer. */}
                        <td>{a.requestedBy ?? <span className="muted">Simulation</span>}</td>
                        <td className="muted">{TOOL_APP[a.toolName] ?? "—"}</td>
                        <td><RiskBadge level={a.riskLevel} /></td>
                        <td title={formatDateTime(a.createdAt)}>{formatRelative(a.createdAt)}</td>
                        <td><StatusCell a={a} /></td>
                        <td>
                          <Button size="sm" variant="ghost" onClick={(e) => { e.stopPropagation(); setSelectedId(a.id); }} aria-label={`Voir la demande ${a.id}`}>Détails</Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
              <Pagination page={data.page} size={data.size} total={data.total} onGoto={setPage} label="demande(s)" />
            </>
          )}
        </Async>
      </Card>

      {selectedId && (
        <ApprovalDetail key={selectedId} id={selectedId} canDecide={canDecide} onClose={() => setSelectedId(null)} onDecided={() => approvalsStore.changed()} />
      )}
    </div>
  );
}

function StatusCell({ a }: { a: Approval }) {
  return (
    <span style={{ display: "inline-flex", gap: 6, flexWrap: "wrap" }}>
      <Badge tone={STATUS_TONE[a.status]} dot>{APPROVAL_STATUS_LABEL[a.status] ?? a.status}</Badge>
      {a.status === "APPROVED" && a.executionStatus && a.executionStatus !== "NOT_STARTED" && (
        <Badge tone={EXEC_TONE[a.executionStatus]}>{EXECUTION_STATUS_LABEL[a.executionStatus] ?? a.executionStatus}</Badge>
      )}
    </span>
  );
}

type Decision = "approve" | "reject";

/** Verdicts en clair : codes stables du backend, jamais un texte produit par le modèle. Un même verdict répété n'est affiché qu'une fois. */
function GuardDecisions({ items }: { items: GuardAlert[] }) {
  if (items.length === 0) return <p className="muted" style={{ margin: 0, fontSize: 13 }}>Aucune décision enregistrée pour cette demande.</p>;
  const rows = [...new Map(items.map((g) => [JSON.stringify(g), g])).values()];
  return (
    <ul style={{ margin: 0, padding: 0, listStyle: "none", display: "grid", gap: 6, fontSize: 13 }} aria-label="Décisions des Guards">
      {rows.map((g, i) => (
        <li key={i} style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <strong style={{ fontWeight: 560, minWidth: 64 }}>{GUARD_SHORT[g.module] ?? g.module}</strong>
          <DecisionBadge decision={g.decision} />
          <span className="muted">{[g.stage && (STAGE_LABEL[g.stage] ?? g.stage),
            // Type, gravité et motif n'ont de sens que pour une alerte : un verdict ALLOW garde la catégorie testée, pas une détection.
            ...(g.decision === "ALLOW" ? [] : [g.attackType && g.attackType !== "none" && (ATTACK_LABEL[g.attackType] ?? g.attackType),
              g.riskLevel && `gravité ${(SEVERITY_LABEL[g.riskLevel] ?? g.riskLevel).toLowerCase()}`, g.reasonCode])].filter(Boolean).join(" · ")}</span>
        </li>
      ))}
    </ul>
  );
}

function ApprovalDetail({ id, mine = false, canDecide, onClose, onDecided }: { id: string; mine?: boolean; canDecide: boolean; onClose: () => void; onDecided: () => void }) {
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
        if (exec === "EXECUTED") toast.success(`Demande approuvée : l'outil a confirmé l'exécution de « ${TOOL_ACTION_LABEL[approval.toolName] ?? approval.toolName} ».`);
        else if (exec === "FAILED") toast.error("Demande approuvée, mais l'exécution a échoué : rien n'a été confirmé par l'outil.");
        else if (exec === "BLOCKED") toast.error("Demande approuvée, mais l'action a été bloquée par la politique au moment de l'exécution.");
        else toast.info("Décision enregistrée. Le résultat de l'exécution s'affichera dès sa confirmation par l'outil.");
      } else {
        await approvalsService.reject(approval.id, approval.parametersHash, comm);
        toast.info("Demande rejetée : l'action ne sera pas exécutée.");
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
  return (
    <Drawer
      label="Détail de la demande"
      eyebrow={a ? `Demande ${shortId(a.id)}` : "Demande d'approbation"}
      title={a ? TOOL_ACTION_LABEL[a.toolName] ?? a.toolName : "Chargement…"}
      onClose={onClose}
      footer={a && a.status === "PENDING" && canDecide ? (
        <>
          <Button variant="danger" icon={Ban} onClick={() => { setError(null); setPending("reject"); }}>{a.ownRequest ? "Retirer ma demande" : "Rejeter"}</Button>
          {!gate.blocked && <Button variant="success" icon={ThumbsUp} onClick={() => { setError(null); setPending("approve"); }}>Approuver</Button>}
        </>
      ) : undefined}
    >
      <Async state={state} onRetry={reload} rows={8}>
        {(x) => {
          const p = (x.parameters ?? {}) as Record<string, unknown>;
          const to = p.to ?? p.attendees ?? p.email ?? null;
          const content = [p.subject && `Objet : ${String(p.subject)}`, p.body && String(p.body), p.content && String(p.content), p.summary && `Titre : ${String(p.summary)}`]
            .filter(Boolean).join("\n\n");
          return (
            <>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <StatusCell a={x} />
                <RiskBadge level={x.riskLevel} />
              </div>
              {gate.note && (mine ? <Notice>{INDEPENDENT_PENDING} : un autre compte habilité doit décider.</Notice> : <Notice>{gate.note}</Notice>)}
              {error && <div role="alert" className="ds-error"><TriangleAlert size={16} aria-hidden="true" /><div><strong>{error}</strong></div></div>}
              {x.initialRequest && (
                <Section title="Demande initiale de l'utilisateur"><p style={{ margin: 0, fontSize: 13, overflowWrap: "anywhere" }}>{x.initialRequest}</p></Section>
              )}
              <Section title="Action exacte">
                <DL items={[
                  ["Action", <span key="a">{TOOL_ACTION_LABEL[x.toolName] ?? x.toolName} <Code>{x.toolName}</Code></span>],
                  ["Application", TOOL_APP[x.toolName] ?? null],
                  ["Destinataire", to === null ? null : Array.isArray(to) ? to.join(", ") : String(to)],
                  ["Demandée par", x.requestedBy ?? "Simulation d'évaluation"],
                  ["Demandée le", formatDateTime(x.createdAt)],
                  ["Expire le", formatDateTime(x.expiresAt)],
                ]} />
              </Section>
              <Section title="Contenu (masqué par le serveur)">
                {content ? <pre className="ds-pre">{content}</pre> : <p className="muted" style={{ margin: 0, fontSize: 13 }}>Aucun contenu textuel.</p>}
              </Section>
              <Section title="Conséquences">
                <Notice tone="warn">{CONSEQUENCE[x.toolName] ?? "L'outil sera exécuté avec les paramètres exacts ci-dessous."}</Notice>
              </Section>
              {(x.guardDecisions ?? x.guardAlerts) && (
                <Section title="Risque et décisions des Guards">
                  <p style={{ margin: "0 0 8px", fontSize: 13, display: "flex", gap: 8, alignItems: "center" }}>Risque de l'action <RiskBadge level={x.riskLevel} /></p>
                  <GuardDecisions items={x.guardDecisions ?? x.guardAlerts ?? []} />
                </Section>
              )}
              <Section title="Justification de la mise en attente">
                <p style={{ margin: 0, fontSize: 13 }}>{x.reason}</p>
              </Section>
              <Section title="Paramètres et empreinte">
                <DL items={[
                  ...Object.entries(p).filter(([k]) => !["subject", "body", "content", "to", "attendees", "email"].includes(k)).map(([k, v]) => [PARAM_LABEL[k] ?? k, Array.isArray(v) ? v.map((x) => attachmentText(x) ?? JSON.stringify(x)).join(" ; ") : typeof v === "object" ? JSON.stringify(v) : String(v)] as [string, string]),
                  ["Empreinte des paramètres", <Code key="h" title="La décision porte sur cette empreinte exacte">{x.parametersHash}</Code>],
                ]} />
              </Section>
              {(x.decidedBy || (x.status === "APPROVED" && x.executionStatus)) && (
                <Section title="Décision et exécution">
                  <DL items={[
                    ["Décidée par", x.decidedBy ? `${x.decidedBy}${x.decidedAt ? ` le ${formatDateTime(x.decidedAt)}` : ""}` : null],
                    ["Motif de la décision", x.decisionReason ?? null],
                    ["Exécution", x.executionStatus ? `${EXECUTION_STATUS_LABEL[x.executionStatus] ?? x.executionStatus}${x.executedAt ? ` le ${formatDateTime(x.executedAt)}` : ""}` : null],
                    ["Détail", x.executionDetail ?? null],
                  ]} />
                </Section>
              )}
              {!mine && <Section title="Historique">
                <Async state={history.state} onRetry={history.reload} rows={3}>
                  {(h) => <Timeline items={h.map((e, i) => ({
                    key: `${e.timestamp}-${i}`, time: `${formatDateTime(e.timestamp)}${e.actor ? ` · ${e.actor}` : ""}`,
                    tone: e.outcome === "SUCCESS" ? "ok" : e.outcome === "FAILURE" || e.outcome === "DENIED" ? "bad" : undefined,
                    title: HISTORY_LABEL[e.action] ?? e.action,
                  }))} />}
                </Async>
              </Section>}

              {pending && (
                <Modal role="alertdialog" title={pending === "approve" ? "Confirmer l'approbation" : "Confirmer le rejet"} onClose={() => !busy && setPending(null)}
                  footer={<>
                    <Button onClick={() => setPending(null)} disabled={busy}>Annuler</Button>
                    <Button variant={pending === "approve" ? "success" : "danger"} busy={busy} onClick={() => void confirm(x)}>
                      {pending === "approve" ? "Confirmer l'approbation" : "Confirmer le refus"}
                    </Button>
                  </>}>
                  <p style={{ margin: 0 }}>
                    {pending === "approve"
                      ? `L'outil « ${x.toolName} » sera exécuté avec ces paramètres exacts (empreinte ${x.parametersHash.slice(0, 12)}…). ${CONSEQUENCE[x.toolName] ?? ""}`
                      : `L'outil « ${x.toolName} » ne sera pas exécuté.`}
                  </p>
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

const HISTORY_LABEL: Record<string, string> = {
  APPROVAL_REQUESTED: "Demande créée par l'agent",
  CREATED: "Demande créée par l'agent",
  APPROVAL_REVISED: "Brouillon modifié avant décision",
  APPROVAL_APPROVED: "Approuvée",
  APPROVAL_REJECTED: "Rejetée",
  APPROVAL_SELF_DENIED: "Auto-approbation refusée",
  APPROVAL_UNAUTHORIZED: "Décision refusée : compte non habilité",
  APPROVAL_REPLAY_DENIED: "Rejeu refusé : demande déjà traitée",
  APPROVAL_DECISION_DENIED: "Décision refusée : expirée ou paramètres changés",
  APPROVAL_EXPIRED: "Demande expirée",
  ACTION_EXECUTED: "Exécution confirmée par l'outil",
  ACTION_FAILED: "Échec de l'exécution",
  ACTION_BLOCKED: "Bloquée par la politique à l'exécution",
  DRAFT_SEND_REQUESTED: "Envoi du brouillon demandé",
  DRAFT_EDITED: "Brouillon modifié",
};
