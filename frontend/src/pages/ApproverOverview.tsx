import { Ban, Clock, Hourglass, RefreshCw, ShieldCheck, ThumbsUp } from "lucide-react";
import { Link } from "react-router-dom";
import { APPROVAL_STATUS_LABEL, TOOL_ACTION_LABEL, useApprovalsVersion } from "../approvals/approvalsStore";
import { Async, Badge, Button, Card, EmptyState, Kpi, PageHeader, RiskBadge } from "../components/ds";
import { formatDateTime, formatRelative } from "../format";
import { useAsync } from "../hooks";
import { useDataVersion } from "../lib/dataVersion";
import { approvalsService } from "../services/approvals.service";
import type { Approval } from "../types";

const TONE: Record<string, "sanitize" | "allow" | "block" | "neutral"> = { PENDING: "sanitize", APPROVED: "allow", REJECTED: "block" };

/** Vue d'ensemble de l'approbateur : uniquement les demandes d'approbation (compteurs et listes réels, mêmes routes que l'Approval Center). */
export function ApproverOverview() {
  const version = useApprovalsVersion();
  const dv = useDataVersion("approvals");
  const stats = useAsync((s) => approvalsService.stats(s), [version, dv]);
  const todo = useAsync((s) => approvalsService.list({ status: "PENDING", page: 0, size: 5, scope: "decidable" }, s), [version, dv]);
  const recent = useAsync((s) => approvalsService.list({ status: "", page: 0, size: 6 }, s), [version, dv]);
  const st = stats.state.status === "ready" ? stats.state.data : null;
  const count = (k: string) => (stats.state.status === "error" ? null : st ? st.byStatus[k] ?? 0 : undefined);
  return (
    <div className="ds-page">
      <PageHeader eyebrow="Espace de travail" title="Vue d'ensemble" lead="Les demandes d'approbation : ce qui attend votre décision et ce qui a déjà été traité."
        actions={<>
          <Button icon={RefreshCw} onClick={() => { stats.reload(); todo.reload(); recent.reload(); }}>Actualiser</Button>
          <Link className="ds-btn primary" to="/approvals">Ouvrir l'Approval Center</Link>
        </>} />
      <div className="ds-grid kpis" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))" }}>
        <Kpi label="En attente" value={count("PENDING")} icon={Hourglass} tone="sanitize" to="/approvals?status=PENDING" foot={st?.decidable != null ? <span>dont {st.decidable} à traiter par vous</span> : undefined} />
        <Kpi label="Approuvées" value={count("APPROVED")} icon={ThumbsUp} tone="allow" to="/approvals?status=APPROVED" />
        <Kpi label="Refusées" value={count("REJECTED")} icon={Ban} tone="block" to="/approvals?status=REJECTED" />
        <Kpi label="Expirées" value={count("EXPIRED")} icon={Clock} to="/approvals?status=EXPIRED" />
      </div>
      <div className="ds-grid cols-12">
        <Card className="span-6" flush title="À traiter" subtitle="Demandes en attente de votre décision">
          <Async state={todo.state} onRetry={todo.reload} rows={4} isEmpty={(d) => d.items.length === 0}
            empty={<div style={{ padding: 18 }}><EmptyState icon={ShieldCheck} title="Aucune demande en attente">Les actions sensibles à examiner apparaîtront ici.</EmptyState></div>}>
            {(d) => <RequestList label="Demandes à traiter" items={d.items} />}
          </Async>
        </Card>
        <Card className="span-6" flush title="Demandes récentes" subtitle="Dernières demandes, tous statuts">
          <Async state={recent.state} onRetry={recent.reload} rows={4} isEmpty={(d) => d.items.length === 0} empty={<div style={{ padding: 18 }}><EmptyState title="Aucune demande" /></div>}>
            {(d) => <RequestList label="Demandes récentes" items={d.items} withStatus />}
          </Async>
        </Card>
      </div>
    </div>
  );
}

function RequestList({ label, items, withStatus = false }: { label: string; items: Approval[]; withStatus?: boolean }) {
  return (
    <ul className="ds-list" aria-label={label}>
      {items.map((a) => (
        <li key={a.id}>
          <span style={{ flex: 1, minWidth: 0 }}>
            <Link to={`/approvals?id=${encodeURIComponent(a.id)}`} style={{ fontWeight: 560, color: "inherit" }}>{TOOL_ACTION_LABEL[a.toolName] ?? a.toolName}</Link>
            <span style={{ display: "block", fontSize: 12, color: "var(--ds-ink-2)" }}>
              {a.requestedBy ? `Demandée par ${a.requestedBy}` : "Simulation"} · <time dateTime={a.createdAt} title={formatDateTime(a.createdAt)}>{formatRelative(a.createdAt)}</time>
            </span>
          </span>
          {withStatus ? <Badge tone={TONE[a.status] ?? "neutral"} dot>{APPROVAL_STATUS_LABEL[a.status] ?? a.status}</Badge> : <RiskBadge level={a.riskLevel} />}
        </li>
      ))}
    </ul>
  );
}
