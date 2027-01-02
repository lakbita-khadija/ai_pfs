import { ArrowRight, Ban, Clock, ClipboardCheck, Hourglass, RefreshCw, ShieldCheck, ThumbsUp } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { actionSubject } from "../approvals/actionView";
import { TOOL_ACTION_LABEL, TOOL_APP, useApprovalsVersion } from "../approvals/approvalsStore";
import { actionMeta, actorName } from "../audit/actions";
import { Async, Button, Card, EmptyState, ErrorState, Kpi, PageHeader, RiskBadge, Skeleton } from "../components/ds";
import { BarList, DailyBars, Donut } from "../components/ds/charts";
import { AppIcon, Person, TimeLeft, timeLeft, useNow } from "../components/ds/identity";
import { SEVERITY_LABEL, formatDateTime, formatRelative, formatTime } from "../format";
import { useAsync } from "../hooks";
import { useDataVersion } from "../lib/dataVersion";
import { auditLogService } from "../services/api";
import { approvalsService } from "../services/approvals.service";
import type { Approval, AuditLogEntry } from "../types";

const SAMPLE = 100;
const DAYS = 7;
const RISK_RANK: Record<string, number> = { high: 0, medium: 1, low: 2 };
const localDay = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;

/** Demandes reçues par jour (date de création réelle), jours sans demande compris. */
function perDay(items: Approval[], now: number): { day: string; value: number }[] {
  const days = Array.from({ length: DAYS }, (_, i) => { const d = new Date(now); d.setDate(d.getDate() - (DAYS - 1 - i)); return localDay(d); });
  const count = new Map<string, number>();
  items.forEach((a) => { const k = localDay(new Date(a.createdAt)); count.set(k, (count.get(k) ?? 0) + 1); });
  return days.map((day) => ({ day, value: count.get(day) ?? 0 }));
}

/** Vue d'ensemble de l'approbateur : uniquement les demandes d'approbation, à partir des mêmes routes que le Centre d'approbation. */
export function ApproverOverview() {
  const version = useApprovalsVersion();
  const dv = useDataVersion("approvals");
  const now = useNow();
  const [refreshed, setRefreshed] = useState(() => new Date().toISOString());
  const stats = useAsync((s) => approvalsService.stats(s).then((d) => { setRefreshed(new Date().toISOString()); return d; }), [version, dv]);
  const todo = useAsync((s) => approvalsService.list({ status: "PENDING", page: 0, size: 50, scope: "decidable" }, s), [version, dv]);
  const latest = useAsync((s) => approvalsService.list({ status: "", page: 0, size: SAMPLE }, s), [version, dv]);
  const activity = useAsync((s) => auditLogService.list({ search: "", actor: "", action: "", outcome: "", decision: "", from: "", to: "", page: 0, size: 6 }, s), [version, dv]);

  const st = stats.state.status === "ready" ? stats.state.data : null;
  const count = (k: string) => (stats.state.status === "error" ? null : st ? st.byStatus[k] ?? 0 : undefined);
  const decidable = todo.state.status === "ready" ? todo.state.data.total : null;
  // Priorité : échéance la plus proche d'abord ; à échéance égale, risque le plus élevé.
  const priority = todo.state.status === "ready"
    ? [...todo.state.data.items].sort((a, b) => Date.parse(a.expiresAt) - Date.parse(b.expiresAt) || (RISK_RANK[a.riskLevel] ?? 3) - (RISK_RANK[b.riskLevel] ?? 3)) : [];
  const nearest = priority[0] && decidable != null && decidable <= priority.length ? timeLeft(priority[0].expiresAt, now) : null;
  const lead = decidable == null ? "Demandes d'approbation de l'agent."
    : decidable === 0 ? "Aucune demande n'attend votre décision pour le moment."
      : `${decidable} demande${decidable > 1 ? "s attendent" : " attend"} votre décision.${nearest && nearest.level !== "over" ? ` La plus proche échéance est dans ${nearest.text}.` : ""}`;
  const items = latest.state.status === "ready" ? latest.state.data.items : null;
  const partial = latest.state.status === "ready" && latest.state.data.total > items!.length ? ` · ${items!.length} demandes les plus récentes` : "";
  // Une période tronquée donnerait de faux zéros : le graphique n'est affiché que si l'échantillon couvre toute la période.
  const covers = !items || !partial || Date.parse(items[items.length - 1].createdAt) < now - DAYS * 86_400_000;
  const risk = (r: string) => (items ?? []).filter((a) => a.riskLevel === r).length;

  return (
    <div className="ds-page">
      <PageHeader title="Vue d'ensemble" lead={lead}
        meta={<span><RefreshCw size={13} aria-hidden="true" />Dernière actualisation à {formatTime(refreshed)}</span>}
        actions={<>
          <Button icon={RefreshCw} onClick={() => { stats.reload(); todo.reload(); latest.reload(); activity.reload(); }}>Actualiser</Button>
          <Link className="ds-btn primary" to="/approvals"><ClipboardCheck size={15} aria-hidden="true" />Examiner les demandes</Link>
        </>} />

      <div className="ds-grid kpis-4">
        <Kpi label="En attente" value={count("PENDING")} icon={Hourglass} tone="sanitize" to="/approvals?status=PENDING" foot={st?.decidable != null ? <span>dont {st.decidable} à traiter par vous</span> : <span>décision attendue</span>} />
        <Kpi label="Approuvées" value={count("APPROVED")} icon={ThumbsUp} tone="allow" to="/approvals?status=APPROVED"
          foot={st ? <span>{st.byExecution.EXECUTED ?? 0} exécutée{(st.byExecution.EXECUTED ?? 0) > 1 ? "s" : ""}, confirmée{(st.byExecution.EXECUTED ?? 0) > 1 ? "s" : ""} par l'outil</span> : undefined} />
        <Kpi label="Refusées" value={count("REJECTED")} icon={Ban} tone="block" to="/approvals?status=REJECTED" foot={<span>actions non exécutées</span>} />
        <Kpi label="Expirées" value={count("EXPIRED")} icon={Clock} tone="neutral" to="/approvals?status=EXPIRED" foot={<span>sans décision dans le délai</span>} />
      </div>

      <div className="ds-grid ov-main">
        <Card flush title="À traiter en priorité" subtitle="Échéance la plus proche d'abord" className="ac-queue focus"
          actions={decidable ? <Link className="ov-link" to="/approvals?status=PENDING">Tout afficher<ArrowRight size={14} aria-hidden="true" /></Link> : undefined}>
          <Async state={todo.state} onRetry={todo.reload} rows={4} isEmpty={(d) => d.items.length === 0}
            empty={<EmptyState icon={ShieldCheck} title="Aucune demande en attente">Les actions sensibles à examiner apparaîtront ici.</EmptyState>}>
            {() => (
              <ul className="ov-requests" aria-label="Demandes à traiter">
                {priority.slice(0, 5).map((a) => (
                  <li key={a.id}>
                    <AppIcon app={TOOL_APP[a.toolName]} size={40} />
                    <span className="ov-req-main">
                      <strong>{TOOL_ACTION_LABEL[a.toolName] ?? a.toolName}</strong>
                      <small>{actionSubject(a.parameters) ?? TOOL_APP[a.toolName] ?? a.toolName}</small>
                    </span>
                    <span className="ov-req-who">{a.requestedBy ? <Person name={a.requestedBy} size={26} /> : <span className="muted">Simulation</span>}</span>
                    <span className="ov-req-risk"><RiskBadge level={a.riskLevel} /><TimeLeft expiresAt={a.expiresAt} /></span>
                    <Link className="ds-btn soft sm" to={`/approvals?id=${encodeURIComponent(a.id)}`} aria-label={`Examiner : ${TOOL_ACTION_LABEL[a.toolName] ?? a.toolName}${actionSubject(a.parameters) ? `, ${actionSubject(a.parameters)}` : ""}`}>Examiner</Link>
                  </li>
                ))}
              </ul>
            )}
          </Async>
        </Card>
        <Card title="Activité récente" subtitle="Demandes, décisions et exécutions" actions={<Link className="ov-link" to="/audit">Journal<ArrowRight size={14} aria-hidden="true" /></Link>}>
          <Async state={activity.state} onRetry={activity.reload} rows={5} isEmpty={(d) => d.items.length === 0} empty={<EmptyState title="Aucune activité" />}>
            {(d) => <ActivityList items={d.items} />}
          </Async>
        </Card>
      </div>

      <div className="ds-grid ov-charts">
        <Card title="Répartition des décisions" subtitle="Toutes les demandes reçues">
          {stats.state.status === "error" ? <ErrorState error={stats.state.error} onRetry={stats.reload} /> : !st ? <Skeleton height={150} /> : st.total === 0 ? <EmptyState title="Aucune demande" /> : (
            <Donut label="Demandes par statut" centerLabel="demandes" rows={[
              { key: "APPROVED", label: "Approuvées", value: st.byStatus.APPROVED ?? 0, color: "var(--ds-allow-solid)" },
              { key: "PENDING", label: "En attente", value: st.byStatus.PENDING ?? 0, color: "var(--ds-sanitize-solid)" },
              { key: "REJECTED", label: "Refusées", value: st.byStatus.REJECTED ?? 0, color: "var(--ds-block-solid)" },
              { key: "EXPIRED", label: "Expirées", value: st.byStatus.EXPIRED ?? 0, color: "var(--ds-neutral-solid)" },
              ...((st.byStatus.CANCELLED ?? 0) > 0 ? [{ key: "CANCELLED", label: "Annulées", value: st.byStatus.CANCELLED, color: "var(--ds-brand-2)" }] : []),
            ]} />
          )}
        </Card>
        <Card title="Demandes reçues" subtitle={`${DAYS} derniers jours`}>
          <Async state={latest.state} onRetry={latest.reload} rows={5}>
            {(d) => covers ? <DailyBars unit="Demandes" data={perDay(d.items, now)} /> : <EmptyState title="Volume trop important">Le détail par jour n'est pas calculé au-delà de {SAMPLE} demandes sur la période.</EmptyState>}
          </Async>
        </Card>
        <Card title="Niveau de risque" subtitle={`Demandes par gravité${partial}`}>
          <Async state={latest.state} onRetry={latest.reload} rows={3} isEmpty={(d) => d.items.length === 0} empty={<EmptyState title="Aucune demande" />}>
            {() => <BarList rows={[["high", "var(--ds-block-solid)"], ["medium", "var(--ds-sanitize-solid)"], ["low", "var(--ds-allow-solid)"]].map(([k, color]) => ({ key: k, label: SEVERITY_LABEL[k], value: risk(k), color }))} />}
          </Async>
        </Card>
      </div>
    </div>
  );
}

function ActivityList({ items }: { items: AuditLogEntry[] }) {
  return (
    <ol className="ov-activity" aria-label="Activité récente">
      {items.map((e) => {
        const m = actionMeta(e.action);
        const Icon = m.icon;
        const tool = typeof e.details?.tool === "string" ? e.details.tool : null;
        return (
          <li key={e.id}>
            <span className={`ev-icon ${m.tone}`} aria-hidden="true"><Icon size={14} /></span>
            <span><strong>{m.label}</strong><small>{[tool && (TOOL_ACTION_LABEL[tool] ?? tool), actorName(e.actor)].filter(Boolean).join(" · ")}</small></span>
            <time dateTime={e.timestamp} title={formatDateTime(e.timestamp)}>{formatRelative(e.timestamp)}</time>
          </li>
        );
      })}
    </ol>
  );
}
