import { CalendarRange, CheckCircle2, Clock, Hourglass, ListFilter, RotateCcw, ShieldCheck, ThumbsDown, ThumbsUp, XCircle } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { actionSubject, actionTarget } from "../approvals/actionView";
import { INDEPENDENT_PENDING, TOOL_ACTION_LABEL, TOOL_APP, approvalsStore, useApprovalsVersion } from "../approvals/approvalsStore";
import { useAuth } from "../auth/AuthContext";
import { DecisionPanel } from "../components/approvals/DecisionPanel";
import { StatusCell } from "../components/approvals/StatusCell";
import { STATUS_TABS } from "../components/approvals/meta";
import {
  Async, Badge, Button, Card, EmptyState, ErrorState, Kpi, Notice, PageHeader, Pagination, RiskBadge, SearchField, SelectField, TableWrap, Tabs,
} from "../components/ds";
import { AppIcon, Person, TimeLeft } from "../components/ds/identity";
import { SEVERITY_LABEL, formatDateTime, formatRelative } from "../format";
import { useAsync } from "../hooks";
import { useDataVersion } from "../lib/dataVersion";
import { can } from "../permissions";
import { approvalsService } from "../services/approvals.service";
import { ApiError } from "../services/http";
import { workspaceDocuments } from "../services/workspaceDocuments.service";
import type { Approval, ApprovalPage, ApprovalStatus } from "../types";

const PAGE_SIZE = 20;
type TabId = ApprovalStatus | "ALL";
const DECIDED: TabId[] = ["APPROVED", "REJECTED"];

/** Action et objet concret (objet de l'e-mail, document, réunion) : de quoi reconnaître la demande sans répéter la justification. */
function ActionCell({ a }: { a: Approval }) {
  const subject = actionSubject(a.parameters);
  const target = actionTarget(a.parameters);
  return (
    <span className="ac-action">
      <AppIcon app={TOOL_APP[a.toolName]} />
      <span>
        <span className="ds-row-title">{TOOL_ACTION_LABEL[a.toolName] ?? a.toolName}</span>
        <small title={[subject, target].filter(Boolean).join(" · ")}>{[subject, target].filter(Boolean).join(" · ") || TOOL_APP[a.toolName] || a.toolName}</small>
      </span>
    </span>
  );
}

/* ------------------------------------------------------------------------------------------------ filtres */
interface Filters { app: string; risk: string; since: string }
const NO_FILTER: Filters = { app: "", risk: "", since: "" };
const SINCE_MS: Record<string, number> = { "24h": 86_400_000, "7d": 7 * 86_400_000, "30d": 30 * 86_400_000 };
const MAX_PAGES = 5;

type Query = Parameters<typeof approvalsService.list>[0];
type Result = ApprovalPage & { scanned?: number; scannedOf?: number };

/**
 * Le serveur filtre par statut, action, exécution et texte. Application, risque et date sont appliqués ici, sur TOUTES les pages de
 * la recherche (et non sur la seule page affichée), dans la limite de 500 demandes ; au-delà, l'écran le signale.
 */
async function searchApprovals(q: Query, f: Filters, signal: AbortSignal): Promise<Result> {
  if (!f.app && !f.risk && !f.since) return approvalsService.list(q, signal);
  const all: Approval[] = [];
  let total = 0;
  for (let page = 0; page < MAX_PAGES; page++) {
    const part = await approvalsService.list({ ...q, page, size: 100 }, signal);
    all.push(...part.items);
    total = part.total;
    if (all.length >= total || part.items.length === 0) break;
  }
  const from = f.since ? Date.now() - SINCE_MS[f.since] : 0;
  const items = all.filter((a) => (!f.app || (TOOL_APP[a.toolName] ?? "Autre") === f.app) && (!f.risk || a.riskLevel === f.risk) && (!from || Date.parse(a.createdAt) >= from));
  return { items: items.slice(q.page * q.size, (q.page + 1) * q.size), page: q.page, size: q.size, total: items.length, scanned: all.length, scannedOf: total };
}

/**
 * Centre d'approbation : actions sensibles (CONFIRM) suspendues jusqu'à une décision humaine. La décision est liée à l'empreinte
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
      <PageHeader title="Mes demandes d'approbation"
        lead="Chaque action sensible que vous demandez est suspendue jusqu'à la décision d'un autre compte habilité. Personne n'approuve sa propre demande." />
      {switcher}
      <Card flush label="Mes demandes d'approbation">
        <Async state={list.state} onRetry={list.reload} rows={6} isEmpty={(d) => d.items.length === 0}
          empty={<EmptyState icon={ShieldCheck} title="Aucune demande">Les actions sensibles que vous demandez à l'agent apparaîtront ici.</EmptyState>}>
          {(data) => (
            <>
              <TableWrap label="Mes demandes d'approbation">
                <table className="ds-table ac-mine">
                  <caption className="sr-only">Mes demandes d'approbation</caption>
                  <thead><tr><th scope="col">Action demandée</th><th scope="col">Risque</th><th scope="col">Demandée</th><th scope="col">Statut</th><th scope="col">Décidée par</th><th scope="col"><span className="sr-only">Détails</span></th></tr></thead>
                  <tbody>
                    {data.items.map((a) => (
                      <tr key={a.id} className="clickable" aria-selected={selectedId === a.id} onClick={() => setSelectedId(a.id)}>
                        <td><ActionCell a={a} /></td>
                        <td><RiskBadge level={a.riskLevel} /></td>
                        <td title={formatDateTime(a.createdAt)}>{formatRelative(a.createdAt)}{a.status === "PENDING" && <TimeLeft expiresAt={a.expiresAt} />}</td>
                        <td>{a.status === "PENDING" ? <Badge tone="sanitize" dot>{INDEPENDENT_PENDING}</Badge> : <StatusCell a={a} />}</td>
                        <td>{a.decidedBy ? <Person name={a.decidedBy} /> : <span className="muted">—</span>}</td>
                        <td><Button size="sm" onClick={(e) => { e.stopPropagation(); setSelectedId(a.id); }} aria-label={`Voir la demande ${a.id}`}>Détails</Button></td>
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
      {selectedId && <DecisionPanel key={selectedId} id={selectedId} mine canDecide={false} onClose={() => setSelectedId(null)} onDecided={() => approvalsStore.changed()} />}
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
  const [filters, setFilters] = useState<Filters>(NO_FILTER);
  const [page, setPage] = useState(0);
  const [params] = useSearchParams();
  const [tab, setTab] = useState<TabId>(() => STATUS_TABS.find((t) => t.id === params.get("status"))?.id ?? "PENDING"); // lien de la vue d'ensemble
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
    (s) => searchApprovals({ status: tab === "ALL" ? "" : tab, page, size: PAGE_SIZE, search: q || undefined, tool: tool || undefined, execution: execution || undefined, scope: tab === "PENDING" ? "decidable" : undefined }, filters, s),
    [tab, page, q, tool, execution, filters, version, dv],
  );

  const st = stats.state.status === "ready" ? stats.state.data : null;
  const kv = (v: number | undefined) => (stats.state.status === "error" ? null : st ? v ?? 0 : undefined);
  const filtered = !!(q || tool || execution || filters.app || filters.risk || filters.since);
  const setFilter = (k: keyof Filters) => (v: string) => { setFilters((f) => ({ ...f, [k]: v })); setPage(0); };
  const reset = () => { setSearch(""); setQ(""); setTool(""); setExecution(""); setFilters(NO_FILTER); setPage(0); };
  const failures = st ? (st.byExecution.FAILED ?? 0) + (st.byExecution.BLOCKED ?? 0) : undefined;

  if (list.state.status === "error" && list.state.error instanceof ApiError && list.state.error.status === 403) {
    return (
      <div className="ds-page">
        <PageHeader title="Centre d'approbation" />
        <ErrorState error={list.state.error} title="Accès réservé aux approbateurs : votre rôle ne permet pas de consulter les demandes de validation." />
      </div>
    );
  }

  return (
    <div className="ds-page">
      <PageHeader
        title="Centre d'approbation"
        lead="Examinez les actions sensibles suspendues par les Guards. Rien n'est exécuté sans votre décision."
      />
      {switcher}
      <div className="ds-grid kpis ac-stats">
        <Kpi compact label="En attente" value={kv(st?.byStatus.PENDING)} icon={Hourglass} tone="sanitize" foot={st?.decidable != null ? <span>dont {st.decidable} à traiter par vous</span> : undefined} />
        <Kpi compact label="Approuvées" value={kv(st?.byStatus.APPROVED)} icon={ThumbsUp} tone="allow" />
        <Kpi compact label="Refusées" value={kv(st?.byStatus.REJECTED)} icon={ThumbsDown} tone="block" />
        <Kpi compact label="Expirées" value={kv(st?.byStatus.EXPIRED)} icon={Clock} tone="neutral" />
        <Kpi compact label="Exécutées" value={kv(st?.byExecution.EXECUTED)} icon={CheckCircle2} tone="allow" foot={<span>confirmées par l'outil</span>} />
        <Kpi compact label="Échecs d'exécution" value={stats.state.status === "error" ? null : failures} icon={XCircle} tone="block"
          foot={st && (st.byExecution.BLOCKED ?? 0) > 0 ? <span>dont {st.byExecution.BLOCKED} par la politique</span> : <span>après approbation</span>} />
      </div>

      {!canDecide && <Notice>Consultation seule : votre rôle ne permet pas de décider des demandes.</Notice>}

      <Card flush label="Demandes de validation" className={tab === "PENDING" && canDecide ? "ac-queue focus" : "ac-queue"}>
        <div className="ac-tabs">
          <Tabs label="Statut des demandes" value={tab} onChange={(t) => { setTab(t); setPage(0); setSelectedId(null); if (t !== "APPROVED") setExecution(""); }}
            tabs={STATUS_TABS.map((t) => ({ ...t, count: st ? (t.id === "ALL" ? st.total : t.id === "PENDING" && st.decidable != null ? st.decidable : st.byStatus[t.id] ?? 0) : null }))} />
        </div>
        <div className="ds-toolbar ac-filters">
          <SearchField label="Rechercher une demande" placeholder="Demandeur, outil, identifiant…" value={search} onChange={setSearch} />
          <SelectField label="Application" value={filters.app} onChange={setFilter("app")} options={[["", "Toutes"], ["Gmail", "Gmail"], ["Drive", "Google Drive"], ["Agenda", "Google Calendar"], ["Fichiers", "Fichiers"], ["Autre", "Autre"]]} />
          <SelectField label="Risque" value={filters.risk} onChange={setFilter("risk")} options={[["", "Tous"], ...["high", "medium", "low"].map((r) => [r, SEVERITY_LABEL[r]] as [string, string])]} />
          <SelectField label="Date" value={filters.since} onChange={setFilter("since")} options={[["", "Toutes"], ["24h", "Dernières 24 h"], ["7d", "7 derniers jours"], ["30d", "30 derniers jours"]]} />
          <SelectField label="Action" value={tool} onChange={(v) => { setTool(v); setPage(0); }} options={[["", "Toutes"], ...Object.entries(TOOL_ACTION_LABEL)] as [string, string][]} />
          {(tab === "APPROVED" || tab === "ALL") && (
            <SelectField label="Exécution" value={execution} onChange={(v) => { setExecution(v); setPage(0); }}
              options={[["", "Toutes"], ["EXECUTED", "Exécutée"], ["FAILED", "Échec"], ["BLOCKED", "Bloquée"], ["EXECUTING", "En cours"], ["NOT_STARTED", "Non exécutée"]]} />
          )}
          {filtered && <Button variant="ghost" icon={RotateCcw} onClick={reset}>Réinitialiser</Button>}
        </div>
        <Async state={list.state} onRetry={list.reload} rows={6} isEmpty={(d) => d.items.length === 0}
          empty={filtered ? <EmptyState icon={ListFilter} title="Aucune demande pour ces critères" action={<Button size="sm" icon={RotateCcw} onClick={reset}>Réinitialiser les filtres</Button>}>Modifiez la recherche ou les filtres.</EmptyState>
            : <EmptyState icon={ShieldCheck} title={tab === "PENDING" ? "Aucune demande en attente" : "Aucune demande pour ces critères"}>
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
                      <th scope="col">Risque</th>
                      <th scope="col">Demandée</th>
                      <th scope="col">{DECIDED.includes(tab) ? "Décision et exécution" : "Statut"}</th>
                      <th scope="col"><span className="sr-only">Examiner</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((a) => (
                      <tr key={a.id} className="clickable" aria-selected={selectedId === a.id} onClick={() => setSelectedId(a.id)}>
                        <td><ActionCell a={a} /></td>
                        {/* Demandeur réel (Workspace) ; une simulation d'évaluation n'en a pas : on l'indique plutôt que d'inventer. */}
                        <td>{a.requestedBy ? <Person name={a.requestedBy} /> : <span className="muted">Simulation</span>}</td>
                        <td><RiskBadge level={a.riskLevel} /></td>
                        <td title={formatDateTime(a.createdAt)}>{formatRelative(a.createdAt)}{a.status === "PENDING" && <TimeLeft expiresAt={a.expiresAt} />}</td>
                        <td><StatusCell a={a} /></td>
                        <td className="ac-go">
                          <Button size="sm" variant={a.status === "PENDING" && canDecide ? "soft" : undefined} onClick={(e) => { e.stopPropagation(); setSelectedId(a.id); }} aria-label={`Voir la demande ${a.id}`}>
                            {a.status === "PENDING" && canDecide ? "Examiner" : "Détails"}
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
              {data.scannedOf != null && data.scanned != null && data.scannedOf > data.scanned && (
                <p className="ac-partial" role="note"><CalendarRange size={14} aria-hidden="true" />Filtres appliqués aux {data.scanned} demandes les plus récentes sur {data.scannedOf}. Précisez la recherche pour aller plus loin.</p>
              )}
              <Pagination page={data.page} size={data.size} total={data.total} onGoto={setPage} label="demande(s)" />
            </>
          )}
        </Async>
      </Card>

      {selectedId && (
        <DecisionPanel key={selectedId} id={selectedId} canDecide={canDecide} onClose={() => setSelectedId(null)} onDecided={() => approvalsStore.changed()} />
      )}
    </div>
  );
}
