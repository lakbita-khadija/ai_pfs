import {
  Activity, CalendarDays, CheckCircle2, ClipboardCheck, Eraser, FolderOpen, Mail, MailWarning, RefreshCw, ShieldCheck, ShieldX, type LucideIcon,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { Async, Badge, Button, Card, DecisionBadge, EmptyState, ErrorState, Kpi, LoadingBlock, PageHeader, Segmented } from "../components/ds";
import { BarList, DECISION_COLOR, DecisionDonut, GuardStack, TimelineChart } from "../components/ds/charts";
import { ATTACK_LABEL, ATTACK_LABEL_EN, GUARD_LABEL, GUARD_SHORT, formatDateTime, formatRelative, shortId, formatCount } from "../format";
import { useAsync } from "../hooks";
import { useDataVersion } from "../lib/dataVersion";
import { can } from "../permissions";
import { ApproverOverview } from "./ApproverOverview";
import { browserTimeZone, servicesService, summaryService } from "../services/api";
import type { DashboardSummary, Integration, Range } from "../types";

const RANGES: [Range, string][] = [["24h", "24 h"], ["7d", "7 jours"], ["30d", "30 jours"], ["custom", "Personnalisée"]];
const CATEGORIES = ["direct_injection", "indirect_injection", "data_leak", "tool_abuse", "phishing"] as const;
const CATEGORY_COLOR: Record<string, string> = { direct_injection: "#7951C5", indirect_injection: "#9675D4", data_leak: "#DC2626", tool_abuse: "#D97706", phishing: "#2563EB" };

const DEFINITION_LABEL: Record<string, string> = {
  analyzedRequests: "Requêtes analysées", threats: "Menaces détectées", blocked: "Menaces bloquées", sanitized: "Contenus nettoyés",
  allowed: "Requêtes autorisées", suspiciousEmails: "Emails suspects", pendingApprovals: "Approbations en attente",
};

/** <input type="datetime-local"> → ISO-8601 (fuseau du navigateur). */
const localToIso = (v: string) => (v ? new Date(v).toISOString() : "");
const isoToLocal = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);

/**
 * Vue d'ensemble : chiffres agrégés côté serveur (GET /api/dashboard/summary) pour la période choisie.
 * Une requête = un message ou une action analysés (identifiant de corrélation), décision finale = la plus sévère des Guards.
 * Les simulations sont exclues par défaut. La comparaison affiche le volume précédent lorsqu’il est disponible.
 */
export default function Overview() {
  const { user } = useAuth();
  // Sans accès aux événements de sécurité (approbateur) : vue centrée sur ses demandes, sans aucun appel aux données de surveillance.
  return can(user, "events:view") || !can(user, "approvals:view") ? <SecurityOverview /> : <ApproverOverview />;
}

function SecurityOverview() {
  const { user } = useAuth();
  const [range, setRange] = useState<Range>("24h");
  const [custom, setCustom] = useState(() => ({ from: isoToLocal(new Date(Date.now() - 3 * 86400000)), to: isoToLocal(new Date()) }));
  const [applied, setApplied] = useState(custom);
  const [includeSimulations, setIncludeSimulations] = useState(false);
  const version = useDataVersion("events", "approvals", "incidents");
  const customInvalid = range === "custom" && (!applied.from || !applied.to || new Date(applied.from) >= new Date(applied.to));

  const summary = useAsync(
    (s) => (customInvalid ? Promise.reject(new Error("période invalide")) : summaryService.get({ range, from: localToIso(applied.from), to: localToIso(applied.to), includeSimulations }, s)),
    [range, applied, includeSimulations, version],
  );
  const services = useAsync((s) => servicesService.get(s), [version]);
  const integrations = useAsync((s) => servicesService.integrations(s), []);

  const data = summary.state.status === "ready" ? summary.state.data : null;
  return (
    <div className="ds-page">
      <PageHeader
        eyebrow="Espace de travail"
        title="Vue d'ensemble"
        lead="Activité réelle de l'agent protégé : requêtes analysées, décisions des Guards et actions en attente de validation humaine."
        actions={
          <>
            <Segmented label="Période" value={range} onChange={setRange} options={RANGES} />
            <Button icon={RefreshCw} onClick={() => { summary.reload(); services.reload(); }} aria-label="Actualiser les indicateurs">Actualiser</Button>
          </>
        }
        meta={
          <>
            {data && <span><CalendarDays size={13} aria-hidden="true" />Du {formatDateTime(data.period.from)} au {formatDateTime(data.period.to)}</span>}
            <span>Fuseau : {browserTimeZone()}</span>
            {data && <span>Calculé {formatRelative(data.generatedAt)}</span>}
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <input type="checkbox" checked={includeSimulations} onChange={(e) => setIncludeSimulations(e.target.checked)} style={{ minHeight: 0 }} />
              Inclure les simulations d'évaluation
            </label>
          </>
        }
      />

      {range === "custom" && (
        <div className="ds-toolbar" role="group" aria-label="Période personnalisée">
          <span className="ds-field"><label htmlFor="ov-from">Du</label><input id="ov-from" type="datetime-local" value={custom.from} onChange={(e) => setCustom({ ...custom, from: e.target.value })} /></span>
          <span className="ds-field"><label htmlFor="ov-to">Au</label><input id="ov-to" type="datetime-local" value={custom.to} onChange={(e) => setCustom({ ...custom, to: e.target.value })} /></span>
          <Button variant="primary" onClick={() => setApplied(custom)}>Appliquer</Button>
          {customInvalid && <span role="alert" style={{ color: "var(--ds-block)", fontSize: 12.5 }}>La date de début doit précéder la date de fin.</span>}
        </div>
      )}

      {summary.state.status === "error" && !customInvalid && <ErrorState error={summary.state.error} onRetry={summary.reload} />}

      <KpiRow data={data} loading={summary.state.status === "loading"} canApprovals={can(user, "approvals:view")} />

      {data && data.kpis.analyzedRequests === 0 && (
        <div className="ds-card">
          <EmptyState icon={Activity} title="Aucune requête analysée sur cette période"
            action={can(user, "workspace:use") ? <Link className="ds-btn primary" to="/workspace">Ouvrir l'AI Agent Workspace</Link> : undefined}>
            Les indicateurs se remplissent dès que l'agent traite un message dans le Workspace. Aucune valeur n'est simulée.
          </EmptyState>
        </div>
      )}

      <div className="ds-grid cols-12">
        <Card className="span-8" title="Évolution de l'activité" subtitle={data ? `Requêtes analysées et menaces détectées, par ${data.period.bucket === "hour" ? "heure" : "jour"}` : undefined}>
          {data ? <TimelineChart data={data.timeline} bucket={data.period.bucket} timeZone={data.period.timezone} /> : <ChartPlaceholder state={summary.state.status} />}
        </Card>
        <Card className="span-4" title="Décisions finales" subtitle="Décision la plus sévère par requête">
          {data ? <DecisionDonut counts={data.decisions} countsOnly /> : <ChartPlaceholder state={summary.state.status} />}
        </Card>

        <Card className="span-6" title="Décisions par Guard" subtitle="Verdicts émis par chaque Guard sur la période">
          {data ? (
            <GuardStack rows={["A", "B", "C", "D"].map((g) => ({ key: g, label: GUARD_SHORT[g], sub: GUARD_LABEL[g].split(" · ")[1], counts: data.byGuard[g] ?? {} }))} />
          ) : <ChartPlaceholder state={summary.state.status} />}
        </Card>
        <Card className="span-6" title="Catégories de menaces" subtitle="Requêtes non autorisées, par catégorie" actions={<Link to="/threats" className="ds-btn ghost sm">Voir les menaces</Link>}>
          {data ? (
            <BarList rows={CATEGORIES.map((c) => ({ key: c, label: ATTACK_LABEL[c], sub: ATTACK_LABEL_EN[c], value: data.byCategory[c] ?? 0, color: CATEGORY_COLOR[c] }))}
              empty={<EmptyState icon={ShieldCheck} title="Aucune menace détectée sur la période" />} />
          ) : <ChartPlaceholder state={summary.state.status} />}
        </Card>

        <Card className="span-7" flush title="Activité récente" subtitle="Dernières requêtes analysées (décision finale)"
          actions={can(user, "events:view") ? <Link to="/monitor" className="ds-btn ghost sm">Live Security Monitor</Link> : undefined}>
          {data ? <Recent data={data} /> : <div style={{ padding: 18 }}><LoadingOrNothing state={summary.state.status} /></div>}
        </Card>

        <div className="span-5" style={{ display: "grid", gap: 16, alignContent: "start" }}>
          <Card flush title="État des Guards" subtitle="Lu en direct sur le service IA">
            <Async state={services.state} onRetry={services.reload} rows={3}>
              {(h) => {
                const entries = Object.entries(h.guards ?? {});
                if (entries.length === 0) return <div style={{ padding: 18 }}><EmptyState title="État des Guards non disponible">Le service IA ne répond pas : aucun état n'est supposé.</EmptyState></div>;
                return (
                  <div>
                    {entries.map(([g, st]) => (
                      <div className="ds-status-row" key={g}>
                        <ShieldCheck size={16} aria-hidden="true" color="var(--ds-brand)" />
                        <span className="name">{GUARD_LABEL[g] ?? g}</span>
                        <ServiceState state={st} />
                      </div>
                    ))}
                  </div>
                );
              }}
            </Async>
          </Card>
          <Card flush title="Intégrations Google" subtitle="Statut réel (dernière vérification)" actions={can(user, "settings:view") ? <Link to="/settings?tab=integrations" className="ds-btn ghost sm">Gérer</Link> : undefined}>
            <Async state={integrations.state} onRetry={integrations.reload} rows={3}>
              {(i) => <div>{i.items.map((it) => <IntegrationRow key={it.id} it={it} />)}</div>}
            </Async>
          </Card>
        </div>
      </div>

      {data && (
        <details className="ds-card" style={{ padding: "12px 18px", fontSize: 13 }}>
          <summary style={{ cursor: "pointer", fontWeight: 560 }}>Définitions des indicateurs</summary>
          <dl style={{ margin: "10px 0 0", display: "grid", gap: 6 }}>
            {Object.entries(data.definitions).map(([k, v]) => (
              <div key={k}><dt style={{ display: "inline", fontWeight: 600 }}>{DEFINITION_LABEL[k] ?? k} : </dt><dd style={{ display: "inline", margin: 0, color: "var(--ds-ink-2)" }}>{v}</dd></div>
            ))}
          </dl>
        </details>
      )}
    </div>
  );
}

function KpiRow({ data, loading, canApprovals }: { data: DashboardSummary | null; loading: boolean; canApprovals: boolean }) {
  const k = data?.kpis;
  const prev = data?.previous.available ? data.previous : null;
  const period = data?.period.range;
  const previousLabel = period === "24h" ? "24 h précédentes" : period === "7d" ? "7 jours précédents" :
    period === "30d" ? "30 jours précédents" : "Période précédente";
  const comparison = (value?: number | null) => value == null ? null :
    <span title={prev ? `Du ${formatDateTime(prev.from)} au ${formatDateTime(prev.to)}` : undefined}>
      {previousLabel} · {formatCount(value)}
    </span>;
  if (loading && !data) {
    return <div className="ds-grid kpis">{Array.from({ length: 6 }, (_, i) => <div key={i} className="ds-card ds-kpi"><LoadingBlock rows={2} /></div>)}</div>;
  }
  if (!k) return null;
  return (
    <div className="ds-grid kpis">
      <Kpi label="Requêtes analysées" value={k.analyzedRequests} icon={Activity} foot={comparison(prev?.analyzedRequests)} />
      <Kpi label="Menaces bloquées" value={k.blocked} icon={ShieldX} tone="block" foot={comparison(prev?.blocked)} to="/threats" />
      <Kpi label="Contenus nettoyés" value={k.sanitized} icon={Eraser} tone="sanitize" foot={comparison(prev?.sanitized)} />
      <Kpi label="Approbations en attente" value={k.pendingApprovals ?? null} icon={ClipboardCheck} tone="confirm" to={canApprovals ? "/approvals" : undefined}
        foot={<span>état actuel</span>} hint="Demandes PENDING non expirées, toutes périodes confondues" />
      <Kpi label="Requêtes autorisées" value={k.allowed} icon={CheckCircle2} tone="allow" foot={comparison(prev?.allowed)} />
      <Kpi label="Emails suspects" value={k.suspiciousEmails} icon={MailWarning} tone="sanitize" foot={comparison(prev?.suspiciousEmails)} />
    </div>
  );
}

function ChartPlaceholder({ state }: { state: string }) {
  return state === "loading" ? <LoadingBlock rows={5} /> : <p className="muted" style={{ margin: 0, fontSize: 13 }}>Données indisponibles.</p>;
}
function LoadingOrNothing({ state }: { state: string }) {
  return state === "loading" ? <LoadingBlock rows={4} /> : <p className="muted" style={{ margin: 0, fontSize: 13 }}>Données indisponibles.</p>;
}

function Recent({ data }: { data: DashboardSummary }) {
  if (data.recent.length === 0) return <div style={{ padding: 18 }}><EmptyState title="Aucune activité sur la période" /></div>;
  return (
    <ul className="ds-list" aria-label="Activité récente">
      {data.recent.map((r) => (
        <li key={r.correlationId}>
          <span className="ds-dot" aria-hidden="true" style={{ color: DECISION_COLOR[r.decision] }} />
          <span style={{ flex: 1, minWidth: 0 }}>
            <strong style={{ fontWeight: 560 }}>{r.attackType === "none" ? "Requête sans menace" : ATTACK_LABEL[r.attackType] ?? r.attackType}</strong>
            <span style={{ display: "block", fontSize: 12, color: "var(--ds-ink-2)" }}>
              {GUARD_SHORT[r.module] ?? r.module} · {r.verdicts} verdict(s) · <span className="mono" title={r.correlationId}>{shortId(r.correlationId)}</span>
            </span>
          </span>
          <DecisionBadge decision={r.decision} />
          <time dateTime={r.timestamp} style={{ fontSize: 12, color: "var(--ds-ink-2)", minWidth: 78, textAlign: "right" }}>{formatRelative(r.timestamp)}</time>
        </li>
      ))}
    </ul>
  );
}

function ServiceState({ state }: { state: string }) {
  const map: Record<string, [string, string]> = { UP: ["up", "Opérationnel"], DEGRADED: ["degraded", "Dégradé"], DOWN: ["down", "Indisponible"] };
  const [cls, label] = map[state] ?? ["unknown", "Inconnu"];
  return <span className={`ds-state ${cls}`}><span className="ds-dot" aria-hidden="true" />{label}</span>;
}

const INTEGRATION_ICON: Record<string, LucideIcon> = { gmail: Mail, drive: FolderOpen, calendar: CalendarDays };
export const INTEGRATION_STATUS: Record<string, { label: string; tone: "allow" | "sanitize" | "block" | "neutral" }> = {
  CONNECTED: { label: "Connecté", tone: "allow" },
  NOT_VERIFIED: { label: "Non vérifié", tone: "sanitize" },
  NOT_CONFIGURED: { label: "Non configuré", tone: "neutral" },
  ERROR: { label: "Erreur", tone: "block" },
};

function IntegrationRow({ it }: { it: Integration }) {
  const Icon = INTEGRATION_ICON[it.id] ?? Mail;
  const st = INTEGRATION_STATUS[it.status] ?? { label: it.status, tone: "neutral" as const };
  return (
    <div className="ds-status-row">
      <Icon size={16} aria-hidden="true" color="var(--ds-brand)" />
      <span className="name">
        {it.label}
        <small>{it.checkedAt ? `Vérifié ${formatRelative(it.checkedAt)}` : "Jamais vérifié"}</small>
      </span>
      <Badge tone={st.tone} dot>{st.label}</Badge>
    </div>
  );
}
