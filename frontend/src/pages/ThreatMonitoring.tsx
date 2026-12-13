import { AlertOctagon, FolderOpen, MailWarning, ShieldAlert, ShieldX } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import {
  Async, Badge, Button, Card, Code, DL, DecisionBadge, Drawer, EmptyState, Kpi, Modal, PageHeader, Pagination, RiskBadge, Section, Segmented,
  SelectField, TableWrap, Tabs, Timeline, useToast,
} from "../components/ds";
import { BarList, TimelineChart } from "../components/ds/charts";
import { EventDrawer } from "../components/security/EventDrawer";
import { ATTACK_LABEL, ATTACK_LABEL_EN, GUARD_SHORT, STAGE_LABEL, formatDateTime, formatRelative, shortId, variation } from "../format";
import { useAsync } from "../hooks";
import { invalidate, useDataVersion } from "../lib/dataVersion";
import { can } from "../permissions";
import { incidentsService, summaryService } from "../services/api";
import { ApiError } from "../services/http";
import { monitoringService } from "../services/monitoring.service";
import type { Incident, IncidentStatus, Range } from "../types";

const CATEGORIES = ["direct_injection", "indirect_injection", "data_leak", "tool_abuse", "phishing"] as const;
const CATEGORY_COLOR: Record<string, string> = { direct_injection: "#7951C5", indirect_injection: "#9675D4", data_leak: "#DC2626", tool_abuse: "#D97706", phishing: "#2563EB" };
const RANGE_MS: Record<string, number> = { "24h": 86400e3, "7d": 7 * 86400e3, "30d": 30 * 86400e3 };

export const INCIDENT_STATUS: Record<IncidentStatus, { label: string; tone: "block" | "sanitize" | "allow" | "neutral" }> = {
  OPEN: { label: "Ouvert", tone: "block" },
  INVESTIGATING: { label: "En investigation", tone: "sanitize" },
  RESOLVED: { label: "Résolu", tone: "allow" },
  CLOSED: { label: "Clos", tone: "neutral" },
};
/** Transitions autorisées : identiques au backend (IncidentController.TRANSITIONS), qui reste l'autorité. */
const TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  OPEN: ["INVESTIGATING", "RESOLVED", "CLOSED"],
  INVESTIGATING: ["OPEN", "RESOLVED", "CLOSED"],
  RESOLVED: ["INVESTIGATING", "CLOSED"],
  CLOSED: ["OPEN"],
};

type Tab = "detections" | "incidents";

/**
 * Threats & Incidents. Une DÉTECTION est un verdict non ALLOW d'un Guard ; un INCIDENT est un dossier ouvert par un analyste à
 * partir d'une détection, avec un statut et une chronologie persistants. Les deux ne sont jamais confondus dans les compteurs.
 */
export default function ThreatMonitoring() {
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const tab: Tab = params.get("tab") === "incidents" ? "incidents" : "detections";
  const [range, setRange] = useState<Range>("7d");
  const version = useDataVersion("events", "incidents");
  const summary = useAsync((s) => summaryService.get({ range }, s), [range, version]);
  const counts = useAsync((s) => incidentsService.list({ status: "", page: 0, size: 1 }, s), [version]);
  const data = summary.state.status === "ready" ? summary.state.data : null;
  const prev = data?.previous.available ? data.previous : null;
  // undefined = chargement (squelette), null = indisponible (erreur) : jamais de zéro par défaut.
  const kv = (v: number | undefined) => (summary.state.status === "error" ? null : v);

  return (
    <div className="ds-page">
      <PageHeader
        eyebrow="Opérations de sécurité"
        title="Threats & Incidents"
        lead="Menaces détectées par les Guards et incidents ouverts par les analystes. Une détection devient un incident uniquement lorsqu'un analyste l'ouvre."
        actions={<Segmented label="Période" value={range} onChange={setRange} options={[["24h", "24 h"], ["7d", "7 jours"], ["30d", "30 jours"]]} />}
      />

      <div className="ds-grid kpis-4">
        <Kpi label="Menaces détectées" value={kv(data?.kpis.threats)} icon={ShieldAlert} tone="sanitize" upIsBad delta={data ? (prev ? variation(data.kpis.threats, prev.threats) : null) : undefined} />
        <Kpi label="Menaces bloquées" value={kv(data?.kpis.blocked)} icon={ShieldX} tone="block" upIsBad delta={data ? (prev ? variation(data.kpis.blocked, prev.blocked) : null) : undefined} />
        <Kpi label="Criticité élevée" value={kv(data ? data.byRisk.high ?? 0 : undefined)} icon={AlertOctagon} tone="block" foot={<span>menaces de risque élevé</span>} />
        <Kpi label="Incidents ouverts" value={counts.state.status === "error" ? null : counts.state.status === "ready" ? (counts.state.data.counts.OPEN ?? 0) + (counts.state.data.counts.INVESTIGATING ?? 0) : undefined}
          icon={FolderOpen} tone="confirm" foot={<span>ouverts ou en investigation</span>} />
      </div>

      <div className="ds-grid cols-12">
        <Card className="span-5" title="Catégories de menaces" subtitle="Requêtes non autorisées par catégorie">
          <Async state={summary.state} onRetry={summary.reload} rows={5}>
            {(d) => <BarList rows={CATEGORIES.map((c) => ({ key: c, label: ATTACK_LABEL[c], sub: ATTACK_LABEL_EN[c], value: d.byCategory[c] ?? 0, color: CATEGORY_COLOR[c] }))}
              empty={<EmptyState icon={ShieldAlert} title="Aucune menace détectée sur la période" />} />}
          </Async>
        </Card>
        <Card className="span-7" title="Tendance" subtitle="Menaces détectées et requêtes analysées sur la période">
          <Async state={summary.state} onRetry={summary.reload} rows={6}>
            {(d) => <TimelineChart data={d.timeline} bucket={d.period.bucket} timeZone={d.period.timezone} />}
          </Async>
        </Card>
      </div>

      <Card flush label="Détections et incidents">
        <div style={{ padding: "4px 16px 0" }}>
          <Tabs label="Vues" value={tab} onChange={(t) => setParams(t === "incidents" ? { tab: t } : {}, { replace: true })}
            tabs={[{ id: "detections", label: "Détections", count: data?.kpis.threats }, { id: "incidents", label: "Incidents", count: counts.state.status === "ready" ? counts.state.data.total : null }]} />
        </div>
        {tab === "detections" ? <Detections range={range} /> : <Incidents canManage={can(user, "incidents:manage")} />}
      </Card>
      {data?.kpis.suspiciousEmails ? (
        <p className="muted" style={{ margin: 0, fontSize: 12.5, display: "flex", gap: 6, alignItems: "center" }}>
          <MailWarning size={14} aria-hidden="true" /> {data.kpis.suspiciousEmails} email(s) signalé(s) par le détecteur de phishing (Guard B) sur la période.
        </p>
      ) : null}
    </div>
  );
}

function Detections({ range }: { range: Range }) {
  const [attackType, setAttack] = useState("");
  const [riskLevel, setRisk] = useState("");
  const [module, setModule] = useState("");
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const version = useDataVersion("events");
  const list = useAsync(
    (s) => monitoringService.list({ page, size: 20, attackType, riskLevel, module, decision: "", threatsOnly: true, source: "live",
      from: new Date(Date.now() - (RANGE_MS[range] ?? RANGE_MS["7d"])).toISOString() }, s),
    [attackType, riskLevel, module, page, range, version],
  );
  return (
    <>
      <div className="ds-toolbar" style={{ padding: "12px 16px" }}>
        <SelectField label="Catégorie" value={attackType} onChange={(v) => { setAttack(v); setPage(0); }} options={[["", "Toutes"], ...CATEGORIES.map((c) => [c, ATTACK_LABEL[c]] as [string, string])]} />
        <SelectField label="Criticité" value={riskLevel} onChange={(v) => { setRisk(v); setPage(0); }} options={[["", "Toutes"], ["high", "Élevée"], ["medium", "Moyenne"], ["low", "Faible"]]} />
        <SelectField label="Guard" value={module} onChange={(v) => { setModule(v); setPage(0); }} options={[["", "Tous"], ["A", "Guard A"], ["B", "Guard B"], ["C", "Guard C"], ["D", "Guard D"]]} />
      </div>
      <Async state={list.state} onRetry={list.reload} rows={6} isEmpty={(d) => d.items.length === 0}
        empty={<EmptyState icon={ShieldAlert} title="Aucune menace détectée">Aucune détection ne correspond à ces critères sur la période.</EmptyState>}>
        {(d) => (
          <>
            <TableWrap label="Détections">
              <table className="ds-table">
                <caption className="sr-only">Détections de menaces</caption>
                <thead><tr><th scope="col">Détectée</th><th scope="col">Catégorie</th><th scope="col">Source</th><th scope="col">Guard</th><th scope="col">Décision</th><th scope="col">Criticité</th><th scope="col">Corrélation</th><th scope="col"><span className="sr-only">Détail</span></th></tr></thead>
                <tbody>
                  {d.items.map((e) => (
                    <tr key={e.id} className="clickable" aria-selected={selected === e.id} onClick={() => setSelected(e.id)}>
                      <td title={formatDateTime(e.timestamp)}>{formatRelative(e.timestamp)}</td>
                      <td><span className="ds-row-title">{ATTACK_LABEL[e.attackType] ?? e.attackType}</span><div className="ds-row-sub">{ATTACK_LABEL_EN[e.attackType]}</div></td>
                      <td className="muted">{STAGE_LABEL[e.stage ?? ""] ?? "—"}{e.toolName ? ` · ${e.toolName}` : ""}</td>
                      <td>{GUARD_SHORT[e.module] ?? e.module}</td>
                      <td><DecisionBadge decision={e.decision} /></td>
                      <td><RiskBadge level={e.riskLevel} /></td>
                      <td className="mono" title={e.correlationId ?? undefined}>{shortId(e.correlationId)}</td>
                      <td><Button size="sm" variant="ghost" onClick={(ev) => { ev.stopPropagation(); setSelected(e.id); }} aria-label={`Voir la détection ${e.id}`}>Détails</Button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
            <Pagination page={d.page} size={d.size} total={d.total} onGoto={setPage} label="détection(s)" />
          </>
        )}
      </Async>
      {selected && <EventDrawer key={selected} id={selected} onClose={() => setSelected(null)} />}
    </>
  );
}

function Incidents({ canManage }: { canManage: boolean }) {
  const [status, setStatus] = useState<IncidentStatus | "">("");
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const version = useDataVersion("incidents");
  const list = useAsync((s) => incidentsService.list({ status, page, size: 20 }, s), [status, page, version]);
  const c = list.state.status === "ready" ? list.state.data.counts : null;
  return (
    <>
      <div className="ds-toolbar" style={{ padding: "12px 16px" }}>
        <Segmented<IncidentStatus | ""> label="Statut" value={status} onChange={(v) => { setStatus(v); setPage(0); }}
          options={[["", "Tous"], ...(Object.keys(INCIDENT_STATUS) as IncidentStatus[]).map((k) => [k, `${INCIDENT_STATUS[k].label}${c ? ` (${c[k] ?? 0})` : ""}`] as [IncidentStatus, string])]} />
      </div>
      <Async state={list.state} onRetry={list.reload} rows={5} isEmpty={(d) => d.items.length === 0}
        empty={<EmptyState icon={FolderOpen} title="Aucun incident">{canManage ? "Ouvrez un incident depuis le détail d'une détection." : "Aucun incident n'a été ouvert par les analystes."}</EmptyState>}>
        {(d) => (
          <>
            <TableWrap label="Incidents">
              <table className="ds-table">
                <caption className="sr-only">Incidents</caption>
                <thead><tr><th scope="col">Incident</th><th scope="col">Catégorie</th><th scope="col">Criticité</th><th scope="col">Statut</th><th scope="col">Ouvert</th><th scope="col">Mis à jour</th><th scope="col"><span className="sr-only">Détail</span></th></tr></thead>
                <tbody>
                  {d.items.map((i) => (
                    <tr key={i.id} className="clickable" aria-selected={selected === i.id} onClick={() => setSelected(i.id)}>
                      <td><span className="ds-row-title">{i.title}</span><div className="ds-row-sub mono">{shortId(i.id)}{i.createdBy ? ` · ${i.createdBy}` : ""}</div></td>
                      <td>{ATTACK_LABEL[i.category] ?? i.category}</td>
                      <td><RiskBadge level={i.severity} /></td>
                      <td><Badge tone={INCIDENT_STATUS[i.status].tone} dot>{INCIDENT_STATUS[i.status].label}</Badge></td>
                      <td title={formatDateTime(i.createdAt)}>{formatRelative(i.createdAt)}</td>
                      <td title={formatDateTime(i.updatedAt)}>{formatRelative(i.updatedAt)}</td>
                      <td><Button size="sm" variant="ghost" onClick={(ev) => { ev.stopPropagation(); setSelected(i.id); }} aria-label={`Voir l'incident ${i.id}`}>Détails</Button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
            <Pagination page={d.page} size={d.size} total={d.total} onGoto={setPage} label="incident(s)" />
          </>
        )}
      </Async>
      {selected && <IncidentDrawer key={selected} id={selected} canManage={canManage} onClose={() => setSelected(null)} />}
    </>
  );
}

function IncidentDrawer({ id, canManage, onClose }: { id: string; canManage: boolean; onClose: () => void }) {
  const toast = useToast();
  const version = useDataVersion("incidents");
  const inc = useAsync((s) => incidentsService.get(id, s), [id, version]);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [target, setTarget] = useState<IncidentStatus | null>(null);
  const [statusNote, setStatusNote] = useState("");
  const [showEvent, setShowEvent] = useState(false);

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    try {
      await fn();
      invalidate("incidents");
      toast.success(ok);
      return true;
    } catch (e) {
      toast.error(e instanceof ApiError && e.status === 409 ? "Transition refusée : le statut a changé entre-temps. Actualisez." : e instanceof ApiError && e.status === 403
        ? "Votre rôle ne permet pas de modifier un incident." : "La modification n'a pas pu être enregistrée.");
      return false;
    } finally {
      setBusy(false);
    }
  };

  const i: Incident | null = inc.state.status === "ready" ? inc.state.data : null;
  return (
    <Drawer label="Détail de l'incident" eyebrow={i ? `Incident ${shortId(i.id)}` : "Incident"} title={i?.title ?? "Chargement…"} onClose={onClose}
      footer={i && canManage ? TRANSITIONS[i.status].map((s) => (
        <Button key={s} size="sm" variant={s === "RESOLVED" ? "success" : undefined} onClick={() => { setStatusNote(""); setTarget(s); }}>
          {s === "OPEN" ? "Rouvrir" : s === "INVESTIGATING" ? "Passer en investigation" : s === "RESOLVED" ? "Marquer résolu" : "Clore"}
        </Button>
      )) : undefined}>
      <Async state={inc.state} onRetry={inc.reload} rows={8}>
        {(x) => (
          <>
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <Badge tone={INCIDENT_STATUS[x.status].tone} dot>{INCIDENT_STATUS[x.status].label}</Badge>
              <RiskBadge level={x.severity} />
            </div>
            <DL items={[
              ["Catégorie", `${ATTACK_LABEL[x.category] ?? x.category} (${ATTACK_LABEL_EN[x.category] ?? ""})`],
              ["Ouvert le", `${formatDateTime(x.createdAt)}${x.createdBy ? ` par ${x.createdBy}` : ""}`],
              ["Mis à jour", formatDateTime(x.updatedAt)],
              ["Clos le", x.closedAt ? formatDateTime(x.closedAt) : null],
              ["Corrélation", x.correlationId ? <Code>{x.correlationId}</Code> : null],
              ["Détection source", x.eventId ? <Button size="sm" variant="ghost" onClick={() => setShowEvent(true)}>Voir la détection</Button> : null],
            ]} />
            <Section title="Chronologie">
              <Timeline items={(x.timeline ?? []).map((t) => ({
                key: t.id, time: `${formatDateTime(t.timestamp)}${t.author ? ` · ${t.author}` : ""}`,
                tone: t.kind === "STATUS" ? (t.toStatus === "RESOLVED" || t.toStatus === "CLOSED" ? "ok" : "warn") : undefined,
                title: t.kind === "STATUS" ? (t.fromStatus ? `Statut : ${INCIDENT_STATUS[t.fromStatus as IncidentStatus]?.label ?? t.fromStatus} → ${INCIDENT_STATUS[t.toStatus as IncidentStatus]?.label ?? t.toStatus}`
                  : "Incident ouvert") : "Note",
                body: t.body ?? undefined,
              }))} />
            </Section>
            {canManage && (
              <Section title="Ajouter une note">
                <label htmlFor="inc-note" className="sr-only">Note d'investigation</label>
                <textarea id="inc-note" className="ds-textarea" maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Constat, action menée, preuve… (les secrets sont masqués à l'enregistrement)" />
                <div style={{ marginTop: 8, display: "flex", justifyContent: "flex-end" }}>
                  <Button size="sm" variant="primary" busy={busy} disabled={!note.trim()}
                    onClick={() => void run(() => incidentsService.addNote(x.id, note.trim()), "Note ajoutée.").then((ok) => ok && setNote(""))}>Ajouter la note</Button>
                </div>
              </Section>
            )}
            {target && (
              <Modal title={`Changer le statut : ${INCIDENT_STATUS[target].label}`} onClose={() => setTarget(null)}
                footer={<>
                  <Button onClick={() => setTarget(null)} disabled={busy}>Annuler</Button>
                  <Button variant="primary" busy={busy} onClick={() => void run(() => incidentsService.setStatus(x.id, target, statusNote.trim() || undefined), "Statut mis à jour.").then((ok) => ok && setTarget(null))}>Confirmer</Button>
                </>}>
                <p style={{ margin: 0 }}>Le changement est tracé dans la chronologie de l'incident et dans le journal d'audit.</p>
                <label htmlFor="inc-status-note">Commentaire (facultatif)</label>
                <textarea id="inc-status-note" className="ds-textarea" maxLength={2000} value={statusNote} onChange={(e) => setStatusNote(e.target.value)} />
              </Modal>
            )}
            {showEvent && x.eventId && <EventDrawer id={x.eventId} onClose={() => setShowEvent(false)} />}
          </>
        )}
      </Async>
    </Drawer>
  );
}
