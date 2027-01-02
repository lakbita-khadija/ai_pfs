import { Ban, Check, CircleX, Download, Lock, RefreshCw, RotateCcw, ScrollText } from "lucide-react";
import { useEffect, useState } from "react";
import { ACTION_LABEL, OUTCOME, RESOURCE_LABEL, actionMeta, actorName, explain } from "../audit/actions";
import { useAuth } from "../auth/AuthContext";
import {
  Async, Badge, Button, Card, DL, DecisionBadge, Drawer, EmptyState, Notice, PageHeader, Pagination, SearchField, Section, SelectField, TableWrap, useToast,
} from "../components/ds";
import { CopyValue, Disclosure, Person } from "../components/ds/identity";
import { formatDateTime, formatTime } from "../format";
import { useAsync } from "../hooks";
import { useDataVersion } from "../lib/dataVersion";
import { ROLE_LABEL, can } from "../permissions";
import { auditLogService } from "../services/api";
import { ApiError } from "../services/http";
import type { AuditLogEntry, AuditLogQuery } from "../types";

const PAGE_SIZE = 25;

const HUMAN_TONE = { Approuvée: "allow", Refusée: "block", Expirée: "neutral" } as const;
const NO_FILTER = { actor: "", action: "", outcome: "", decision: "", from: "", to: "" };
const dayLabel = (iso: string) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString("fr-FR", { day: "numeric", month: "long", year: "numeric" });
};

/** Décision portée par l'événement : celle de l'approbateur, sinon celle des Guards. Jamais le résultat technique. */
function EventDecision({ e }: { e: AuditLogEntry }) {
  const human = actionMeta(e.action).human;
  if (human) return <Badge tone={HUMAN_TONE[human]} dot>{human}</Badge>;
  return e.decision ? <DecisionBadge decision={e.decision} /> : <span className="muted">—</span>;
}

function Technical({ outcome }: { outcome: string }) {
  const Icon = outcome === "FAILURE" ? CircleX : outcome === "DENIED" ? Ban : Check;
  return <span className={`au-tech ${outcome === "SUCCESS" ? "" : OUTCOME[outcome]?.tone ?? ""}`}><Icon size={14} aria-hidden="true" />{OUTCOME[outcome]?.label ?? outcome}</span>;
}

const localToIso = (v: string) => (v ? new Date(v).toISOString() : "");

/**
 * Journal d'audit : traces RÉELLES des actions (connexions, messages traités, décisions d'approbation, exécutions,
 * incidents, exports). Le journal est en ajout seul côté base (déclencheur) : aucune trace ne peut être modifiée ni supprimée.
 * Les détails sont masqués par le serveur ; l'export CSV est réservé aux administrateurs et lui-même tracé.
 */
export default function AuditTrail() {
  const { user } = useAuth();
  const toast = useToast();
  // Le périmètre est appliqué par le serveur d'après la session ; ici on ne fait que l'expliquer.
  const scoped = !can(user, "platform:view");
  const [search, setSearch] = useState("");
  const [filters, setFilters] = useState(NO_FILTER);
  const [q, setQ] = useState("");
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<AuditLogEntry | null>(null);
  const [exporting, setExporting] = useState(false);
  const version = useDataVersion("approvals", "incidents", "events");

  useEffect(() => {
    const t = window.setTimeout(() => { setQ(search.trim()); setPage(0); }, 300);
    return () => window.clearTimeout(t);
  }, [search]);

  const invalidRange = !!filters.from && !!filters.to && new Date(filters.from) >= new Date(filters.to);
  // Période incohérente : on n'envoie pas de bornes (le message d'erreur s'affiche à côté des champs).
  const query: AuditLogQuery = { search: q, ...filters, from: invalidRange ? "" : localToIso(filters.from), to: invalidRange ? "" : localToIso(filters.to), page, size: PAGE_SIZE };
  const { state, reload } = useAsync((s) => auditLogService.list(query, s), [query, version]);
  const set = (k: keyof typeof filters) => (v: string) => { setFilters((f) => ({ ...f, [k]: v })); setPage(0); };
  const filtered = !!q || Object.values(filters).some(Boolean);
  const facets = state.status === "ready" ? state.data.facets : undefined;

  const exportCsv = async () => {
    setExporting(true);
    try {
      const { page: _p, size: _s, ...rest } = query;
      void _p; void _s;
      const blob = await auditLogService.exportCsv(rest);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `journal-audit-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.csv`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success("Export CSV généré (valeurs sensibles masquées). L'export est tracé dans le journal.");
    } catch (e) {
      toast.error(e instanceof ApiError && e.status === 403 ? "L'export est réservé aux administrateurs." : "L'export n'a pas pu être généré.");
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="ds-page">
      <PageHeader
        title="Journal d'audit"
        lead={scoped ? "Traces des demandes d'approbation : qui a demandé, qui a décidé, et le résultat de l'exécution."
          : "Qui a fait quoi, quand, sur quelle ressource, avec quelle décision de sécurité et quel résultat."}
        actions={<>
          <Button icon={RefreshCw} onClick={reload}>Actualiser</Button>
          {can(user, "audit:export") && <Button variant="primary" icon={Download} busy={exporting} onClick={() => void exportCsv()}>Exporter en CSV</Button>}
        </>}
      />
      <p className="au-note"><Lock size={14} aria-hidden="true" /><span>Journal en ajout seul : aucune trace ne peut être modifiée ni supprimée, même par un administrateur. Détails masqués (DLP) avant stockage.{scoped && " Votre rôle donne accès en lecture seule aux demandes d'approbation."}</span></p>

      <Card flush label="Entrées du journal">
        <div className="ds-toolbar ac-filters">
          <SearchField label="Rechercher dans le journal" placeholder="Ressource, corrélation, utilisateur…" value={search} onChange={setSearch} />
          <SelectField label="Utilisateur" value={filters.actor} onChange={set("actor")} options={[["", "Tous"], ...(facets?.actors ?? []).map((a) => [a, a] as [string, string])]} />
          <SelectField label="Action" value={filters.action} onChange={set("action")} options={[["", "Toutes"], ...(facets?.actions ?? Object.keys(ACTION_LABEL)).map((a) => [a, ACTION_LABEL[a] ?? a] as [string, string])]} />
          <SelectField label="Résultat technique" value={filters.outcome} onChange={set("outcome")} options={[["", "Tous"], ["SUCCESS", "Réussi"], ["FAILURE", "Échec"], ["DENIED", "Refusé"]]} />
          <SelectField label="Décision" value={filters.decision} onChange={set("decision")} options={[["", "Toutes"], ["ALLOW", "Autorisé"], ["SANITIZE", "Nettoyé"], ["CONFIRM", "À confirmer"], ["BLOCK", "Bloqué"]]} />
          <span className={`ds-field${filters.from ? " is-set" : ""}`}><label htmlFor="au-from">Du</label><input id="au-from" type="datetime-local" value={filters.from} onChange={(e) => set("from")(e.target.value)} /></span>
          <span className={`ds-field${filters.to ? " is-set" : ""}`}><label htmlFor="au-to">Au</label><input id="au-to" type="datetime-local" value={filters.to} onChange={(e) => set("to")(e.target.value)} /></span>
          {filtered && <Button variant="ghost" icon={RotateCcw} onClick={() => { setSearch(""); setQ(""); setFilters(NO_FILTER); setPage(0); }}>Réinitialiser</Button>}
          {invalidRange && <span role="alert" style={{ color: "var(--ds-block)", fontSize: 12.5 }}>La date de début doit précéder la date de fin.</span>}
        </div>
        <Async state={state} onRetry={reload} rows={8} isEmpty={(d) => d.items.length === 0}
          empty={<EmptyState icon={ScrollText} title="Aucune entrée pour ces critères">{scoped ? "Les demandes, décisions et exécutions sont" : "Les connexions, messages traités, décisions et exports sont"} enregistrés ici au fil de l'eau.</EmptyState>}>
          {(d) => (
            <>
              <TableWrap label="Journal d'audit">
                <table className="ds-table">
                  <caption className="sr-only">Journal d'audit, du plus récent au plus ancien</caption>
                  <thead><tr>
                    <th scope="col">Date</th><th scope="col">Événement</th><th scope="col">Acteur</th><th scope="col">Ressource</th>
                    <th scope="col">Décision</th><th scope="col">Résultat technique</th><th scope="col"><span className="sr-only">Détail</span></th>
                  </tr></thead>
                  <tbody>
                    {d.items.map((e) => {
                      const m = actionMeta(e.action);
                      const Icon = m.icon;
                      return (
                        <tr key={e.id} className="clickable" aria-selected={selected?.id === e.id} onClick={() => setSelected(e)}>
                          <td className="au-when"><strong>{formatTime(e.timestamp)}</strong><small>{dayLabel(e.timestamp)}</small></td>
                          <td><span className="au-event"><span className={`ev-icon ${m.tone}`} aria-hidden="true"><Icon size={15} /></span><strong>{m.label}</strong></span></td>
                          <td><Person name={actorName(e.actor)} sub={e.role ? ROLE_LABEL[e.role] ?? e.role : undefined} /></td>
                          <td className="muted">{e.resourceType ? RESOURCE_LABEL[e.resourceType] ?? e.resourceType : "—"}{e.resourceId && <div><CopyValue value={e.resourceId} short={8} label="identifiant de la ressource" /></div>}</td>
                          <td><EventDecision e={e} /></td>
                          <td><Technical outcome={e.outcome} /></td>
                          <td className="ac-go"><Button size="sm" onClick={(ev) => { ev.stopPropagation(); setSelected(e); }} aria-label={`Voir l'entrée ${e.id}`}>Détails</Button></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </TableWrap>
              <Pagination page={d.page} size={d.size} total={d.total} onGoto={setPage} label="entrée(s)" />
            </>
          )}
        </Async>
      </Card>

      {selected && <EntryPanel key={selected.id} entry={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

/** Événements liés : même demande, puis même exécution (identifiant de corrélation). Le serveur applique le périmètre du compte connecté. */
async function related(e: AuditLogEntry, signal: AbortSignal): Promise<AuditLogEntry[]> {
  const ask = (search: string) => auditLogService.list({ search, ...NO_FILTER, page: 0, size: 50 }, signal).then((p) => p.items);
  const found = new Map<string, AuditLogEntry>([[e.id, e]]);
  const same = e.resourceId && e.resourceType !== "session" ? (await ask(e.resourceId)).filter((x) => x.resourceId === e.resourceId) : [];
  // Une conversation regroupe plusieurs exécutions : seule la corrélation relie alors les événements.
  if (e.resourceType !== "conversation") same.forEach((x) => found.set(x.id, x));
  const ids = [...new Set([...found.values()].map((x) => x.correlationId).filter((x): x is string => !!x))].slice(0, 3);
  for (const id of ids) (await ask(id)).filter((x) => x.correlationId === id).forEach((x) => found.set(x.id, x));
  return [...found.values()].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
}

function EntryPanel({ entry: e, onClose }: { entry: AuditLogEntry; onClose: () => void }) {
  const m = actionMeta(e.action);
  const Icon = m.icon;
  const links = useAsync((s) => related(e, s), [e.id]);
  const note = explain(e);
  const tone = m.tone === "allow" || m.tone === "block" || m.tone === "sanitize" ? m.tone : "";
  return (
    <Drawer label="Détail de l'entrée d'audit" eyebrow={formatDateTime(e.timestamp)} title={m.label} onClose={onClose}
      icon={<span className={`ev-icon ${tone || m.tone}`} style={{ width: 44, height: 44, borderRadius: 13 }} aria-hidden="true"><Icon size={20} /></span>}>
      <div className="dp-outcome" role="group" aria-label="Décision et résultat technique">
        <div><small>Décision</small><EventDecision e={e} /></div>
        <div><small>Résultat technique</small><Technical outcome={e.outcome} /></div>
      </div>
      {note && <Notice>{note}</Notice>}
      <DL items={[
        ["Acteur", <Person key="p" name={actorName(e.actor)} sub={e.role ? ROLE_LABEL[e.role] ?? e.role : undefined} />],
        ["Ressource", e.resourceType ? RESOURCE_LABEL[e.resourceType] ?? e.resourceType : null],
        ["Guard / module", e.module === "ENGINE" ? "Moteur de décision" : e.module ? `Guard ${e.module}` : null],
      ]} />
      <Section title="Événements liés">
        <Async state={links.state} onRetry={links.reload} rows={3}>
          {(items) => items.length <= 1 ? <p className="muted" style={{ margin: 0, fontSize: 13 }}>Aucun autre événement lié.</p> : (
            <ol className="ov-activity au-related">
              {items.map((x) => {
                const xm = actionMeta(x.action);
                const XIcon = xm.icon;
                return (
                  <li key={x.id} className={x.id === e.id ? "current" : undefined} aria-current={x.id === e.id || undefined}>
                    <span className={`ev-icon ${xm.tone}`} aria-hidden="true"><XIcon size={14} /></span>
                    <span><strong>{xm.label}</strong><small>{actorName(x.actor)}</small></span>
                    <time dateTime={x.timestamp}>{formatTime(x.timestamp)}</time>
                  </li>
                );
              })}
            </ol>
          )}
        </Async>
      </Section>
      <Section title="Informations techniques">
        <Disclosure title="Identifiants">
          <DL items={[
            ["Type", <CopyValue key="a" value={e.action} label="type d'événement" />],
            ["Ressource", e.resourceId ? <CopyValue key="r" value={e.resourceId} label="identifiant de la ressource" /> : null],
            ["Corrélation", e.correlationId ? <CopyValue key="c" value={e.correlationId} label="identifiant de corrélation" /> : null],
            ["Entrée", <CopyValue key="i" value={e.id} label="identifiant de l'entrée" />],
          ]} />
        </Disclosure>
        <Disclosure title="Détails enregistrés" hint="masqués">
          {e.details && Object.keys(e.details).length > 0
            ? <pre className="ds-pre">{JSON.stringify(e.details, null, 2)}</pre>
            : <p className="muted" style={{ margin: 0, fontSize: 13 }}>Aucun détail complémentaire.</p>}
        </Disclosure>
      </Section>
    </Drawer>
  );
}
