import { Download, Lock, RefreshCw, ScrollText } from "lucide-react";
import { useEffect, useState } from "react";
import { useAuth } from "../auth/AuthContext";
import {
  Async, Badge, Button, Card, Code, DL, DecisionBadge, Drawer, EmptyState, Notice, PageHeader, Pagination, SearchField, Section, SelectField, TableWrap, useToast,
} from "../components/ds";
import { formatDateTime, shortId } from "../format";
import { useAsync } from "../hooks";
import { useDataVersion } from "../lib/dataVersion";
import { ROLE_LABEL, can } from "../permissions";
import { auditLogService } from "../services/api";
import { ApiError } from "../services/http";
import type { AuditLogEntry, AuditLogQuery } from "../types";

const PAGE_SIZE = 25;

export const ACTION_LABEL: Record<string, string> = {
  AUTH_LOGIN: "Connexion",
  AUTH_LOGOUT: "Déconnexion",
  WORKSPACE_RUN: "Message traité par l'agent",
  APPROVAL_REQUESTED: "Demande d'approbation créée",
  APPROVAL_REVISED: "Demande révisée",
  APPROVAL_APPROVED: "Demande approuvée",
  APPROVAL_REJECTED: "Demande rejetée",
  APPROVAL_SELF_DENIED: "Auto-approbation refusée",
  APPROVAL_UNAUTHORIZED: "Décision refusée : compte non habilité",
  APPROVAL_REPLAY_DENIED: "Rejeu refusé : demande déjà traitée",
  APPROVAL_DECISION_DENIED: "Décision refusée : expirée ou paramètres changés",
  APPROVAL_EXPIRED: "Demande expirée",
  ACTION_EXECUTED: "Action exécutée",
  ACTION_FAILED: "Échec d'exécution",
  ACTION_BLOCKED: "Action bloquée à l'exécution",
  DRAFT_SEND_REQUESTED: "Envoi d'un brouillon demandé",
  DRAFT_EDITED: "Brouillon modifié",
  INCIDENT_OPENED: "Incident ouvert",
  INCIDENT_STATUS_CHANGED: "Statut d'incident modifié",
  INCIDENT_NOTE_ADDED: "Note d'incident ajoutée",
  INTEGRATIONS_CHECKED: "Intégrations vérifiées",
  AUDIT_EXPORTED: "Journal exporté",
};
const OUTCOME: Record<string, { label: string; tone: "allow" | "block" | "sanitize" }> = {
  SUCCESS: { label: "Réussi", tone: "allow" },
  FAILURE: { label: "Échec", tone: "block" },
  DENIED: { label: "Refusé", tone: "sanitize" },
};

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
  const [filters, setFilters] = useState({ actor: "", action: "", outcome: "", decision: "", from: "", to: "" });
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
        eyebrow="Analyse et traçabilité"
        title="Journal d'audit"
        lead={scoped ? "Traces des demandes d'approbation : qui a demandé, qui a décidé, et le résultat de l'exécution."
          : "Qui a fait quoi, quand, sur quelle ressource, avec quelle décision de sécurité et quel résultat."}
        actions={<>
          <Button icon={RefreshCw} onClick={reload}>Actualiser</Button>
          {can(user, "audit:export") && <Button variant="primary" icon={Download} busy={exporting} onClick={() => void exportCsv()}>Exporter en CSV</Button>}
        </>}
      />
      <Notice icon={Lock}>Journal en ajout seul : les traces de sécurité ne peuvent être ni modifiées ni supprimées, y compris par un administrateur. Les détails sont masqués (DLP) avant stockage.{scoped && " Votre rôle donne accès en lecture seule aux demandes d'approbation."}</Notice>

      <Card flush label="Entrées du journal">
        <div className="ds-toolbar" style={{ padding: "12px 16px", borderBottom: "1px solid var(--ds-line-2)" }}>
          <SearchField label="Rechercher dans le journal" placeholder="Ressource, corrélation, utilisateur…" value={search} onChange={setSearch} />
          <SelectField label="Utilisateur" value={filters.actor} onChange={set("actor")} options={[["", "Tous"], ...(facets?.actors ?? []).map((a) => [a, a] as [string, string])]} />
          <SelectField label="Action" value={filters.action} onChange={set("action")} options={[["", "Toutes"], ...(facets?.actions ?? Object.keys(ACTION_LABEL)).map((a) => [a, ACTION_LABEL[a] ?? a] as [string, string])]} />
          <SelectField label="Résultat" value={filters.outcome} onChange={set("outcome")} options={[["", "Tous"], ["SUCCESS", "Réussi"], ["FAILURE", "Échec"], ["DENIED", "Refusé"]]} />
          <SelectField label="Décision" value={filters.decision} onChange={set("decision")} options={[["", "Toutes"], ["ALLOW", "Autorisé"], ["SANITIZE", "Nettoyé"], ["CONFIRM", "À confirmer"], ["BLOCK", "Bloqué"]]} />
          <span className="ds-field"><label htmlFor="au-from">Du</label><input id="au-from" type="datetime-local" value={filters.from} onChange={(e) => set("from")(e.target.value)} /></span>
          <span className="ds-field"><label htmlFor="au-to">Au</label><input id="au-to" type="datetime-local" value={filters.to} onChange={(e) => set("to")(e.target.value)} /></span>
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
                    <th scope="col">Horodatage</th><th scope="col">Utilisateur</th><th scope="col">Action</th><th scope="col">Ressource</th>
                    <th scope="col">Décision</th><th scope="col">Résultat</th><th scope="col">Corrélation</th><th scope="col"><span className="sr-only">Détail</span></th>
                  </tr></thead>
                  <tbody>
                    {d.items.map((e) => (
                      <tr key={e.id} className="clickable" aria-selected={selected?.id === e.id} onClick={() => setSelected(e)}>
                        <td>{formatDateTime(e.timestamp)}</td>
                        <td><span className="ds-row-title">{e.actor}</span>{e.role && <div className="ds-row-sub">{ROLE_LABEL[e.role] ?? e.role}</div>}</td>
                        <td>{ACTION_LABEL[e.action] ?? e.action}</td>
                        <td className="muted">{e.resourceType ?? "—"}{e.resourceId && <div className="ds-row-sub mono">{shortId(e.resourceId)}</div>}</td>
                        <td>{e.decision ? <DecisionBadge decision={e.decision} /> : <span className="muted">—</span>}</td>
                        <td><Badge tone={OUTCOME[e.outcome]?.tone} dot>{OUTCOME[e.outcome]?.label ?? e.outcome}</Badge></td>
                        <td className="mono" title={e.correlationId ?? undefined}>{shortId(e.correlationId)}</td>
                        <td><Button size="sm" variant="ghost" onClick={(ev) => { ev.stopPropagation(); setSelected(e); }} aria-label={`Voir l'entrée ${e.id}`}>Détails</Button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
              <Pagination page={d.page} size={d.size} total={d.total} onGoto={setPage} label="entrée(s)" />
            </>
          )}
        </Async>
      </Card>

      {selected && (
        <Drawer label="Détail de l'entrée d'audit" eyebrow={formatDateTime(selected.timestamp)} title={ACTION_LABEL[selected.action] ?? selected.action} onClose={() => setSelected(null)}>
          <DL items={[
            ["Utilisateur", `${selected.actor}${selected.role ? ` (${ROLE_LABEL[selected.role] ?? selected.role})` : ""}`],
            ["Action", <Code key="a">{selected.action}</Code>],
            ["Ressource", selected.resourceType ? `${selected.resourceType}${selected.resourceId ? ` · ${selected.resourceId}` : ""}` : null],
            ["Guard / module", selected.module],
            ["Décision", selected.decision ? <DecisionBadge key="d" decision={selected.decision} /> : null],
            ["Résultat", OUTCOME[selected.outcome]?.label ?? selected.outcome],
            ["Corrélation", selected.correlationId ? <Code key="c">{selected.correlationId}</Code> : null],
            ["Identifiant", <Code key="i">{selected.id}</Code>],
          ]} />
          <Section title="Détails (masqués)">
            {selected.details && Object.keys(selected.details).length > 0
              ? <pre className="ds-pre">{JSON.stringify(selected.details, null, 2)}</pre>
              : <p className="muted" style={{ margin: 0, fontSize: 13 }}>Aucun détail complémentaire.</p>}
          </Section>
        </Drawer>
      )}
    </div>
  );
}
