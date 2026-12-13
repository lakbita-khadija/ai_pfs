import { Pause, Play, Radar, RefreshCw, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Card, DecisionBadge, EmptyState, ErrorState, LoadingBlock, PageHeader, Pagination, RiskBadge, SearchField, SelectField, TableWrap } from "../components/ds";
import { EventDrawer } from "../components/security/EventDrawer";
import { ATTACK_LABEL, DECISION_LABEL, GUARD_SHORT, SEVERITY_LABEL, STAGE_LABEL, formatNumber, formatRelative, formatTime, shortId } from "../format";
import { usePolling, type PollStatus } from "../hooks";
import { useDataVersion } from "../lib/dataVersion";
import { monitoringService } from "../services/monitoring.service";

export const POLL_MS = 5000;
const PAGE_SIZE = 25;
const PERIODS: [string, string][] = [["", "Toute période"], ["1h", "Dernière heure"], ["24h", "Dernières 24 h"], ["7d", "7 derniers jours"]];
const PERIOD_MS: Record<string, number> = { "1h": 3600e3, "24h": 86400e3, "7d": 7 * 86400e3 };

function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return v;
}

const STATUS_TEXT: Record<PollStatus, [string, string]> = {
  connecting: ["unknown", "Connexion…"],
  live: ["up", `Actualisation automatique toutes les ${POLL_MS / 1000} s`],
  paused: ["degraded", "Actualisation en pause"],
  error: ["down", "Connexion perdue : nouvel essai automatique"],
};

/**
 * Live Security Monitor : verdicts réels des Guards (GET /api/security/events), rafraîchis par interrogation périodique
 * contrôlée — ce n'est pas un flux temps réel. Les filtres et la pagination sont appliqués par le serveur.
 */
export default function LiveSecurityMonitor() {
  const [search, setSearch] = useState("");
  const [module, setModule] = useState("");
  const [decision, setDecision] = useState("");
  const [riskLevel, setRisk] = useState("");
  const [attackType, setAttack] = useState("");
  const [period, setPeriod] = useState("24h");
  const [source, setSource] = useState<"live" | "simulation" | "all">("live");
  const [page, setPage] = useState(0);
  const [paused, setPaused] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const q = useDebounced(search.trim());
  const version = useDataVersion("events");

  const filters = { module, decision, riskLevel, attackType, period, source, q };
  const { data, error, status, lastUpdate, refresh } = usePolling(
    (s) => monitoringService.list({
      page, size: PAGE_SIZE, module, decision, riskLevel, attackType, source, search: q || undefined,
      // borne basse recalculée à chaque interrogation : la fenêtre glisse avec le temps
      from: period ? new Date(Date.now() - PERIOD_MS[period]).toISOString() : undefined,
    }, s),
    [filters, page, version],
    { intervalMs: POLL_MS, paused },
  );

  // Nouveaux événements depuis la dernière interrogation (page 1 uniquement) : simple surlignage, jamais de son ni d'animation forte.
  const seen = useRef<Set<string> | null>(null);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  useEffect(() => {
    if (!data) return;
    const ids = data.items.map((e) => e.id);
    if (seen.current && page === 0) setFresh(new Set(ids.filter((i) => !seen.current!.has(i))));
    seen.current = new Set(ids);
  }, [data, page]);
  useEffect(() => {
    seen.current = null;
  }, [JSON.stringify(filters)]); // eslint-disable-line react-hooks/exhaustive-deps

  const reset = (fn: () => void) => { fn(); setPage(0); };
  const activeFilters = useMemo(() => [
    module && ["Guard", GUARD_SHORT[module] ?? module, () => setModule("")],
    decision && ["Décision", DECISION_LABEL[decision], () => setDecision("")],
    riskLevel && ["Risque", SEVERITY_LABEL[riskLevel], () => setRisk("")],
    attackType && ["Catégorie", ATTACK_LABEL[attackType], () => setAttack("")],
  ].filter(Boolean) as [string, string, () => void][], [module, decision, riskLevel, attackType]);

  const [cls, text] = STATUS_TEXT[status];
  return (
    <div className="ds-page">
      <PageHeader
        eyebrow="Opérations de sécurité"
        title="Live Security Monitor"
        lead="Verdicts émis par les Guards sur chaque message, contenu d'outil et action de l'agent. Les filtres sont appliqués côté serveur."
        actions={
          <>
            <Button icon={paused ? Play : Pause} onClick={() => setPaused((p) => !p)} aria-pressed={paused}>{paused ? "Reprendre" : "Mettre en pause"}</Button>
            <Button icon={RefreshCw} onClick={refresh} aria-label="Actualiser maintenant">Actualiser</Button>
          </>
        }
        meta={
          <>
            <span role="status" aria-live="polite" className={`ds-state ${cls}`}><span className={status === "live" ? "ds-dot pulse" : "ds-dot"} aria-hidden="true" />{text}</span>
            {lastUpdate && <span>Dernière mise à jour : {formatTime(new Date(lastUpdate).toISOString())}</span>}
          </>
        }
      />

      <Card flush label="Événements de sécurité">
        <div style={{ padding: "14px 16px", display: "grid", gap: 10, borderBottom: "1px solid var(--ds-line-2)" }}>
          <div className="ds-toolbar">
            <SearchField label="Rechercher un événement" placeholder="Corrélation, outil, code de raison…" value={search} onChange={(v) => reset(() => setSearch(v))} />
            <SelectField label="Guard" value={module} onChange={(v) => reset(() => setModule(v))} options={[["", "Tous"], ["A", "Guard A"], ["B", "Guard B"], ["C", "Guard C"], ["D", "Guard D"], ["ENGINE", "Moteur"]]} />
            <SelectField label="Décision" value={decision} onChange={(v) => reset(() => setDecision(v))} options={[["", "Toutes"], ...Object.entries(DECISION_LABEL)] as [string, string][]} />
            <SelectField label="Risque" value={riskLevel} onChange={(v) => reset(() => setRisk(v))} options={[["", "Tous"], ["high", "Élevé"], ["medium", "Moyen"], ["low", "Faible"]]} />
            <SelectField label="Catégorie" value={attackType} onChange={(v) => reset(() => setAttack(v))} options={[["", "Toutes"], ...Object.entries(ATTACK_LABEL)] as [string, string][]} />
            <SelectField label="Période" value={period} onChange={(v) => reset(() => setPeriod(v))} options={PERIODS} />
            <SelectField label="Source" value={source} onChange={(v) => reset(() => setSource(v as typeof source))} options={[["live", "Activité réelle"], ["simulation", "Simulations"], ["all", "Tout"]]} />
          </div>
          {activeFilters.length > 0 && (
            <div className="ds-toolbar" aria-label="Filtres actifs">
              {activeFilters.map(([k, v, clear]) => (
                <span key={k} className="ds-chip">{k} : {v}<button type="button" aria-label={`Retirer le filtre ${k}`} onClick={() => reset(clear)}><X size={12} /></button></span>
              ))}
              <Button size="sm" variant="ghost" onClick={() => reset(() => { setModule(""); setDecision(""); setRisk(""); setAttack(""); })}>Effacer les filtres</Button>
            </div>
          )}
        </div>

        {error && !data ? <div style={{ padding: 16 }}><ErrorState error={error} onRetry={refresh} /></div>
          : !data ? <div style={{ padding: 16 }}><LoadingBlock rows={6} /></div>
          : data.items.length === 0 ? (
            <EmptyState icon={Radar} title={activeFilters.length || q ? "Aucun événement ne correspond aux filtres" : "Aucun événement sur la période"}>
              Les verdicts apparaissent ici dès que l'agent traite un message dans le Workspace.
            </EmptyState>
          ) : (
            <>
              <TableWrap label="Événements de sécurité">
                <table className="ds-table">
                  <caption className="sr-only">Événements de sécurité, du plus récent au plus ancien</caption>
                  <thead>
                    <tr>
                      <th scope="col">Heure</th>
                      <th scope="col">Guard</th>
                      <th scope="col">Étape</th>
                      <th scope="col">Catégorie</th>
                      <th scope="col">Décision</th>
                      <th scope="col">Risque</th>
                      <th scope="col" className="num">Score</th>
                      <th scope="col">Corrélation</th>
                      <th scope="col"><span className="sr-only">Détail</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((e) => (
                      <tr key={e.id} className="clickable" aria-selected={selected === e.id} onClick={() => setSelected(e.id)}
                        style={fresh.has(e.id) ? { background: "var(--ds-brand-50)" } : undefined}>
                        <td title={e.timestamp}><span className="ds-row-title">{formatTime(e.timestamp)}</span><div className="ds-row-sub">{formatRelative(e.timestamp)}</div></td>
                        <td>{GUARD_SHORT[e.module] ?? e.module}</td>
                        <td className="muted">{STAGE_LABEL[e.stage ?? ""] ?? "—"}{e.toolName ? <div className="ds-row-sub">{e.toolName}</div> : null}</td>
                        <td>{e.attackType === "none" ? <span className="muted">Aucune</span> : ATTACK_LABEL[e.attackType] ?? e.attackType}
                          {e.source === "simulation" && <div><Badge>Simulation</Badge></div>}</td>
                        <td><DecisionBadge decision={e.decision} /></td>
                        <td><RiskBadge level={e.riskLevel} /></td>
                        <td className="num">{formatNumber(e.score, 2)}</td>
                        <td className="mono" title={e.correlationId ?? undefined}>{shortId(e.correlationId)}</td>
                        <td><Button size="sm" variant="ghost" onClick={(ev) => { ev.stopPropagation(); setSelected(e.id); }} aria-label={`Voir l'événement ${e.id}`}>Détails</Button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
              <Pagination page={data.page} size={data.size} total={data.total} onGoto={setPage} label="événement(s)" />
            </>
          )}
        {error && data ? <div style={{ padding: "0 16px 16px" }}><ErrorState error={error} onRetry={refresh} title="Connexion perdue : les dernières données valides restent affichées." /></div> : null}
      </Card>

      {selected && <EventDrawer key={selected} id={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
