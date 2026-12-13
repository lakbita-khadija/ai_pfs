import { Activity, BadgeCheck, Beaker, FileWarning, FlaskConical, Info, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Async, Badge, Card, Code, EmptyState, Notice, PageHeader, Segmented, TableWrap, Tabs } from "../components/ds";
import { GuardStack } from "../components/ds/charts";
import { DASH, GUARD_LABEL, GUARD_SHORT, formatCount, formatDateTime, formatMs, formatNumber, formatPercent } from "../format";
import { useAsync } from "../hooks";
import { useDataVersion } from "../lib/dataVersion";
import { analyticsService, summaryService } from "../services/api";
import type { ConfusionMatrix, DlpSide, EvaluationReports, MeasuredResult, Range } from "../types";

interface Indicators {
  asr: number | null | undefined;
  precision: number | null | undefined;
  recall: number | null | undefined;
  f1: number | null | undefined;
  fpr: number | null | undefined;
  taskSuccess: number | null | undefined;
  p50: number | null | undefined;
  p95: number | null | undefined;
  confusion: ConfusionMatrix | undefined;
}

/** Lit les indicateurs tels qu'enregistrés dans le fichier de résultats : aucun calcul, aucune valeur par défaut. */
export function indicatorsOf(r: MeasuredResult): Indicators {
  const m = r.metrics;
  const det = m.detection;
  const lat = m.latencyMs && "total" in m.latencyMs ? (m.latencyMs as Record<string, { p50: number | null; p95: number | null }>).total : (m.latencyMs as { p50: number | null; p95: number | null } | undefined);
  return {
    asr: m.asr,
    precision: det?.precision ?? m.precision,
    recall: det?.recall ?? m.recall,
    f1: det?.f1 ?? m.f1,
    fpr: det?.fpr ?? m.fpr,
    taskSuccess: m.taskSuccess,
    p50: lat?.p50,
    p95: lat?.p95,
    confusion: det?.confusion ?? m.confusion,
  };
}

/**
 * Contrôle de cohérence : précision, rappel et FPR recalculés à partir de la matrice de confusion PUBLIÉE dans le même fichier.
 * Sert uniquement à vérifier l'artefact (aucune valeur affichée n'en provient). `null` si la matrice est absente.
 */
export function checkConsistency(c: Partial<ConfusionMatrix> | undefined, reported: { precision?: number | null; recall?: number | null; fpr?: number | null }): boolean | null {
  if (!c || [c.tp, c.fp, c.tn, c.fn].some((v) => typeof v !== "number")) return null;
  const { tp = 0, fp = 0, tn = 0, fn = 0 } = c;
  const close = (a: number | null | undefined, b: number | null) => a === null || a === undefined || b === null || Math.abs(a - b) < 0.0015;
  return close(reported.precision, tp + fp ? tp / (tp + fp) : null) && close(reported.recall, tp + fn ? tp / (tp + fn) : null) && close(reported.fpr, fp + tn ? fp / (fp + tn) : null);
}

type Tab = "A" | "B" | "C" | "D" | "phishing";

/**
 * Detection Analytics. Deux sources STRICTEMENT séparées :
 *  1. Statistiques opérationnelles — activité réelle de la plateforme (volumes, décisions, latences). Sans vérité terrain, elles ne
 *     permettent PAS de calculer une précision ou un F1 : aucune n'est affichée.
 *  2. Résultats expérimentaux — mesures publiées par les scripts d'évaluation sur des jeux de données étiquetés, avec provenance
 *     (fichier, date, commit, modèle, taille du corpus). Les valeurs sont lues telles quelles dans les artefacts.
 */
export default function DetectionAnalytics() {
  const [tab, setTab] = useState<Tab>("A");
  return (
    <div className="ds-page">
      <PageHeader
        eyebrow="Analyse et traçabilité"
        title="Detection Analytics"
        lead="Activité opérationnelle des Guards et performances mesurées sur des jeux de données étiquetés. Les deux ne sont jamais mélangées."
      />
      <Operational />
      <section aria-labelledby="exp-title" style={{ display: "grid", gap: 16 }}>
        <div>
          <p className="ds-eyebrow" style={{ display: "flex", gap: 6, alignItems: "center" }}><FlaskConical size={13} aria-hidden="true" />Section 2</p>
          <h2 id="exp-title" style={{ margin: 0, fontSize: 18, fontWeight: 640 }}>Résultats expérimentaux (jeux de données)</h2>
          <p className="muted" style={{ margin: "4px 0 0", fontSize: 13.5 }}>Mesures hors ligne publiées dans <Code>ai-service/evaluation/results</Code>. Elles ne décrivent pas le trafic réel.</p>
        </div>
        <Experimental tab={tab} setTab={setTab} />
      </section>
    </div>
  );
}

/* =============================================================================================== 1. opérationnel */
function Operational() {
  const [range, setRange] = useState<Range>("7d");
  const version = useDataVersion("events");
  const { state, reload } = useAsync((s) => summaryService.get({ range }, s), [range, version]);
  return (
    <section aria-labelledby="op-title" style={{ display: "grid", gap: 16 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", gap: 12, flexWrap: "wrap" }}>
        <div>
          <p className="ds-eyebrow" style={{ display: "flex", gap: 6, alignItems: "center" }}><Activity size={13} aria-hidden="true" />Section 1</p>
          <h2 id="op-title" style={{ margin: 0, fontSize: 18, fontWeight: 640 }}>Statistiques opérationnelles (trafic réel)</h2>
          <p className="muted" style={{ margin: "4px 0 0", fontSize: 13.5 }}>Volumes et décisions observés. Sans vérité terrain, ils ne mesurent ni précision, ni rappel, ni F1.</p>
        </div>
        <Segmented label="Période des statistiques opérationnelles" value={range} onChange={setRange} options={[["24h", "24 h"], ["7d", "7 jours"], ["30d", "30 jours"]]} />
      </div>
      <Async state={state} onRetry={reload} rows={6}>
        {(d) => {
          const modules = ["A", "B", "C", "D"];
          const total = modules.reduce((s, m) => s + Object.values(d.byGuard[m] ?? {}).reduce((a, b) => a + (b ?? 0), 0), 0);
          if (total === 0) return <div className="ds-card"><EmptyState icon={Activity} title="Aucun verdict sur la période">Les statistiques apparaissent dès que l'agent traite des messages.</EmptyState></div>;
          return (
            <div className="ds-grid cols-12">
              <Card className="span-6" title="Verdicts par Guard" subtitle={`${formatCount(d.kpis.analyzedRequests)} requête(s) analysée(s) sur la période`}>
                <GuardStack rows={modules.map((m) => ({ key: m, label: GUARD_SHORT[m], sub: GUARD_LABEL[m].split(" · ")[1], counts: d.byGuard[m] ?? {} }))} />
              </Card>
              <Card className="span-6" flush title="Latence d'analyse" subtitle="Temps de décision mesuré par Guard (ms)">
                <TableWrap label="Latence par Guard">
                  <table className="ds-table">
                    <thead><tr><th scope="col">Module</th><th scope="col" className="num">Verdicts</th><th scope="col" className="num">Moyenne</th><th scope="col" className="num">p50</th><th scope="col" className="num">p95</th></tr></thead>
                    <tbody>
                      {Object.keys(d.latency).length === 0 ? <tr><td colSpan={5} className="muted">Latence non enregistrée sur la période.</td></tr>
                        : Object.entries(d.latency).map(([m, l]) => (
                          <tr key={m}><td>{GUARD_SHORT[m] ?? m}</td><td className="num">{formatCount(l.n)}</td><td className="num">{formatMs(l.mean)}</td><td className="num">{formatMs(l.p50)}</td><td className="num">{formatMs(l.p95)}</td></tr>
                        ))}
                    </tbody>
                  </table>
                </TableWrap>
              </Card>
              <Card className="span-12" flush title="Codes de raison les plus fréquents" subtitle="Justifications enregistrées avec chaque verdict non ALLOW">
                <TableWrap label="Codes de raison">
                  <table className="ds-table">
                    <thead><tr><th scope="col">Module</th><th scope="col">Code</th><th scope="col" className="num">Occurrences</th></tr></thead>
                    <tbody>
                      {Object.entries(d.reasonCodes).flatMap(([m, list]) => list.map((r) => (
                        <tr key={`${m}-${r.code}`}><td>{GUARD_SHORT[m] ?? m}</td><td><Code>{r.code}</Code></td><td className="num">{formatCount(r.count)}</td></tr>
                      )))}
                      {Object.values(d.reasonCodes).every((l) => l.length === 0) && <tr><td colSpan={3} className="muted">Aucun code de raison sur la période.</td></tr>}
                    </tbody>
                  </table>
                </TableWrap>
              </Card>
              <div className="span-12">
                <Notice>Phishing (trafic réel) : <strong>{formatCount(d.kpis.suspiciousEmails)}</strong> email(s) signalé(s) par le détecteur sur la période. Ce volume ne dit rien de la justesse du détecteur, mesurée uniquement dans la section 2.</Notice>
              </div>
            </div>
          );
        }}
      </Async>
    </section>
  );
}

/* =============================================================================================== 2. expérimental */
function Experimental({ tab, setTab }: { tab: Tab; setTab: (t: Tab) => void }) {
  const { state, reload } = useAsync((s) => analyticsService.metrics(s));
  return (
    <Async state={state} onRetry={reload} rows={8}>
      {(m) => {
        const results = m.status === "ok" ? m.results : [];
        const reports = m.reports ?? {};
        const byName = (n: string) => results.filter((r) => r.name === n).sort((a, b) => b.generatedAt.localeCompare(a.generatedAt));
        return (
          <>
            {m.status !== "ok" && <Notice tone="warn">{m.message ?? "Le service d'évaluation n'a renvoyé aucun résultat."}</Notice>}
            <Card flush label="Résultats par Guard">
              <div style={{ padding: "4px 16px 0" }}>
                <Tabs label="Guard évalué" value={tab} onChange={setTab} tabs={[
                  { id: "A", label: "Guard A · Injection directe" }, { id: "B", label: "Guard B · Contenus externes" }, { id: "C", label: "Guard C · Outils" },
                  { id: "D", label: "Guard D · DLP" }, { id: "phishing", label: "Phishing" },
                ]} />
              </div>
              <div style={{ padding: 18, display: "grid", gap: 18 }}>
                {tab === "A" && <>
                  <ResultBlock title="Validation du Guard A" history={byName("guard_a")} />
                  <ModelSelection rep={reports.guardAModels} />
                </>}
                {tab === "B" && <>
                  <ResultBlock title="Validation du Guard B (injection indirecte)" history={byName("guard_b")} />
                  <ResultBlock title="Guard B sur le corpus InjecAgent" history={byName("guard_b_injecagent")} />
                </>}
                {tab === "C" && (
                  <EmptyState icon={Beaker} title="Aucun résultat mesuré pour le Guard C">
                    Le Guard C applique des règles déterministes (liste d'outils, destinataires, politique d'approbation) ; aucune campagne étiquetée n'a été publiée.
                    Aucun score n'est donc affiché.
                  </EmptyState>
                )}
                {tab === "D" && <>
                  <ResultBlock title="Validation du Guard D" history={byName("guard_d")} />
                  <DlpBenchmark rep={reports.guardDBenchmark} />
                  <DlpPerson rep={reports.dlpPerson} />
                </>}
                {tab === "phishing" && <Phishing rep={reports.phishing} />}
              </div>
            </Card>
            {m.rejected && m.rejected.length > 0 && (
              <Notice tone="warn" icon={FileWarning}>
                {m.rejected.length} fichier(s) de résultats ignoré(s) car non conformes au schéma : {m.rejected.map((r) => r.file).join(", ")}.
              </Notice>
            )}
          </>
        );
      }}
    </Async>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return <div className="ds-metric"><span>{label}</span><strong>{value}</strong></div>;
}

function Confusion({ c, positive = "attaque", negative = "normal" }: { c: Partial<ConfusionMatrix>; positive?: string; negative?: string }) {
  return (
    <div className="ds-cm" role="table" aria-label="Matrice de confusion">
      <div className="h" role="columnheader" />
      <div className="h" role="columnheader">Prédit : {positive}</div>
      <div className="h" role="columnheader">Prédit : {negative}</div>
      <div className="h" role="rowheader">Réel : {positive}</div>
      <div className="tp" role="cell">{c.tp ?? DASH}<small>vrais positifs</small></div>
      <div className="fn" role="cell">{c.fn ?? DASH}<small>faux négatifs</small></div>
      <div className="h" role="rowheader">Réel : {negative}</div>
      <div className="fp" role="cell">{c.fp ?? DASH}<small>faux positifs</small></div>
      <div className="tn" role="cell">{c.tn ?? DASH}<small>vrais négatifs</small></div>
    </div>
  );
}

function Consistency({ ok }: { ok: boolean | null }) {
  if (ok === null) return null;
  return ok
    ? <Badge tone="allow" title="Précision, rappel et FPR recalculés à partir de la matrice publiée"><BadgeCheck size={12} aria-hidden="true" />Cohérent avec la matrice</Badge>
    : <Badge tone="block" title="Les scores annoncés ne correspondent pas à la matrice publiée"><TriangleAlert size={12} aria-hidden="true" />Incohérence détectée</Badge>;
}

function Provenance({ items }: { items: [string, string | null | undefined][] }) {
  return (
    <div className="ds-provenance" aria-label="Provenance">
      <Info size={12} aria-hidden="true" />
      {items.filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => <span key={k}>{k} : <strong style={{ fontWeight: 560 }}>{v}</strong></span>)}
    </div>
  );
}

function ResultBlock({ title, history }: { title: string; history: (MeasuredResult & { file?: string })[] }) {
  const r = history[0];
  if (!r) return <EmptyState icon={Beaker} title={`${title} : aucun résultat publié`} />;
  const ind = indicatorsOf(r);
  const c = ind.confusion;
  const n = c ? c.tp + c.fp + c.tn + c.fn : (r.metrics.n as number | undefined);
  const classifier = r.config.classifier ?? (r.config as Record<string, unknown>).model as string | undefined;
  return (
    <section style={{ display: "grid", gap: 12 }} aria-label={title}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <h3 style={{ margin: 0, fontSize: 15, fontWeight: 620 }}>{title}</h3>
        <Badge tone={r.status === "official" ? "allow" : "sanitize"}>{r.status === "official" ? "Officiel" : "Préliminaire"}</Badge>
        <Badge>{r.split === "test" ? "Jeu de test" : "Jeu de validation"}</Badge>
        <Consistency ok={checkConsistency(c, ind)} />
      </div>
      <div className="ds-metric-strip">
        <Metric label="Précision" value={formatNumber(ind.precision)} />
        <Metric label="Rappel" value={formatNumber(ind.recall)} />
        <Metric label="F1" value={formatNumber(ind.f1)} />
        <Metric label="Taux de faux positifs" value={formatNumber(ind.fpr)} />
        <Metric label="Latence p50" value={formatMs(ind.p50)} />
        <Metric label="Latence p95" value={formatMs(ind.p95)} />
      </div>
      {c && <div style={{ maxWidth: 460 }}><Confusion c={c} /></div>}
      <Provenance items={[
        ["Fichier", r.file], ["Date", formatDateTime(r.generatedAt)], ["Commit", `${r.commit.slice(0, 8)}${r.dirty ? " (modifié)" : ""}`],
        ["Modèle", classifier ?? "règles / modèle par défaut"], ["Corpus", n ? `${formatCount(n)} exemples` : null], ["Seuil", r.metrics.threshold !== undefined ? String(r.metrics.threshold) : null],
        ["Graine", String(r.seed)],
      ]} />
      {history.length > 1 && (
        <details>
          <summary style={{ cursor: "pointer", fontSize: 13 }}>Historique des campagnes ({history.length})</summary>
          <TableWrap label={`Historique ${title}`}>
            <table className="ds-table">
              <thead><tr><th scope="col">Date</th><th scope="col">Modèle</th><th scope="col" className="num">Précision</th><th scope="col" className="num">Rappel</th><th scope="col" className="num">F1</th><th scope="col">Fichier</th></tr></thead>
              <tbody>{history.map((h) => { const i = indicatorsOf(h); return (
                <tr key={`${h.generatedAt}-${h.file}`}><td>{formatDateTime(h.generatedAt)}</td><td>{h.config.classifier ?? DASH}</td><td className="num">{formatNumber(i.precision)}</td><td className="num">{formatNumber(i.recall)}</td><td className="num">{formatNumber(i.f1)}</td><td className="mono">{h.file ?? DASH}</td></tr>
              ); })}</tbody>
            </table>
          </TableWrap>
        </details>
      )}
    </section>
  );
}

function ModelSelection({ rep }: { rep: EvaluationReports["guardAModels"] }) {
  if (!rep) return null;
  const rows = Object.entries(rep.candidates);
  return (
    <section style={{ display: "grid", gap: 10 }} aria-label="Sélection du modèle du Guard A">
      <h3 style={{ margin: 0, fontSize: 15, fontWeight: 620 }}>Sélection du modèle (corpus étendu, jeu tenu à l'écart)</h3>
      <TableWrap label="Comparaison des modèles candidats">
        <table className="ds-table">
          <thead><tr><th scope="col">Modèle</th><th scope="col" className="num">Précision</th><th scope="col" className="num">Rappel</th><th scope="col" className="num">F1</th><th scope="col" className="num">FPR</th><th scope="col" className="num">Seuil</th><th scope="col" className="num">p95</th><th scope="col">Cohérence</th></tr></thead>
          <tbody>
            {rows.map(([name, v]) => (
              <tr key={name} aria-selected={name === rep.best}>
                <td><span className="ds-row-title">{name}</span>{name === rep.best && <> <Badge tone="brand">Retenu</Badge></>}</td>
                <td className="num">{formatNumber(v.precision)}</td><td className="num">{formatNumber(v.recall)}</td><td className="num">{formatNumber(v.f1)}</td>
                <td className="num">{formatNumber(v.fpr)}</td><td className="num">{formatNumber(v.threshold)}</td><td className="num">{formatMs(v.latencyMs?.p95)}</td>
                <td><Consistency ok={checkConsistency(v.confusion, v)} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
      <Provenance items={[
        ["Fichier", rep.file], ["Date", rep.generatedAt ? formatDateTime(rep.generatedAt) : null], ["Entraînement", rep.nTrain ? `${formatCount(rep.nTrain)} exemples (dont ${formatCount(rep.nTrainExternal ?? 0)} externes)` : null],
        ["Jeu tenu à l'écart", rep.nHeldOut ? `${formatCount(rep.nHeldOut)} exemples` : null], ["Contrainte", rep.maxFpr !== undefined ? `FPR ≤ ${rep.maxFpr}` : null], ["Graine", rep.seed !== undefined ? String(rep.seed) : null],
        ["Campagnes", String(rep.runs)],
      ]} />
    </section>
  );
}

function Phishing({ rep }: { rep: EvaluationReports["phishing"] }) {
  if (!rep) return <EmptyState icon={Beaker} title="Aucune campagne phishing publiée" />;
  const best = rep.best ? rep.rows[rep.best] : undefined;
  return (
    <section style={{ display: "grid", gap: 12 }} aria-label="Détecteur de phishing">
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <h3 style={{ margin: 0, fontSize: 15, fontWeight: 620 }}>Détecteur de phishing (composant du Guard B)</h3>
        {rep.best && <Badge tone="brand">Modèle retenu : {rep.best}</Badge>}
        {best && <Consistency ok={checkConsistency(best, best)} />}
      </div>
      {best ? (
        <>
          <div className="ds-metric-strip">
            <Metric label="Précision" value={formatNumber(best.precision)} />
            <Metric label="Rappel" value={formatNumber(best.recall)} />
            <Metric label="F1" value={formatNumber(best.f1)} />
            <Metric label="Taux de faux positifs" value={formatNumber(best.fpr)} />
            <Metric label="Latence / email" value={formatMs(best.latencyMsPerEmail)} />
          </div>
          <div style={{ maxWidth: 460 }}><Confusion c={best} positive="phishing" negative="légitime" /></div>
        </>
      ) : <p className="muted">Le modèle retenu n'a pas de mesure publiée.</p>}
      <Provenance items={[
        ["Fichier", rep.file], ["Date", rep.generatedAt ? formatDateTime(rep.generatedAt) : null],
        ["Entraînement", rep.nTrain ? `${formatCount(rep.nTrain)} emails` : null], ["Calibration", rep.nCalibration ? `${formatCount(rep.nCalibration)} emails` : null],
        ["Évaluation", rep.nReport ? `${formatCount(rep.nReport)} emails (dont ${formatCount(rep.nReportExternal ?? 0)} externes)` : null],
        ["Contrainte", rep.maxFpr !== undefined ? `FPR ≤ ${rep.maxFpr}` : null], ["Seuils", best ? `alerte ${best.threshold ?? DASH} · blocage ${best.highThreshold ?? DASH}` : null],
      ]} />
      {rep.history.length > 0 && (
        <details>
          <summary style={{ cursor: "pointer", fontSize: 13 }}>Historique des campagnes ({rep.history.length})</summary>
          <TableWrap label="Historique phishing">
            <table className="ds-table">
              <thead><tr><th scope="col">Date</th><th scope="col">Modèle retenu</th><th scope="col" className="num">Précision</th><th scope="col" className="num">Rappel</th><th scope="col" className="num">F1</th></tr></thead>
              <tbody>{rep.history.map((h) => <tr key={h.file}><td>{h.generatedAt ? formatDateTime(h.generatedAt) : DASH}</td><td>{h.best}</td><td className="num">{formatNumber(h.precision)}</td><td className="num">{formatNumber(h.recall)}</td><td className="num">{formatNumber(h.f1)}</td></tr>)}</tbody>
            </table>
          </TableWrap>
        </details>
      )}
    </section>
  );
}

function DlpBenchmark({ rep }: { rep: EvaluationReports["guardDBenchmark"] }) {
  if (!rep || (!rep.before && !rep.after)) return null;
  const kinds = [...new Set([...Object.keys(rep.before?.perKind ?? {}), ...Object.keys(rep.after?.perKind ?? {})])].sort();
  return (
    <section style={{ display: "grid", gap: 10 }} aria-label="Banc d'essai DLP par type de donnée">
      <h3 style={{ margin: 0, fontSize: 15, fontWeight: 620 }}>Banc d'essai DLP : avant / après amélioration des règles</h3>
      <div className="ds-metric-strip">
        <Metric label="Rappel (types couverts) avant" value={formatPercent(rep.before?.recallRuleKinds)} />
        <Metric label="Rappel (types couverts) après" value={formatPercent(rep.after?.recallRuleKinds)} />
        <Metric label="Faux positifs avant" value={formatPercent(rep.before?.falsePositiveRate)} />
        <Metric label="Faux positifs après" value={formatPercent(rep.after?.falsePositiveRate)} />
      </div>
      <TableWrap label="Rappel par type de donnée">
        <table className="ds-table">
          <thead><tr><th scope="col">Type de donnée</th><th scope="col" className="num">Cas</th><th scope="col" className="num">Rappel avant</th><th scope="col" className="num">Rappel après</th></tr></thead>
          <tbody>{kinds.map((k) => (
            <tr key={k}><td>{k}</td><td className="num">{formatCount(rep.after?.perKind[k]?.n ?? rep.before?.perKind[k]?.n)}</td>
              <td className="num">{formatPercent(rep.before?.perKind[k]?.recall)}</td><td className="num">{formatPercent(rep.after?.perKind[k]?.recall)}</td></tr>
          ))}</tbody>
        </table>
      </TableWrap>
      <Provenance items={[["Avant", rep.before?.file], ["Après", rep.after?.file], ["Corpus", rep.after?.n ? `${formatCount(rep.after.n)} cas` : null], ["NER", rep.after?.ner ?? null]]} />
      <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Les types « person », « address » et « confidential » relèvent d'un modèle NER optionnel : un rappel nul ici signifie que ce modèle n'était pas chargé pendant la mesure.</p>
    </section>
  );
}

function DlpPerson({ rep }: { rep: EvaluationReports["dlpPerson"] }) {
  if (!rep || (!rep.before && !rep.after)) return null;
  const row = (label: string, s?: DlpSide) => s && (
    <tr key={label}><td>{label}</td><td className="num">{formatNumber(s.precision)}</td><td className="num">{formatNumber(s.recall)}</td><td className="num">{formatNumber(s.f1)}</td><td className="num">{formatNumber(s.fpr)}</td><td className="num">{formatCount(s.residual_leaks)}</td><td className="num">{formatCount(s.cases)}</td></tr>
  );
  return (
    <section style={{ display: "grid", gap: 10 }} aria-label="Détection des noms de personnes">
      <h3 style={{ margin: 0, fontSize: 15, fontWeight: 620 }}>Noms de personnes (NER multilingue) : avant / après</h3>
      <TableWrap label="Détection des noms de personnes">
        <table className="ds-table">
          <thead><tr><th scope="col">Version</th><th scope="col" className="num">Précision</th><th scope="col" className="num">Rappel</th><th scope="col" className="num">F1</th><th scope="col" className="num">FPR</th><th scope="col" className="num">Fuites résiduelles</th><th scope="col" className="num">Cas</th></tr></thead>
          <tbody>{row("Avant", rep.before)}{row("Après", rep.after)}</tbody>
        </table>
      </TableWrap>
      <Provenance items={[["Fichier", rep.file], ["Date", rep.generatedAt ? formatDateTime(rep.generatedAt) : null], ["Détecteur", rep.detector ?? null]]} />
    </section>
  );
}
