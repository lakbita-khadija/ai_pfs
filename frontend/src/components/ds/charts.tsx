/**
 * Graphiques du tableau de bord. Palette validée (scripts/validate_palette du skill dataviz) : décisions ALLOW #16865B,
 * SANITIZE #D97706, CONFIRM #3B6FE0, BLOCK #DC3545 — séparation CVD limite, donc chaque série porte aussi un libellé texte
 * (légende + valeurs) et chaque graphique propose une vue tableau. Une série = une entité : la couleur ne change pas avec le filtre.
 */
import { useState, type ReactNode } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { DECISION_LABEL, formatCount } from "../../format";

export const DECISION_COLOR: Record<string, string> = { ALLOW: "#16865B", SANITIZE: "#D97706", CONFIRM: "#3B6FE0", BLOCK: "#DC3545" };
export const DECISIONS = ["ALLOW", "SANITIZE", "CONFIRM", "BLOCK"] as const;
export const SERIES_COLOR = { requests: "#7652C7", threats: "#DC3545" };

const pct = (v: number, total: number) => (total > 0 ? `${((v / total) * 100).toFixed(v / total < 0.1 && v > 0 ? 1 : 0)} %` : "—");

/** Vue tableau repliable : les valeurs exactes de chaque graphique, lisibles sans couleur. */
export function DataTable({ caption, head, rows }: { caption: string; head: string[]; rows: (string | number)[][] }) {
  const [open, setOpen] = useState(false);
  return (
    <div style={{ marginTop: 10 }}>
      <button type="button" className="ds-btn ghost sm" style={{ marginLeft: -10 }} aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        {open ? "Masquer les données" : "Afficher les données"}
      </button>
      {open && (
        <div className="ds-table-wrap" style={{ marginTop: 6, maxHeight: 260, overflowY: "auto" }}>
          <table className="ds-table">
            <caption className="sr-only">{caption}</caption>
            <thead><tr>{head.map((h, i) => <th key={h} scope="col" className={i > 0 ? "num" : undefined}>{h}</th>)}</tr></thead>
            <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} className={j > 0 ? "num" : undefined}>{typeof c === "number" ? formatCount(c) : c}</td>)}</tr>)}</tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function TooltipBox({ title, rows }: { title: string; rows: { label: string; color: string; value: number }[] }) {
  return (
    <div className="ds-tooltip">
      <strong>{title}</strong>
      {rows.map((r) => (
        <div key={r.label}><span><i style={{ width: 8, height: 8, borderRadius: 2, background: r.color, display: "inline-block" }} />{r.label}</span><b>{formatCount(r.value)}</b></div>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------ évolution temporelle */
export interface TimelinePoint { bucket: string; requests: number; threats: number }

export function TimelineChart({ data, bucket, timeZone }: { data: TimelinePoint[]; bucket: "hour" | "day"; timeZone?: string }) {
  const fmt = (iso: string) => {
    const d = new Date(iso);
    const opts: Intl.DateTimeFormatOptions = bucket === "hour" ? { hour: "2-digit", minute: "2-digit" } : { day: "2-digit", month: "short" };
    try {
      return new Intl.DateTimeFormat("fr-FR", { ...opts, timeZone }).format(d);
    } catch {
      return new Intl.DateTimeFormat("fr-FR", opts).format(d);
    }
  };
  const fmtLong = (iso: string) => {
    try {
      return new Intl.DateTimeFormat("fr-FR", { dateStyle: "medium", timeStyle: bucket === "hour" ? "short" : undefined, timeZone }).format(new Date(iso));
    } catch {
      return iso;
    }
  };
  const series = [
    { key: "requests" as const, label: "Requêtes analysées", color: SERIES_COLOR.requests },
    { key: "threats" as const, label: "Menaces détectées", color: SERIES_COLOR.threats },
  ];
  return (
    <div>
      <div className="ds-legend" aria-hidden="true">
        {series.map((s) => <span key={s.key}><i style={{ background: s.color, height: 3, borderRadius: 2 }} />{s.label}</span>)}
      </div>
      <div className="ds-chart" style={{ height: 240 }} role="img" aria-label={`Évolution des requêtes et des menaces, ${data.length} intervalles`}>
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 12, right: 8, bottom: 0, left: -18 }}>
            <CartesianGrid vertical={false} strokeDasharray="0" />
            <XAxis dataKey="bucket" tickFormatter={fmt} tickLine={false} axisLine={false} minTickGap={24} />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} width={44} />
            <Tooltip cursor={{ stroke: "#9675D4", strokeWidth: 1 }}
              content={({ active, payload, label }) => active && payload?.length ? (
                <TooltipBox title={fmtLong(String(label))} rows={series.map((s) => ({ label: s.label, color: s.color, value: Number(payload.find((p) => p.dataKey === s.key)?.value ?? 0) }))} />
              ) : null} />
            {series.map((s) => (
              <Line key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2} dot={false}
                activeDot={{ r: 4, strokeWidth: 2, stroke: "#fff" }} isAnimationActive={false} />
            ))}
          </LineChart>
        </ResponsiveContainer>
      </div>
      <DataTable caption="Évolution par intervalle" head={["Intervalle", "Requêtes", "Menaces"]} rows={data.map((p) => [fmtLong(p.bucket), p.requests, p.threats])} />
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------ répartition des décisions */
export function DecisionDonut({ counts, centerLabel = "requêtes", countsOnly = false }: { countsOnly?: boolean; counts: Partial<Record<string, number>>; centerLabel?: string }) {
  return <Donut label="Décisions finales" centerLabel={centerLabel} countsOnly={countsOnly} rows={DECISIONS.map((d) => ({ key: d, label: DECISION_LABEL[d], value: counts[d] ?? 0, color: DECISION_COLOR[d] }))} />;
}

/** Anneau de répartition : chaque part est aussi écrite en toutes lettres, avec sa valeur et sa proportion. */
export function Donut({ rows, label, centerLabel, countsOnly = false }: { rows: { key: string; label: string; value: number; color: string }[]; label: string; centerLabel: string; countsOnly?: boolean }) {
  const total = rows.reduce((s, r) => s + r.value, 0);
  return (
    <div className="ds-donut-wrap">
      <div style={{ position: "relative", width: 150, height: 150 }} role="img" aria-label={`${label} : ${rows.map((r) => `${r.label} ${r.value}`).join(", ")}`}>
        <ResponsiveContainer width={150} height={150}>
          <PieChart>
            <Pie data={rows.filter((r) => r.value > 0)} dataKey="value" nameKey="label" innerRadius={54} outerRadius={72} paddingAngle={0} stroke="var(--ds-surface)" strokeWidth={3} isAnimationActive={false}>
              {rows.filter((r) => r.value > 0).map((r) => <Cell key={r.key} fill={r.color} />)}
            </Pie>
            <Tooltip content={({ active, payload }) => active && payload?.length ? (
              <TooltipBox title={String(payload[0].name)} rows={[{ label: countsOnly ? centerLabel : pct(Number(payload[0].value), total), color: String((payload[0].payload as { color: string }).color), value: Number(payload[0].value) }]} />
            ) : null} />
          </PieChart>
        </ResponsiveContainer>
        <div className="ds-donut-center"><div><strong>{formatCount(total)}</strong><small>{centerLabel}</small></div></div>
      </div>
      <div className="ds-legend-table">
        {rows.map((r) => (
          <div key={r.key} style={countsOnly ? { gridTemplateColumns: "12px minmax(0, 1fr) auto" } : undefined}>
            <i style={{ background: r.color }} aria-hidden="true" /><span>{r.label}</span>
            <b>{formatCount(r.value)}</b>{!countsOnly && <em>{pct(r.value, total)}</em>}
          </div>
        ))}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------ volume par jour */
/** Une seule série : une seule couleur, pas de légende (le titre de la carte la nomme). */
export function DailyBars({ data, unit, height = 168 }: { data: { day: string; value: number }[]; unit: string; height?: number }) {
  const fmt = (iso: string, long = false) => new Intl.DateTimeFormat("fr-FR", long ? { dateStyle: "full" } : { weekday: "short", day: "numeric" }).format(new Date(`${iso}T12:00:00`));
  const weekday = (iso: string) => new Intl.DateTimeFormat("fr-FR", { weekday: "short" }).format(new Date(`${iso}T12:00:00`)).replace(".", "");
  return (
    <div>
      <div className="ds-chart" style={{ height }} role="img" aria-label={`${unit} par jour : ${data.map((d) => `${fmt(d.day)} ${d.value}`).join(", ")}`}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 4, bottom: 0, left: -22 }} barCategoryGap="38%">
            <CartesianGrid vertical={false} />
            {/* Deux lignes (jour, quantième) : sept libellés tiennent sans se toucher dans une carte étroite. */}
            <XAxis dataKey="day" height={36} tickLine={false} axisLine={false} interval={0} tick={({ x, y, payload }: { x?: number | string; y?: number | string; payload?: { value: string } }) => (
              <text x={x} y={Number(y) + 6} textAnchor="middle" className="recharts-text">
                <tspan x={x} dy="0.5em">{payload ? weekday(payload.value) : ""}</tspan>
                <tspan x={x} dy="1.25em">{payload ? Number(payload.value.slice(8, 10)) : ""}</tspan>
              </text>)} />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} width={44} tickCount={4} />
            <Tooltip cursor={{ fill: "var(--ds-brand-50)" }} content={({ active, payload, label }) => active && payload?.length
              ? <TooltipBox title={fmt(String(label), true)} rows={[{ label: unit, color: SERIES_COLOR.requests, value: Number(payload[0].value) }]} /> : null} />
            <Bar dataKey="value" fill={SERIES_COLOR.requests} radius={[4, 4, 0, 0]} maxBarSize={28} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <DataTable caption={`${unit} par jour`} head={["Jour", unit]} rows={data.map((d) => [fmt(d.day, true), d.value])} />
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------ barres horizontales */
export function BarList({ rows, empty }: { rows: { key: string; label: ReactNode; sub?: ReactNode; value: number; color?: string }[]; empty?: ReactNode }) {
  const max = Math.max(0, ...rows.map((r) => r.value));
  if (rows.length === 0 || max === 0) return <>{empty ?? <p className="muted" style={{ margin: 0, fontSize: 13 }}>Aucune donnée sur la période.</p>}</>;
  return (
    <div className="ds-bars">
      {rows.map((r) => (
        <div className="ds-bar-row" key={r.key}>
          <span className="label">{r.label}{r.sub && <small>{r.sub}</small>}</span>
          <span className="ds-bar-track" aria-hidden="true">{r.value > 0 && <span className="ds-bar-fill" style={{ width: `${(r.value / max) * 100}%`, background: r.color }} />}</span>
          <span className="value">{formatCount(r.value)}</span>
        </div>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------ décisions par Guard (barres empilées) */
export function GuardStack({ rows }: { rows: { key: string; label: string; sub?: string; counts: Partial<Record<string, number>> }[] }) {
  return (
    <div>
      <div className="ds-legend" style={{ marginBottom: 12 }}>
        {DECISIONS.map((d) => <span key={d}><i style={{ background: DECISION_COLOR[d] }} aria-hidden="true" />{DECISION_LABEL[d]}</span>)}
      </div>
      <div className="ds-bars">
        {rows.map((r) => {
          const total = DECISIONS.reduce((s, d) => s + (r.counts[d] ?? 0), 0);
          return (
            <div className="ds-bar-row" key={r.key}>
              <span className="label">{r.label}{r.sub && <small>{r.sub}</small>}</span>
              <span className="ds-stack" role="img" aria-label={`${r.label} : ${DECISIONS.map((d) => `${DECISION_LABEL[d]} ${r.counts[d] ?? 0}`).join(", ")}`}>
                {total > 0 && DECISIONS.filter((d) => (r.counts[d] ?? 0) > 0).map((d) => (
                  <span key={d} title={`${DECISION_LABEL[d]} : ${r.counts[d]}`} style={{ width: `${((r.counts[d] ?? 0) / total) * 100}%`, background: DECISION_COLOR[d] }} />
                ))}
              </span>
              <span className="value">{formatCount(total)}</span>
            </div>
          );
        })}
      </div>
      <DataTable caption="Décisions par Guard" head={["Guard", ...DECISIONS.map((d) => DECISION_LABEL[d])]} rows={rows.map((r) => [r.label, ...DECISIONS.map((d) => r.counts[d] ?? 0)])} />
    </div>
  );
}
