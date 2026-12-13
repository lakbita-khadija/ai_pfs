/**
 * Composants du design system AgentShield (classes `ds-*` de styles/ds.css). Règles communes :
 *  - aucune valeur n'est inventée : une donnée absente s'affiche « — » ou « Non disponible » ;
 *  - une couleur n'est jamais le seul porteur de sens (libellé texte + icône) ;
 *  - tout contenu venant de l'API est rendu comme texte échappé par React.
 */
import {
  AlertTriangle, ArrowDownRight, ArrowUpRight, CheckCircle2, ChevronLeft, ChevronRight, CircleAlert, Eraser, Inbox, Info, Loader2, Search,
  ShieldAlert, ShieldCheck, ShieldX, X, XCircle, type LucideIcon,
} from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { AsyncState } from "../../hooks";
import { ApiError } from "../../services/http";
import { DECISION_LABEL, SEVERITY_LABEL, formatCount } from "../../format";

const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");

/* ------------------------------------------------------------------------------------------------ en-tête de page */
export function PageHeader({ eyebrow, title, lead, actions, meta }: { eyebrow?: string; title: string; lead?: ReactNode; actions?: ReactNode; meta?: ReactNode }) {
  return (
    <header className="ds-page-head">
      <div style={{ minWidth: 0 }}>
        {eyebrow && <p className="ds-eyebrow">{eyebrow}</p>}
        <h1>{title}</h1>
        {lead && <p className="ds-lead">{lead}</p>}
        {meta && <div className="ds-meta-row">{meta}</div>}
      </div>
      {actions && <div className="ds-page-actions">{actions}</div>}
    </header>
  );
}

/* ------------------------------------------------------------------------------------------------ carte */
export function Card({ title, subtitle, actions, children, flush, className, foot, id, label }: {
  title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children?: ReactNode; flush?: boolean; className?: string; foot?: ReactNode; id?: string; label?: string;
}) {
  const hid = useId();
  return (
    <section className={cx("ds-card", flush && "flush", className)} id={id} aria-labelledby={title ? hid : undefined} aria-label={!title ? label : undefined}>
      {(title || actions) && (
        <div className="ds-card-head">
          <div style={{ minWidth: 0 }}>
            {title && <h2 id={hid}>{title}</h2>}
            {subtitle && <p>{subtitle}</p>}
          </div>
          {actions}
        </div>
      )}
      <div className="ds-card-body">{children}</div>
      {foot && <div className="ds-card-foot">{foot}</div>}
    </section>
  );
}

/* ------------------------------------------------------------------------------------------------ KPI */
export type Tone = "brand" | "allow" | "sanitize" | "confirm" | "block";

/**
 * Indicateur. `value` null → « Non disponible » (jamais 0 par défaut). La variation n'est affichée que si elle est calculable
 * (période précédente connue et non nulle). `upIsBad` : une hausse est défavorable (menaces, blocages).
 */
export function Kpi({ label, value, icon: Icon, tone = "brand", delta, upIsBad, foot, to, hint }: {
  label: string; value: number | null | undefined; icon: LucideIcon; tone?: Tone; delta?: number | null; upIsBad?: boolean; foot?: ReactNode; to?: string; hint?: string;
}) {
  const missing = value === null;
  const loading = value === undefined;
  return (
    <div className="ds-card ds-kpi" title={hint}>
      <div className="ds-kpi-top">
        <span className="ds-kpi-label">
          {to ? <Link to={to} className="ds-kpi-link" style={{ color: "inherit", textDecoration: "none" }}>{label}</Link> : label}
        </span>
        <span className={cx("ds-kpi-icon", tone !== "brand" && `tone-${tone}`)} aria-hidden="true"><Icon size={16} /></span>
      </div>
      {loading ? <Skeleton height={30} width="55%" /> : <p className={cx("ds-kpi-value", missing && "missing")}>{missing ? "Non disponible" : formatCount(value)}</p>}
      <div className="ds-kpi-foot">
        {delta !== undefined && !loading && <Delta value={delta} upIsBad={upIsBad} />}
        {foot}
      </div>
    </div>
  );
}

export function Delta({ value, upIsBad }: { value: number | null; upIsBad?: boolean }) {
  if (value === null || !Number.isFinite(value)) return <span title="Pas de période précédente comparable">Variation non calculable</span>;
  const up = value > 0;
  const flat = value === 0;
  const good = flat ? null : upIsBad === undefined ? null : up !== upIsBad;
  const Icon = up ? ArrowUpRight : ArrowDownRight;
  const txt = `${up ? "+" : ""}${(value * 100).toFixed(Math.abs(value) < 0.1 ? 1 : 0)} %`;
  return (
    <span className={cx("ds-delta", flat ? "up" : good === null ? (up ? "up" : "down") : good ? "good" : "bad")} aria-label={`Variation ${txt} par rapport à la période précédente`}>
      {!flat && <Icon size={12} aria-hidden="true" />}
      {flat ? "= 0 %" : txt}
    </span>
  );
}

/* ------------------------------------------------------------------------------------------------ badges */
const DECISION_ICON: Record<string, LucideIcon> = { ALLOW: ShieldCheck, SANITIZE: Eraser, CONFIRM: ShieldAlert, BLOCK: ShieldX };
const DECISION_CLASS: Record<string, string> = { ALLOW: "allow", SANITIZE: "sanitize", CONFIRM: "confirm", BLOCK: "block" };

export function DecisionBadge({ decision }: { decision: string | null | undefined }) {
  if (!decision) return <span className="ds-badge">—</span>;
  const Icon = DECISION_ICON[decision];
  return (
    <span className={cx("ds-badge", DECISION_CLASS[decision])} data-decision={decision}>
      {Icon && <Icon size={12} aria-hidden="true" />}
      {DECISION_LABEL[decision] ?? decision}
    </span>
  );
}

export function RiskBadge({ level }: { level: string | null | undefined }) {
  if (!level) return <span className="ds-risk">—</span>;
  return (
    <span className={cx("ds-risk", level)}>
      <i aria-hidden="true"><span /><span /><span /></i>
      {SEVERITY_LABEL[level] ?? level}
    </span>
  );
}

export function Badge({ tone, children, dot, title }: { tone?: Tone | "neutral"; children: ReactNode; dot?: boolean; title?: string }) {
  return (
    <span className={cx("ds-badge", tone && tone !== "neutral" && tone)} title={title}>
      {dot && <span className="ds-dot" aria-hidden="true" />}
      {children}
    </span>
  );
}

/* ------------------------------------------------------------------------------------------------ boutons et champs */
export function Button({ variant, size, icon: Icon, busy, children, className, ...rest }: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "danger" | "success" | "ghost"; size?: "sm"; icon?: LucideIcon; busy?: boolean;
}) {
  return (
    <button type="button" className={cx("ds-btn", variant, size, !children && "icon", className)} disabled={busy || rest.disabled} {...rest}>
      {busy ? <Loader2 size={14} className="spin" aria-hidden="true" /> : Icon && <Icon size={14} aria-hidden="true" />}
      {children}
    </button>
  );
}

export function SearchField({ value, onChange, placeholder, label }: { value: string; onChange: (v: string) => void; placeholder?: string; label: string }) {
  return (
    <span className="ds-field search">
      <Search size={14} aria-hidden="true" />
      <input type="search" aria-label={label} placeholder={placeholder} value={value} maxLength={120} onChange={(e) => onChange(e.target.value)} />
    </span>
  );
}

export function SelectField({ label, value, onChange, options, id }: {
  label: string; value: string; onChange: (v: string) => void; options: [string, string][]; id?: string;
}) {
  const auto = useId();
  const fid = id ?? auto;
  return (
    <span className="ds-field">
      <label htmlFor={fid}>{label}</label>
      <select id={fid} value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select>
    </span>
  );
}

export function Segmented<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: [T, string][]; label: string }) {
  return (
    <div className="ds-seg" role="group" aria-label={label}>
      {options.map(([v, l]) => (
        <button key={v} type="button" aria-pressed={value === v} onClick={() => onChange(v)}>{l}</button>
      ))}
    </div>
  );
}

export function Tabs<T extends string>({ value, onChange, tabs, label }: { value: T; onChange: (v: T) => void; tabs: { id: T; label: string; count?: number | null }[]; label: string }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const onKey = (e: React.KeyboardEvent, i: number) => {
    const n = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!n) return;
    const j = (i + n + tabs.length) % tabs.length;
    refs.current[j]?.focus();
    onChange(tabs[j].id);
  };
  return (
    <div className="ds-tabs" role="tablist" aria-label={label}>
      {tabs.map((t, i) => (
        <button key={t.id} ref={(el) => { refs.current[i] = el; }} type="button" role="tab" aria-selected={value === t.id} tabIndex={value === t.id ? 0 : -1}
          onClick={() => onChange(t.id)} onKeyDown={(e) => onKey(e, i)}>
          {t.label}
          {typeof t.count === "number" && <span className="ds-tab-count">{formatCount(t.count)}</span>}
        </button>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------ états */
export function EmptyState({ icon: Icon = Inbox, title, children, action }: { icon?: LucideIcon; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="ds-empty" role="status">
      <span className="ds-empty-icon" aria-hidden="true"><Icon size={20} /></span>
      <strong>{title}</strong>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

/** Message d'erreur sans détail interne. 403 : le rôle ne permet pas la ressource (le backend reste l'autorité). */
export function ErrorState({ error, onRetry, title }: { error?: unknown; onRetry?: () => void; title?: string }) {
  const forbidden = error instanceof ApiError && error.status === 403;
  const unavailable = error instanceof ApiError && (error.status === 502 || error.status === 503);
  return (
    <div className="ds-error" role="alert">
      <CircleAlert size={18} aria-hidden="true" />
      <div style={{ flex: 1 }}>
        <strong>{title ?? (forbidden ? "Accès non autorisé pour votre rôle." : "Impossible de charger les données.")}</strong>
        <p>{forbidden ? "Le serveur a refusé l'accès à cette ressource." : unavailable ? "Un service dépendant est indisponible. Aucune donnée de remplacement n'est affichée." : "Vérifiez la connexion au serveur puis réessayez."}</p>
      </div>
      {onRetry && !forbidden && <Button size="sm" onClick={onRetry}>Réessayer</Button>}
    </div>
  );
}

export function Skeleton({ height = 16, width = "100%", style }: { height?: number | string; width?: number | string; style?: React.CSSProperties }) {
  return <div className="ds-skel" aria-hidden="true" style={{ height, width, ...style }} />;
}

export function LoadingBlock({ rows = 4, label = "Chargement…" }: { rows?: number; label?: string }) {
  return (
    <div role="status" aria-live="polite" style={{ display: "grid", gap: 10, padding: "6px 0" }}>
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }, (_, i) => <Skeleton key={i} height={14} width={`${92 - i * 9}%`} />)}
    </div>
  );
}

/** Rend les trois états d'une ressource asynchrone : chargement (squelette), erreur, vide. */
export function Async<T>({ state, onRetry, isEmpty, empty, children, rows }: {
  state: AsyncState<T>; onRetry?: () => void; isEmpty?: (d: T) => boolean; empty?: ReactNode; children: (d: T) => ReactNode; rows?: number;
}) {
  if (state.status === "loading") return <LoadingBlock rows={rows} />;
  if (state.status === "error") return <ErrorState error={state.error} onRetry={onRetry} />;
  if (isEmpty?.(state.data)) return <>{empty ?? <EmptyState title="Aucune donnée à afficher." />}</>;
  return <>{children(state.data)}</>;
}

export function Notice({ children, tone, icon: Icon }: { children: ReactNode; tone?: "warn"; icon?: LucideIcon }) {
  const I = Icon ?? (tone === "warn" ? AlertTriangle : Info);
  return (
    <div className={cx("ds-notice", tone)} role="note">
      <I size={16} aria-hidden="true" />
      <div>{children}</div>
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------ tableau, pagination */
export function TableWrap({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="ds-table-wrap" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}

export function Pagination({ page, size, total, onGoto, label = "élément(s)" }: { page: number; size: number; total: number; onGoto: (p: number) => void; label?: string }) {
  const pages = Math.max(1, Math.ceil(total / size));
  const from = total === 0 ? 0 : page * size + 1;
  const to = Math.min(total, (page + 1) * size);
  return (
    <nav className="ds-pagination" aria-label="Pagination">
      <span>{total === 0 ? `0 ${label}` : `${formatCount(from)}–${formatCount(to)} sur ${formatCount(total)} ${label}`}</span>
      <span className="pages">
        <Button size="sm" icon={ChevronLeft} aria-label="Page précédente" disabled={page <= 0} onClick={() => onGoto(page - 1)} />
        <span aria-live="polite">Page {page + 1} / {pages}</span>
        <Button size="sm" icon={ChevronRight} aria-label="Page suivante" disabled={page + 1 >= pages} onClick={() => onGoto(page + 1)} />
      </span>
    </nav>
  );
}

/* ------------------------------------------------------------------------------------------------ panneau latéral, modale */
function useEscape(onClose: () => void) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);
}

/** Panneau de détail : dialogue nommé, fermeture par Échap ou bouton, focus placé sur le titre et rendu à l'élément d'origine. */
export function Drawer({ label, eyebrow, title, onClose, children, footer }: { label: string; eyebrow?: ReactNode; title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode }) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEscape(onClose);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    ref.current?.focus();
    return () => previous?.focus?.();
  }, []);
  return (
    <>
      <div className="ds-drawer-backdrop" onClick={onClose} aria-hidden="true" />
      <aside className="ds-drawer" role="dialog" aria-modal="true" aria-label={label}>
        <div className="ds-drawer-head">
          <div style={{ minWidth: 0 }}>
            {eyebrow && <div className="ds-eyebrow" style={{ margin: 0 }}>{eyebrow}</div>}
            <h2 ref={ref} tabIndex={-1} style={{ outline: "none" }}>{title}</h2>
          </div>
          <Button variant="ghost" icon={X} aria-label="Fermer le panneau" onClick={onClose} />
        </div>
        <div className="ds-drawer-body">{children}</div>
        {footer && <div className="ds-drawer-foot">{footer}</div>}
      </aside>
    </>
  );
}

export function Modal({ title, children, footer, onClose, role = "dialog" }: { title: string; children: ReactNode; footer: ReactNode; onClose: () => void; role?: "dialog" | "alertdialog" }) {
  const hid = useId();
  const ref = useRef<HTMLDivElement>(null);
  useEscape(onClose);
  useEffect(() => {
    const first = ref.current?.querySelector<HTMLElement>("textarea, button, input, select");
    first?.focus();
  }, []);
  return (
    <div className="ds-modal" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={ref} role={role} aria-modal="true" aria-labelledby={hid}>
        <h2 id={hid}>{title}</h2>
        <div className="ds-modal-body">{children}</div>
        <div className="ds-modal-foot">{footer}</div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------ listes de définitions, chronologie */
export function DL({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="ds-dl">
      {items.map(([k, v], i) => (
        <div key={i} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd>{v === null || v === undefined || v === "" ? "—" : v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="ds-section-title">{title}</h3>
      {children}
    </section>
  );
}

export function Timeline({ items }: { items: { key: string; time: string; title: ReactNode; body?: ReactNode; tone?: "ok" | "bad" | "warn" }[] }) {
  if (items.length === 0) return <p className="muted" style={{ margin: 0, fontSize: 13 }}>Aucun événement enregistré.</p>;
  return (
    <ol className="ds-timeline">
      {items.map((it) => (
        <li key={it.key} className={it.tone}>
          <time>{it.time}</time>
          <div>{it.title}</div>
          {it.body && <div style={{ color: "var(--ds-ink-2)", fontSize: 12.5, marginTop: 2 }}>{it.body}</div>}
        </li>
      ))}
    </ol>
  );
}

/* ------------------------------------------------------------------------------------------------ notifications (toasts) */
type ToastKind = "success" | "error" | "info";
interface ToastItem { id: number; kind: ToastKind; text: string }
const ToastCtx = createContext<(kind: ToastKind, text: string) => void>(() => undefined);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const seq = useRef(0);
  const dismiss = useCallback((id: number) => setItems((l) => l.filter((t) => t.id !== id)), []);
  const push = useCallback((kind: ToastKind, text: string) => {
    seq.current += 1;
    const id = seq.current;
    setItems((l) => [...l.slice(-3), { id, kind, text }]);
    window.setTimeout(() => dismiss(id), kind === "error" ? 9000 : 5000);
  }, [dismiss]);
  const icons: Record<ToastKind, LucideIcon> = { success: CheckCircle2, error: XCircle, info: Info };
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="ds-toasts" aria-live="polite" role="status">
        {items.map((t) => {
          const I = icons[t.kind];
          return (
            <div key={t.id} className={cx("ds-toast", t.kind)}>
              <I size={16} aria-hidden="true" />
              <p>{t.text}</p>
              <button type="button" aria-label="Fermer la notification" onClick={() => dismiss(t.id)}><X size={14} /></button>
            </div>
          );
        })}
      </div>
    </ToastCtx.Provider>
  );
}

export function useToast() {
  const push = useContext(ToastCtx);
  return useMemo(() => ({ success: (t: string) => push("success", t), error: (t: string) => push("error", t), info: (t: string) => push("info", t) }), [push]);
}

/* ------------------------------------------------------------------------------------------------ copie */
export function Code({ children, title }: { children: ReactNode; title?: string }) {
  return <code className="ds-code" title={title}>{children}</code>;
}
