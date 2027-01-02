/**
 * Éléments d'identification communs : application visée par une action, compte, délai restant, valeur technique copiable.
 * Dessins en SVG intégré : la politique de sécurité du contenu (CSP) interdit toute ressource externe.
 */
import { Check, ChevronDown, Copy, FileText, Hourglass, Wrench } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";

/* ------------------------------------------------------------------------------------------------ applications */
function GmailMark() {
  return (
    <svg viewBox="52 42 88 66" width="60%" aria-hidden="true" focusable="false">
      <path fill="#4285f4" d="M58 108h14V74L52 59v43c0 3.32 2.69 6 6 6" /><path fill="#34a853" d="M120 108h14c3.32 0 6-2.69 6-6V59l-20 15" />
      <path fill="#fbbc04" d="M120 48v26l20-15v-8c0-7.42-8.47-11.65-14.4-7.2" /><path fill="#ea4335" d="M72 74V48l24 18 24-18v26L96 92" />
      <path fill="#c5221f" d="M52 51v8l20 15V48l-5.6-4.2c-5.94-4.45-14.4-.22-14.4 7.2" />
    </svg>
  );
}
function DriveMark() {
  return (
    <svg viewBox="0 0 87.3 78" width="60%" aria-hidden="true" focusable="false">
      <path fill="#0066da" d="m6.6 66.85 3.85 6.65c.8 1.4 1.95 2.5 3.3 3.3l13.75-23.8H0c0 1.55.4 3.1 1.2 4.5z" /><path fill="#00ac47" d="M43.65 25 29.9 1.2c-1.35.8-2.5 1.9-3.3 3.3l-25.4 44A9.06 9.06 0 0 0 0 53h27.5z" />
      <path fill="#ea4335" d="M73.55 76.8c1.35-.8 2.5-1.9 3.3-3.3l1.6-2.75L86.1 57.5c.8-1.4 1.2-2.95 1.2-4.5H59.8l5.85 11.5z" /><path fill="#00832d" d="M43.65 25 57.4 1.2C56.05.4 54.5 0 52.9 0H34.4c-1.6 0-3.15.45-4.5 1.2z" />
      <path fill="#2684fc" d="M59.8 53H27.5L13.75 76.8c1.35.8 2.9 1.2 4.5 1.2h50.8c1.6 0 3.15-.45 4.5-1.2z" /><path fill="#ffba00" d="m73.4 26.5-12.7-22c-.8-1.4-1.95-2.5-3.3-3.3L43.65 25 59.8 53h27.45c0-1.55-.4-3.1-1.2-4.5z" />
    </svg>
  );
}
function CalendarMark() {
  return (
    <svg viewBox="0 0 24 24" width="62%" aria-hidden="true" focusable="false">
      <path fill="#4285f4" d="M4.5 1H18v5H6v12H1V4.5A3.5 3.5 0 0 1 4.5 1" /><path fill="#1967d2" d="M18 1h1.5A3.5 3.5 0 0 1 23 4.5V6h-5z" /><path fill="#fbbc04" d="M18 6h5v12h-5z" />
      <path fill="#34a853" d="M6 18h12v5H6z" /><path fill="#188038" d="M1 18h5v5H4.5A3.5 3.5 0 0 1 1 19.5z" /><path fill="#ea4335" d="M18 23v-5h5z" />
      <path fill="#fff" d="M6 6h12v12H6z" /><path fill="none" stroke="#4285f4" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" d="M8.6 9.3c.4-.7 2.6-.8 2.6.7 0 1.3-1.5 1.4-1.5 1.4s1.8.1 1.8 1.6c0 1.7-2.6 1.7-3.1.7M13.7 9.7l1.5-1v6.3" />
    </svg>
  );
}

/** Pastille de l'application visée. Décorative : le nom de l'application est toujours écrit à côté. */
export function AppIcon({ app, size = 36 }: { app: string | undefined; size?: number }) {
  const mark = app === "Gmail" ? <GmailMark /> : app === "Drive" ? <DriveMark /> : app === "Agenda" ? <CalendarMark />
    : app === "Fichiers" ? <FileText size={size * 0.5} /> : <Wrench size={size * 0.48} />;
  return <span className="ds-app-icon" style={{ width: size, height: size, borderRadius: Math.round(size * 0.3) }} aria-hidden="true">{mark}</span>;
}

/* ------------------------------------------------------------------------------------------------ comptes */
/** Initiales ; la teinte dépend du nom (toujours la même pour un compte), sans aucune signification. */
export function UserAvatar({ name, size = 28 }: { name: string | null | undefined; size?: number }) {
  const text = (name ?? "").trim();
  const tint = [...text].reduce((n, c) => n + c.charCodeAt(0), 0) % 4;
  return <span className={`ds-avatar tint-${text ? tint : "none"}`} style={{ width: size, height: size, fontSize: size * 0.38 }} aria-hidden="true">{text ? text.slice(0, 2).toUpperCase() : "?"}</span>;
}

export function Person({ name, sub, size }: { name: string; sub?: ReactNode; size?: number }) {
  return (
    <span className="ds-person">
      <UserAvatar name={name} size={size} />
      <span><span className="n">{name}</span>{sub && <small>{sub}</small>}</span>
    </span>
  );
}

/* ------------------------------------------------------------------------------------------------ délais */
/** Heure courante, rafraîchie toutes les 30 s : un délai affiché ne reste pas figé. */
export function useNow(stepMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), stepMs);
    return () => window.clearInterval(t);
  }, [stepMs]);
  return now;
}

export function timeLeft(expiresAt: string, now: number): { text: string; level: "ok" | "soon" | "urgent" | "over" } | null {
  const ms = new Date(expiresAt).getTime() - now;
  if (Number.isNaN(ms)) return null;
  if (ms <= 0) return { text: "délai dépassé", level: "over" };
  const min = Math.ceil(ms / 60_000);
  const text = min < 60 ? `${min} min` : min < 1440 ? `${Math.floor(min / 60)} h ${String(min % 60).padStart(2, "0")}` : `${Math.floor(min / 1440)} j ${Math.floor((min % 1440) / 60)} h`;
  return { text, level: min <= 5 ? "urgent" : min <= 15 ? "soon" : "ok" };
}

export function TimeLeft({ expiresAt, prefix = "Expire dans" }: { expiresAt: string; prefix?: string }) {
  const left = timeLeft(expiresAt, useNow());
  if (!left) return null;
  return (
    <span className={`ds-left ${left.level}`}>
      <Hourglass size={12} aria-hidden="true" />{left.level === "over" ? "Délai dépassé" : `${prefix} ${left.text}`}
    </span>
  );
}

/* ------------------------------------------------------------------------------------------------ valeurs techniques */
/** Identifiant ou empreinte : copiable, jamais plus large que son conteneur. `short` n'affiche que le début (valeur entière au survol et à la copie). */
export function CopyValue({ value, label, short }: { value: string; label: string; short?: number }) {
  const [copied, setCopied] = useState(false);
  const copy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* presse-papiers indisponible : la valeur reste sélectionnable */
    }
  };
  const text = short && value.length > short + 2 ? `${value.slice(0, short)}…` : value;
  return (
    <span className={short ? "ds-copy short" : "ds-copy"}>
      <code title={value}>{text}</code>
      <button type="button" onClick={(e) => void copy(e)} aria-label={copied ? `${label} : copié` : `Copier : ${label}`} title={copied ? "Copié" : "Copier"}>
        {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
      </button>
    </span>
  );
}

/** Détail secondaire replié : natif, donc utilisable au clavier et par un lecteur d'écran. */
export function Disclosure({ title, hint, children, open, className }: { title: ReactNode; hint?: ReactNode; children: ReactNode; open?: boolean; className?: string }) {
  return (
    <details className={`ds-disclosure${className ? ` ${className}` : ""}`} open={open}>
      <summary><span>{title}</span>{hint && <small>{hint}</small>}<ChevronDown size={15} aria-hidden="true" /></summary>
      <div className="ds-disclosure-body">{children}</div>
    </details>
  );
}
