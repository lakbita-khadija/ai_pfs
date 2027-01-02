import { AlertTriangle, Bell, CalendarClock, CheckCheck, CheckCircle2, Mail, RefreshCw, ShieldAlert, Wifi, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import { notificationsService, type AppNotification, type NotificationGroup } from "../../services/api";

/**
 * Centre de notifications : cloche avec compteur RÉEL de non-lues et panneau latéral.
 *
 * Actualisation : interrogation légère de `/api/notifications/unread-count` (VITE_NOTIFICATIONS_POLL_MS, 30 s par défaut,
 * suspendue quand l'onglet est masqué). Aucune notification n'est créée côté client : tout vient du serveur (PostgreSQL).
 * Textes rendus comme TEXTE (jamais de HTML) ; les liens internes passent par le routeur, Gmail s'ouvre dans un nouvel onglet.
 */
const POLL_MS = Math.max(10_000, Number(import.meta.env.VITE_NOTIFICATIONS_POLL_MS ?? 30_000) || 30_000);

const GROUPS: { id: NotificationGroup | "all"; label: string }[] = [
  { id: "all", label: "Toutes" },
  { id: "mail", label: "E-mails" },
  { id: "security", label: "Sécurité" },
  { id: "approvals", label: "Actions" },
  { id: "calendar", label: "Agenda" },
  { id: "system", label: "Système" },
];

const ICONS: Record<string, ReactNode> = {
  new_email: <Mail size={16} />, important_email: <Mail size={16} />, autoreply_draft: <Mail size={16} />,
  suspicious_email: <ShieldAlert size={16} />, phishing: <ShieldAlert size={16} />, indirect_injection: <ShieldAlert size={16} />,
  approval_required: <AlertTriangle size={16} />, approval_approved: <CheckCircle2 size={16} />, action_executed: <CheckCircle2 size={16} />,
  document_success: <CheckCircle2 size={16} />, approval_rejected: <X size={16} />, action_failed: <AlertTriangle size={16} />,
  meeting_upcoming: <CalendarClock size={16} />, calendar_conflict: <CalendarClock size={16} />, google_connection: <Wifi size={16} />,
};

const GMAIL_ID = /^[A-Za-z0-9_-]{1,64}$/;

export function relativeTime(iso: string, now = Date.now()): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return "à l'instant";
  if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
  if (s < 86400) return `il y a ${Math.floor(s / 3600)} h`;
  return new Date(t).toLocaleDateString("fr-FR", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
}

/** Destination d'une notification : route interne, ou message Gmail (nouvel onglet). `null` si aucune. */
export function destination(n: AppNotification): { internal?: string; external?: string } | null {
  if (!n.linkType || !n.linkId) return null;
  switch (n.linkType) {
    case "approval": return { internal: `/approvals?id=${encodeURIComponent(n.linkId)}` };
    case "conversation": return { internal: `/workspace?conversation=${encodeURIComponent(n.linkId)}` };
    case "incident": return { internal: `/threats?tab=incidents&id=${encodeURIComponent(n.linkId)}` };
    case "settings": return { internal: "/settings?tab=integrations" };
    case "calendar": return { external: "https://calendar.google.com/calendar/r" };
    case "email": return GMAIL_ID.test(n.linkId) ? { external: `https://mail.google.com/mail/u/0/#all/${n.linkId}` } : null;
    default: return null;
  }
}

export function useUnreadCount(enabled = true) {
  const [count, setCount] = useState<number | null>(null);
  const refresh = useCallback(() => {
    if (!enabled) return;
    notificationsService.unreadCount().then((r) => setCount(r.unread), () => setCount(null));
  }, [enabled]);
  useEffect(() => {
    if (!enabled) return;
    refresh();
    const t = window.setInterval(() => document.visibilityState !== "hidden" && refresh(), POLL_MS);
    const onVisible = () => document.visibilityState === "visible" && refresh();
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearInterval(t);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [enabled, refresh]);
  return { count, setCount, refresh };
}

export function NotificationCenter({ canScan = false, approvalsOnly = false }: { canScan?: boolean; approvalsOnly?: boolean }) {
  const { count, setCount, refresh } = useUnreadCount(true);
  const [open, setOpen] = useState(false);
  const [group, setGroup] = useState<NotificationGroup | "all">("all");
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [items, setItems] = useState<AppNotification[]>([]);
  const [byGroup, setByGroup] = useState<Partial<Record<NotificationGroup, number>>>({});
  const [hasMore, setHasMore] = useState(false);
  const [state, setState] = useState<"idle" | "loading" | "error">("idle");
  const [scanMsg, setScanMsg] = useState<string | null>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();

  const [reloadKey, setReloadKey] = useState(0);
  const reload = () => setReloadKey((k) => k + 1);
  const params = useCallback((before?: string) => ({ group: group === "all" ? undefined : group, unreadOnly, before }), [group, unreadOnly]);

  // Panneau ouvert : la liste suit le compteur (une nouvelle notification apparaît sans recharger la page).
  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    notificationsService.list(params()).then(
      (page) => {
        if (cancelled) return;
        setItems(page.items);
        setHasMore(page.hasMore);
        setCount(page.unread);
        setByGroup(page.unreadByGroup ?? {});
        setState("idle");
      },
      () => !cancelled && setState("error"),
    );
    return () => { cancelled = true; };
  }, [open, params, reloadKey, count, setCount]);

  const loadOlder = () => {
    setState("loading");
    notificationsService.list(params(items[items.length - 1]?.createdAt)).then(
      (page) => { setItems((prev) => [...prev, ...page.items]); setHasMore(page.hasMore); setState("idle"); },
      () => setState("error"),
    );
  };

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("keydown", onKey);
    panelRef.current?.focus();
    return () => document.removeEventListener("keydown", onKey);
  }, [open]);

  const markRead = (n: AppNotification) => {
    if (n.readAt) return Promise.resolve();
    setItems((prev) => prev.map((x) => (x.id === n.id ? { ...x, readAt: new Date().toISOString() } : x)));
    return notificationsService.markRead(n.id).then((r) => setCount(r.unread), () => {
      setItems((prev) => prev.map((x) => x.id === n.id ? { ...x, readAt: n.readAt } : x));
      refresh();
      reload();
    });
  };

  const openItem = (n: AppNotification) => {
    void markRead(n);
    const to = destination(n);
    if (!to) return;
    if (to.external) {
      window.open(to.external, "_blank", "noopener,noreferrer");
    } else if (to.internal) {
      setOpen(false);
      navigate(to.internal);
    }
  };

  const markAll = () => {
    notificationsService.markAllRead(group === "all" ? undefined : group).then(reload, () => setState("error"));
  };

  const scan = () => {
    setScanMsg("Vérification en cours…");
    notificationsService.scan().then((r) => { setScanMsg(r.detail); reload(); }, () => setScanMsg("Vérification impossible pour le moment."));
  };

  const badge = count && count > 0 ? (count > 99 ? "99+" : String(count)) : null;
  return (
    <div className="ds-notif">
      <button type="button" className="ds-btn ghost icon ds-notif-btn" aria-haspopup="dialog" aria-expanded={open} onClick={() => { if (!open) setState("loading"); setOpen((o) => !o); }}
        aria-label={badge ? `Notifications : ${count} non lue${count === 1 ? "" : "s"}` : "Notifications"}>
        <Bell size={18} aria-hidden="true" />
        {badge && <span className="ds-notif-badge" aria-hidden="true">{badge}</span>}
      </button>
      {open && createPortal(
        <>
          <div className="ds-notif-backdrop" onClick={() => setOpen(false)} aria-hidden="true" />
          <aside className="ds-notif-panel" role="dialog" aria-modal="false" aria-label="Centre de notifications" tabIndex={-1} ref={panelRef}>
            <header className="ds-notif-head">
              <div>
                <strong>Notifications</strong>
                <small>{count === null ? "Compteur indisponible" : count === 0 ? "Tout est lu" : `${count} non lue${count === 1 ? "" : "s"}`}</small>
              </div>
              <div className="ds-notif-actions">
                {canScan && <button type="button" className="ds-btn ghost icon sm" onClick={scan} title="Vérifier Gmail et l'agenda maintenant" aria-label="Vérifier maintenant"><RefreshCw size={15} /></button>}
                <button type="button" className="ds-btn ghost sm" onClick={markAll} disabled={!items.some((i) => !i.readAt)}><CheckCheck size={15} aria-hidden="true" />Tout marquer comme lu</button>
                <button type="button" className="ds-btn ghost icon sm" onClick={() => setOpen(false)} aria-label="Fermer"><X size={16} /></button>
              </div>
            </header>
            <nav className="ds-notif-filters" aria-label="Filtrer les notifications">
              {GROUPS.filter((g) => !approvalsOnly || g.id === "all" || g.id === "approvals").map((g) => (
                <button key={g.id} type="button" className={group === g.id ? "on" : ""} aria-pressed={group === g.id} onClick={() => setGroup(g.id)}>
                  {g.label}
                  {g.id !== "all" && (byGroup[g.id] ?? 0) > 0 && <span className="n">{byGroup[g.id]}</span>}
                </button>
              ))}
              <label className="ds-notif-unread"><input type="checkbox" checked={unreadOnly} onChange={(e) => setUnreadOnly(e.target.checked)} />Non lues</label>
            </nav>
            {scanMsg && <p className="ds-notif-scan" role="status">{scanMsg}</p>}
            <div className="ds-notif-list" aria-busy={state === "loading"}>
              {state === "error" && <p className="ds-notif-empty" role="alert">Impossible de charger les notifications. Réessayez dans un instant.</p>}
              {state !== "error" && items.length === 0 && state !== "loading" && <p className="ds-notif-empty">Aucune notification{unreadOnly ? " non lue" : ""}.</p>}
              <ul>
                {items.map((n) => (
                  <li key={n.id} className={`ds-notif-item sev-${n.severity}${n.readAt ? "" : " unread"}`}>
                    <button type="button" className="ds-notif-open" onClick={() => openItem(n)}>
                      <span className="ic" aria-hidden="true">{ICONS[n.category] ?? <Bell size={16} />}</span>
                      <span className="txt">
                        <strong>{n.title}</strong>
                        {n.body && <span className="body">{n.body}</span>}
                        <time dateTime={n.createdAt}>{relativeTime(n.createdAt)}{n.googleAccount ? ` · ${n.googleAccount}` : ""}</time>
                      </span>
                    </button>
                    {!n.readAt && <button type="button" className="ds-notif-mark" onClick={() => void markRead(n)} aria-label={`Marquer « ${n.title} » comme lue`}><span aria-hidden="true" /></button>}
                  </li>
                ))}
              </ul>
              {state === "loading" && <p className="ds-notif-empty">Chargement…</p>}
              {hasMore && state !== "loading" && (
                <button type="button" className="ds-btn ghost sm ds-notif-more" onClick={loadOlder}>Afficher l'historique plus ancien</button>
              )}
            </div>
          </aside>
        </>,
        document.body
      )}
    </div>
  );
}
