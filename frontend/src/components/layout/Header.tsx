import { ChevronDown, ChevronRight, LogOut, Menu, Settings, UserRound } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { useAuth } from "../../auth/AuthContext";
import { ROLE_LABEL, can } from "../../permissions";
import { servicesService } from "../../services/api";
import type { ServicesHealth } from "../../types";
import { currentItem } from "./navigation";
import { NotificationCenter } from "./NotificationCenter";

type Health = { state: "up" | "degraded" | "down" | "unknown"; label: string };

/** État global réel (GET /api/system/services, rafraîchi toutes les 60 s). En cas d'échec : « inconnu », jamais « opérationnel ». */
function useHealth(enabled: boolean): Health {
  const [health, setHealth] = useState<Health>({ state: "unknown", label: "Vérification des services…" });
  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    const load = () =>
      servicesService.get(controller.signal).then(
        (h: ServicesHealth) => {
          const states = (h.services ?? []).map((s) => s.status);
          if (states.length === 0) return setHealth({ state: "unknown", label: "État des services inconnu" });
          if (states.includes("DOWN")) return setHealth({ state: "down", label: "Service indisponible" });
          if (states.includes("DEGRADED") || h.ai?.simulated) return setHealth({ state: "degraded", label: h.ai?.simulated ? "Mode simulé" : "Service dégradé" });
          setHealth({ state: "up", label: "Services opérationnels" });
        },
        () => !controller.signal.aborted && setHealth({ state: "unknown", label: "État des services inconnu" }),
      );
    void load();
    const t = window.setInterval(load, 60000);
    return () => {
      controller.abort();
      window.clearInterval(t);
    };
  }, [enabled]);
  return health;
}

export function Header({ onOpenNav }: { onOpenNav: () => void }) {
  const { user, logout } = useAuth();
  const { pathname } = useLocation();
  const item = currentItem(pathname, user);
  // État des services et intégrations : hors du périmètre d'un approbateur (le backend les lui refuse aussi).
  const platform = can(user, "platform:view");
  const health = useHealth(platform);
  const [open, setOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => !menuRef.current?.contains(e.target as Node) && setOpen(false);
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const role = String(user?.role ?? "").toUpperCase();
  return (
    <header className="ds-topbar">
      <button type="button" className="ds-btn ghost icon ds-menu-btn" onClick={onOpenNav} aria-label="Ouvrir le menu" aria-controls="ds-sidebar">
        <Menu size={18} aria-hidden="true" />
      </button>
      <div className="ds-crumbs">
        <span>{item ? item.group : "AgentShield AI"}</span>
        {item && <ChevronRight size={13} aria-hidden="true" />}
        {item && <strong aria-current="page">{item.label}</strong>}
      </div>
      <div className="ds-topbar-spacer" />
      {platform && <Link to="/settings?tab=ai" className={`ds-health-pill ${health.state}`} title={health.label} aria-label={`État de la plateforme : ${health.label}`}>
        <span className={`ds-state ${health.state}`}><span className="ds-dot" aria-hidden="true" /></span>
        <span className="txt">{health.label}</span>
      </Link>}
      {user && <NotificationCenter canScan={can(user, "integrations:manage")} approvalsOnly={!platform} />}
      {user && (
        <div className="ds-user" ref={menuRef}>
          <button type="button" className="ds-user-btn" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((o) => !o)} aria-label={`Menu utilisateur ${user.username}`}>
            <span className="ds-avatar" aria-hidden="true">{user.username.slice(0, 2).toUpperCase()}</span>
            <span className="ds-user-meta">
              <strong>{user.username}</strong>
              <small>{ROLE_LABEL[role] ?? user.role}</small>
            </span>
            <ChevronDown size={14} aria-hidden="true" />
          </button>
          {open && (
            <div className="ds-menu" role="menu" aria-label="Compte">
              <div className="ds-menu-head">
                <span className="ds-avatar" aria-hidden="true">{user.username.slice(0, 2).toUpperCase()}</span>
                <div>
                  <strong>{user.username}</strong>
                  <small>{ROLE_LABEL[role] ?? user.role}</small>
                  {user.email && <small>{user.email}</small>}
                </div>
              </div>
              {can(user, "settings:view") && (
                <>
                  <Link role="menuitem" to="/settings?tab=profile" onClick={() => setOpen(false)}><UserRound size={15} aria-hidden="true" />Mon profil</Link>
                  <Link role="menuitem" to={platform ? "/settings?tab=integrations" : "/settings?tab=preferences"} onClick={() => setOpen(false)}><Settings size={15} aria-hidden="true" />{platform ? "Intégrations et préférences" : "Préférences"}</Link>
                </>
              )}
              <div className="ds-menu-sep" role="separator" />
              <button type="button" role="menuitem" className="danger" onClick={() => { setOpen(false); void logout(); }}>
                <LogOut size={15} aria-hidden="true" />Déconnexion
              </button>
            </div>
          )}
        </div>
      )}
    </header>
  );
}
