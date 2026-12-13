import { PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { NavLink } from "react-router-dom";
import { usePendingApprovalsCount } from "../../approvals/approvalsStore";
import { useAuth } from "../../auth/AuthContext";
import { permissionsOf } from "../../permissions";
import { BrandMark } from "../auth/BrandMark";
import { NAV_GROUPS, NAV_ITEMS } from "./navigation";

interface Props {
  collapsed: boolean;
  onToggle: () => void;
  onNavigate: () => void;
}

/** Barre latérale groupée, réductible (préférence mémorisée), filtrée par permission. Réduite, les libellés restent accessibles. */
export function Sidebar({ collapsed, onToggle, onNavigate }: Props) {
  const { user } = useAuth();
  const perms = permissionsOf(user);
  const items = NAV_ITEMS.filter((i) => perms.has(i.permission));
  // Badge réel : nombre de demandes en attente renvoyé par le backend (approbateurs uniquement), jamais estimé.
  const pending = usePendingApprovalsCount(perms.has("approvals:view"));
  return (
    <div className={collapsed ? "ds-sidebar collapsed" : "ds-sidebar"} id="ds-sidebar">
      <div className="ds-brand">
        <BrandMark size={30} tone="light" />
        {!collapsed && (
          <div>
            <strong>AgentShield AI</strong>
            <small>Sécurité des agents IA</small>
          </div>
        )}
      </div>
      <nav aria-label="Navigation principale" className="ds-nav">
        {NAV_GROUPS.map((group) => {
          const groupItems = items.filter((i) => i.group === group);
          if (groupItems.length === 0) return null;
          return (
            <div key={group} role="group" aria-label={group}>
              <div className="ds-nav-group" aria-hidden="true">{group}</div>
              {groupItems.map(({ to, label, icon: Icon, end, badge }) => {
                const count = badge === "approvals" ? pending : null;
                return (
                  <NavLink key={to} to={to} end={end} title={collapsed ? label : undefined} onClick={onNavigate}
                    aria-label={count ? `${label} (${count} en attente)` : label}>
                    <Icon aria-hidden="true" size={18} />
                    <span className="ds-nav-label">{label}</span>
                    {!!count && <span className="ds-nav-badge" aria-hidden="true">{count > 99 ? "99+" : count}</span>}
                  </NavLink>
                );
              })}
            </div>
          );
        })}
      </nav>
      <div className="ds-sidebar-foot">
        <button type="button" className="ds-collapse" onClick={onToggle} aria-expanded={!collapsed} aria-controls="ds-sidebar"
          aria-label={collapsed ? "Développer le menu" : "Réduire le menu"}>
          {collapsed ? <PanelLeftOpen aria-hidden="true" size={16} /> : <PanelLeftClose aria-hidden="true" size={16} />}
          {!collapsed && <span>Réduire</span>}
        </button>
      </div>
    </div>
  );
}
