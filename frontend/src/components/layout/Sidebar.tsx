import { PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { useState } from "react";
import { NavLink } from "react-router-dom";
import { usePendingApprovalsCount } from "../../approvals/approvalsStore";
import { useAuth } from "../../auth/AuthContext";
import { permissionsOf } from "../../permissions";
import { BrandMark } from "../auth/BrandMark";
import { NAV_GROUPS, navItems } from "./navigation";

interface Props {
  collapsed: boolean;
  onToggle: () => void;
  onNavigate: () => void;
}

/** Barre latérale groupée, réductible (préférence mémorisée), filtrée par permission. Réduite, les libellés restent accessibles. */
export function Sidebar({ collapsed, onToggle, onNavigate }: Props) {
  const { user } = useAuth();
  const perms = permissionsOf(user);
  const items = navItems(user);
  // Badge réel : nombre de demandes en attente renvoyé par le backend (approbateurs uniquement), jamais estimé.
  const pending = usePendingApprovalsCount(perms.has("approvals:view"));
  // Info-bulle du menu réduit : position fixe, car la liste défile (une bulle en CSS pur serait coupée). Le nom accessible reste sur le lien.
  const [tip, setTip] = useState<{ text: string; top: number } | null>(null);
  const showTip = (text: string) => (e: { currentTarget: HTMLElement }) => {
    if (!collapsed) return;
    const box = e.currentTarget.getBoundingClientRect();
    setTip({ text, top: box.top + box.height / 2 });
  };
  const hideTip = () => setTip(null);
  return (
    <div className={collapsed ? "ds-sidebar collapsed" : "ds-sidebar"} id="ds-sidebar">
      <div className="ds-brand">
        <span className="ds-brand-mark"><BrandMark size={26} tone="light" /></span>
        {!collapsed && (
          <div>
            <strong>AgentShield <em>AI</em></strong>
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
                  <NavLink key={to} to={to} end={end} onClick={onNavigate}
                    onMouseEnter={showTip(label)} onFocus={showTip(label)} onMouseLeave={hideTip} onBlur={hideTip}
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
        <button type="button" className="ds-collapse" onClick={() => { hideTip(); onToggle(); }} aria-expanded={!collapsed} aria-controls="ds-sidebar"
          aria-label={collapsed ? "Développer le menu" : "Réduire le menu"}
          onMouseEnter={showTip("Développer le menu")} onFocus={showTip("Développer le menu")} onMouseLeave={hideTip} onBlur={hideTip}>
          {collapsed ? <PanelLeftOpen aria-hidden="true" size={18} /> : <PanelLeftClose aria-hidden="true" size={18} />}
          {!collapsed && <span>Réduire le menu</span>}
        </button>
      </div>
      {collapsed && tip && <div className="ds-nav-tip" style={{ top: tip.top }} aria-hidden="true">{tip.text}</div>}
    </div>
  );
}
