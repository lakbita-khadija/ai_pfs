import { Bot, ChartColumn, ClipboardCheck, LayoutDashboard, Radar, ScrollText, Settings, TriangleAlert, type LucideIcon } from "lucide-react";
import type { Permission } from "../../permissions";

/**
 * Navigation principale. Chaque entrée porte la permission requise : un utilisateur ne voit que les pages qu'il peut ouvrir
 * (aucun lien qui mènerait à un 403). Le backend reste l'autorité : chaque endpoint contrôle le rôle.
 * L'ancien « Attack Simulation Lab » est retiré de l'interface ; les jeux de données et scripts d'évaluation restent dans le dépôt.
 */
export interface NavItem { to: string; label: string; icon: LucideIcon; end?: boolean; group: NavGroup; permission: Permission; badge?: "approvals" }
export type NavGroup = "ESPACE DE TRAVAIL" | "OPÉRATIONS DE SÉCURITÉ" | "ANALYSE ET TRAÇABILITÉ" | "ADMINISTRATION";

export const NAV_GROUPS: NavGroup[] = ["ESPACE DE TRAVAIL", "OPÉRATIONS DE SÉCURITÉ", "ANALYSE ET TRAÇABILITÉ", "ADMINISTRATION"];

export const NAV_ITEMS: NavItem[] = [
  { to: "/", label: "Vue d'ensemble", icon: LayoutDashboard, group: "ESPACE DE TRAVAIL", end: true, permission: "overview:view" },
  { to: "/workspace", label: "AI Agent Workspace", icon: Bot, group: "ESPACE DE TRAVAIL", permission: "workspace:use" },
  { to: "/monitor", label: "Live Security Monitor", icon: Radar, group: "OPÉRATIONS DE SÉCURITÉ", permission: "events:view" },
  { to: "/threats", label: "Threats & Incidents", icon: TriangleAlert, group: "OPÉRATIONS DE SÉCURITÉ", permission: "incidents:view" },
  { to: "/approvals", label: "Approval Center", icon: ClipboardCheck, group: "OPÉRATIONS DE SÉCURITÉ", permission: "approvals:view", badge: "approvals" },
  { to: "/audit", label: "Journal d'audit", icon: ScrollText, group: "ANALYSE ET TRAÇABILITÉ", permission: "audit:view" },
  { to: "/analytics", label: "Detection Analytics", icon: ChartColumn, group: "ANALYSE ET TRAÇABILITÉ", permission: "analytics:view" },
  { to: "/settings", label: "Paramètres", icon: Settings, group: "ADMINISTRATION", permission: "settings:view" },
];

export function currentItem(pathname: string): NavItem | undefined {
  return NAV_ITEMS.find((i) => (i.end ? pathname === i.to : pathname === i.to || pathname.startsWith(`${i.to}/`)));
}
