import { Bot, ChartColumn, ClipboardCheck, LayoutDashboard, Radar, ScrollText, Settings, TriangleAlert, type LucideIcon } from "lucide-react";
import { can, canAny, type Permission } from "../../permissions";
import type { SessionUser } from "../../types";

/**
 * Navigation principale. Chaque entrée porte la permission requise : un utilisateur ne voit que les pages qu'il peut ouvrir
 * (aucun lien qui mènerait à un 403). Le backend reste l'autorité : chaque endpoint contrôle le rôle.
 * L'ancien « Attack Simulation Lab » est retiré de l'interface ; les jeux de données et scripts d'évaluation restent dans le dépôt.
 */
export interface NavItem { to: string; label: string; icon: LucideIcon; end?: boolean; group: NavGroup; permissions: Permission[]; badge?: "approvals" }
export type NavGroup = "Espace de travail" | "Opérations de sécurité" | "Analyse et traçabilité" | "Administration" | "Paramètres";

export const NAV_GROUPS: NavGroup[] = ["Espace de travail", "Opérations de sécurité", "Analyse et traçabilité", "Administration", "Paramètres"];

export const NAV_ITEMS: NavItem[] = [
  { to: "/", label: "Vue d'ensemble", icon: LayoutDashboard, group: "Espace de travail", end: true, permissions: ["overview:view"] },
  { to: "/workspace", label: "AI Agent Workspace", icon: Bot, group: "Espace de travail", permissions: ["workspace:use"] },
  { to: "/monitor", label: "Surveillance en direct", icon: Radar, group: "Opérations de sécurité", permissions: ["events:view"] },
  { to: "/threats", label: "Menaces et incidents", icon: TriangleAlert, group: "Opérations de sécurité", permissions: ["incidents:view"] },
  { to: "/approvals", label: "Centre d'approbation", icon: ClipboardCheck, group: "Opérations de sécurité", permissions: ["approvals:own", "approvals:view"], badge: "approvals" },
  { to: "/audit", label: "Journal d'audit", icon: ScrollText, group: "Analyse et traçabilité", permissions: ["audit:view"] },
  { to: "/analytics", label: "Analyse des détections", icon: ChartColumn, group: "Analyse et traçabilité", permissions: ["analytics:view"] },
  { to: "/settings", label: "Paramètres", icon: Settings, group: "Administration", permissions: ["settings:view"] },
];

/** Un compte sans accès à la plateforme (approbateur) n'a que ses paramètres personnels : la catégorie Administration disparaît. */
const PERSONAL_SETTINGS = { label: "Mon compte", group: "Paramètres" } as const;

/** Entrées visibles pour ce compte, dérivées de ses permissions. Une catégorie sans entrée n'est pas affichée (Sidebar). */
export function navItems(user: SessionUser | null | undefined): NavItem[] {
  const personal = !can(user, "platform:view");
  return NAV_ITEMS.filter((i) => canAny(user, i.permissions)).map((i) => (i.to === "/settings" && personal ? { ...i, ...PERSONAL_SETTINGS } : i));
}

const matches = (i: NavItem, pathname: string) => (i.end ? pathname === i.to : pathname === i.to || pathname.startsWith(`${i.to}/`));

export function currentItem(pathname: string, user: SessionUser | null | undefined): NavItem | undefined {
  return navItems(user).find((i) => matches(i, pathname));
}

/** Page d'accueil : l'approbateur arrive sur le Centre d'approbation, les autres rôles sur la vue d'ensemble. */
export function landingPath(user: SessionUser | null | undefined): string {
  return can(user, "approvals:decide") && !can(user, "workspace:use") ? "/approvals" : "/";
}

/** Destination après connexion : la page demandée si ce compte peut l'ouvrir, sinon sa page d'accueil. */
export function afterLogin(user: SessionUser | null | undefined, requested: string): string {
  const pathname = requested.split(/[?#]/)[0];
  const page = NAV_ITEMS.find((i) => matches(i, pathname));
  return pathname === "/" || (page && !canAny(user, page.permissions)) ? landingPath(user) : requested;
}
