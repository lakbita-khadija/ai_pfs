import type { SessionUser } from "./types";

/**
 * Permissions d'interface. Source de vérité : `SessionUser.permissions` renvoyé par le backend (ma.agentshield.auth.Permissions).
 * La table ci-dessous n'est qu'un repli pour une session ancienne qui ne les fournirait pas ; elle reproduit exactement la règle
 * du backend. Masquer une page ou un bouton est un confort : chaque endpoint contrôle lui-même le rôle.
 */
export type Permission =
  | "overview:view" | "workspace:use" | "events:view" | "incidents:view" | "incidents:manage" | "approvals:view" | "approvals:own"
  | "approvals:decide" | "audit:view" | "audit:export" | "analytics:view" | "settings:view" | "platform:view" | "integrations:check"
  | "integrations:manage";

const COMMON: Permission[] = ["overview:view", "workspace:use", "events:view", "incidents:view", "approvals:own", "analytics:view", "settings:view", "platform:view"];
export const ROLE_PERMISSIONS: Record<string, Permission[]> = {
  ANALYST: [...COMMON, "incidents:manage", "audit:view", "integrations:check"],
  APPROVER: ["overview:view", "approvals:view", "approvals:decide", "audit:view", "settings:view"],
  ADMIN: [...COMMON, "incidents:manage", "approvals:view", "approvals:decide", "audit:view", "audit:export", "integrations:check", "integrations:manage"],
};

export function permissionsOf(user: SessionUser | null | undefined): Set<Permission> {
  if (!user) return new Set();
  if (Array.isArray(user.permissions)) return new Set(user.permissions as Permission[]);
  const role = String(user.role ?? "").toUpperCase().replace(/^ROLE_/, "");
  return new Set(ROLE_PERMISSIONS[role] ?? []);
}

export function can(user: SessionUser | null | undefined, permission: Permission): boolean {
  return permissionsOf(user).has(permission);
}

/** Page d'une adresse interne ouverte avec l'une de ces permissions. */
export function canAny(user: SessionUser | null | undefined, permissions: Permission[]): boolean {
  const granted = permissionsOf(user);
  return permissions.some((p) => granted.has(p));
}

export const ROLE_LABEL: Record<string, string> = { ANALYST: "Analyste sécurité", APPROVER: "Approbateur", ADMIN: "Administrateur" };
