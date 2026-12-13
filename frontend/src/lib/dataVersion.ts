import { useSyncExternalStore } from "react";

/**
 * Invalidation de cache entre pages : après une opération importante (décision d'approbation, incident ouvert, message du
 * Workspace), le sujet concerné change de version et les vues abonnées se rechargent. Aucune donnée n'est stockée ici.
 */
export type Topic = "events" | "approvals" | "incidents" | "integrations";
const versions: Record<Topic, number> = { events: 0, approvals: 0, incidents: 0, integrations: 0 };
const listeners = new Set<() => void>();

export function invalidate(...topics: Topic[]): void {
  for (const t of topics) versions[t] += 1;
  listeners.forEach((l) => l());
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
}

export function useDataVersion(...topics: Topic[]): string {
  return useSyncExternalStore(subscribe, () => topics.map((t) => versions[t]).join("."));
}
