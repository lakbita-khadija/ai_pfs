/** Onglets du panneau droit du Workspace (Emails, Drive, Agenda), pilotés par l'URL : /workspace?panel=emails. */
export const PANELS = ["emails", "drive", "agenda"] as const;
export type PanelId = (typeof PANELS)[number];

export function panelFrom(search: string): PanelId | null {
  const p = new URLSearchParams(search).get("panel");
  return (PANELS as readonly string[]).includes(p ?? "") ? (p as PanelId) : null;
}
