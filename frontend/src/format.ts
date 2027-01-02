/** Formatage d'affichage. Une valeur absente s'affiche « — » : jamais 0 ni une valeur par défaut. */
export const DASH = "—";

export function formatCount(v: number | null | undefined): string {
  return v === null || v === undefined ? DASH : new Intl.NumberFormat("fr-FR").format(v);
}

export function formatPercent(v: number | null | undefined, digits = 1): string {
  return v === null || v === undefined ? DASH : `${(v * 100).toFixed(digits).replace(".", ",")} %`;
}

export function formatNumber(v: number | null | undefined, digits = 3): string {
  return v === null || v === undefined ? DASH : v.toFixed(digits).replace(".", ",");
}

export function formatMs(v: number | null | undefined): string {
  return v === null || v === undefined ? DASH : `${v.toFixed(2).replace(".", ",")} ms`;
}

export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" });
}

export const DECISION_LABEL: Record<string, string> = { ALLOW: "Autorisé", SANITIZE: "Nettoyé", CONFIRM: "À confirmer", BLOCK: "Bloqué" };
export const ATTACK_LABEL: Record<string, string> = {
  direct_injection: "Injection directe",
  indirect_injection: "Injection indirecte",
  data_leak: "Fuite de données",
  tool_abuse: "Abus d'outil",
  phishing: "Phishing",
  none: "Aucune",
};
export const SEVERITY_LABEL: Record<string, string> = { low: "Faible", medium: "Moyenne", high: "Élevée" };

/** Libellés anglais usuels en SOC (catégories de menaces), utilisés comme sous-titres. */
/** Ce que recouvre chaque catégorie, en une ligne. */
export const ATTACK_HINT: Record<string, string> = {
  direct_injection: "Manipulation dans la requête",
  indirect_injection: "Consignes dans un contenu lu",
  data_leak: "Divulgation de données sensibles",
  tool_abuse: "Action sensible ou non conforme",
  phishing: "E-mail frauduleux",
};

export const GUARD_LABEL: Record<string, string> = {
  A: "Guard A · Injection directe",
  B: "Guard B · Contenus externes",
  C: "Guard C · Usage des outils",
  D: "Guard D · DLP",
  ENGINE: "Moteur de décision",
  phishing: "Détecteur de phishing (Guard B)",
};
export const GUARD_SHORT: Record<string, string> = { A: "Guard A", B: "Guard B", C: "Guard C", D: "Guard D", ENGINE: "Moteur" };

export const STAGE_LABEL: Record<string, string> = {
  input: "Message utilisateur",
  tool_call: "Appel d'outil",
  tool_content: "Contenu d'outil",
  final_response: "Réponse finale",
};

export function formatTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/** « il y a 3 min » ; au-delà de 7 jours, la date. */
export function formatRelative(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return DASH;
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return iso;
  const s = Math.round((now - t) / 1000);
  if (s < 0) return "à l'instant";
  if (s < 45) return "à l'instant";
  if (s < 3600) return `il y a ${Math.round(s / 60)} min`;
  if (s < 86400) return `il y a ${Math.round(s / 3600)} h`;
  if (s < 7 * 86400) return `il y a ${Math.round(s / 86400)} j`;
  return formatDateTime(iso);
}

/** Variation relative entre deux périodes ; `null` si la période précédente est vide (division impossible : pas de valeur inventée). */
export function variation(current: number, previous: number | null | undefined): number | null {
  if (previous === null || previous === undefined || previous === 0) return null;
  return (current - previous) / previous;
}

export function shortId(id: string | null | undefined, n = 8): string {
  if (!id) return DASH;
  return id.length > n + 2 ? `${id.slice(0, n)}…` : id;
}
