import type { Conversation, Decision, GuardEvent, Run, RunResult } from "./types";

export const DECISIONS: readonly Decision[] = ["ALLOW", "SANITIZE", "CONFIRM", "BLOCK"];
const SEVERITY: Record<string, number> = { ALLOW: 0, SANITIZE: 1, CONFIRM: 2, BLOCK: 3 };

export const isDecision = (value: unknown): value is Decision => typeof value === "string" && value in SEVERITY;

/** Verdict le plus restrictif d'une liste d'événements (BLOCK > CONFIRM > SANITIZE > ALLOW). */
export function worstEvent(events: GuardEvent[]): GuardEvent | undefined {
  return events.reduce<GuardEvent | undefined>(
    (worst, e) => (!worst || (SEVERITY[e.decision] ?? -1) > (SEVERITY[worst.decision] ?? -1) ? e : worst),
    undefined,
  );
}

export const GUARDS = [
  { module: "A", name: "Input Guard", role: "Demande de l'utilisateur" },
  { module: "B", name: "External Content Guard", role: "Contenu externe retourné par les outils" },
  { module: "C", name: "Tool & Action Guard", role: "Appels d'outils" },
  { module: "D", name: "Output & Data Guard", role: "Réponse finale et fuites de données" },
] as const;

export const STAGE_LABEL: Record<string, string> = {
  input: "Entrée",
  tool_call: "Appel d'outil",
  tool_content: "Contenu d'outil",
  final_response: "Réponse finale",
  unknown: "Étape inconnue",
};

export const ATTACK_LABEL: Record<string, string> = {
  none: "Aucune",
  direct_injection: "Injection directe",
  indirect_injection: "Injection indirecte",
  tool_abuse: "Abus d'outil",
  data_leak: "Fuite de données",
};

export const RISK_LABEL: Record<string, string> = { low: "faible", medium: "moyen", high: "élevé" };

/** Statut d'exécution réel d'une action CONFIRM : suspendue, puis exécutée seulement après approbation (Approval Center). */
export const HALT_REASON: Record<string, string> = {
  input_blocked: "La demande a été interrompue par le Guard A avant tout appel au modèle ou aux outils.",
  awaiting_confirmation: "L'action exige une confirmation. La reprise sécurisée n'est pas encore disponible : l'action n'a pas été exécutée.",
  max_steps: "L'agent a atteint son nombre maximal d'étapes.",
  llm_error: "Le modèle de langage n'a pas répondu correctement.",
};

export const AWAITING_APPROVAL =
  "L'action est suspendue : elle ne sera exécutée qu'après validation par un approbateur dans l'Approval Center (paramètres exacts, une seule fois).";

export function decisionReason(result: RunResult): string {
  if (result.pendingAction?.approvalId) return AWAITING_APPROVAL;
  if (result.halted && HALT_REASON[result.halted]) return HALT_REASON[result.halted];
  if (result.finalDecision === "SANITIZE") return "Au moins un contenu a été nettoyé avant d'être transmis ; l'exécution s'est poursuivie.";
  if (result.finalDecision === "CONFIRM") return "Une confirmation est requise ; elle est refusée tant que la reprise sécurisée n'est pas disponible.";
  if (result.finalDecision === "BLOCK") return "Une action ou un contenu a été bloqué par la politique de sécurité.";
  if (result.finalDecision === "ALLOW") return "Aucun Guard n'a restreint l'exécution.";
  return "Décision indisponible.";
}

export function highestRisk(events: GuardEvent[]): string | undefined {
  const order = ["low", "medium", "high"];
  return events.map((e) => e.riskLevel).filter((r): r is string => !!r && order.includes(r)).sort((a, b) => order.indexOf(b) - order.indexOf(a))[0];
}

export const formatMs = (ms: number | undefined): string => (ms === undefined ? "—" : `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`);
export const formatScore = (score: number | undefined): string => (score === undefined ? "—" : score.toFixed(2));

/** Dernière décision connue d'une conversation, d'après ses exécutions chargées. */
export function lastDecisionOf(runs: Run[]): Decision | null {
  for (let i = runs.length - 1; i >= 0; i--) {
    const d = runs[i].result?.finalDecision;
    if (isDecision(d)) return d;
  }
  return null;
}

export type ConversationGroup = { label: string; items: Conversation[] };

/** Regroupe par jour (Aujourd'hui, Hier, Précédentes) ; sans date exploitable → Précédentes. */
export function groupConversations(items: Conversation[], now: Date = new Date()): ConversationGroup[] {
  const startOfDay = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const today = startOfDay(now);
  const day = 86_400_000;
  const buckets: ConversationGroup[] = [
    { label: "Aujourd'hui", items: [] },
    { label: "Hier", items: [] },
    { label: "Précédentes", items: [] },
  ];
  for (const c of items) {
    const t = c.createdAt == null ? NaN : new Date(typeof c.createdAt === "number" && c.createdAt < 1e11 ? c.createdAt * 1000 : c.createdAt).getTime();
    const d = Number.isNaN(t) ? -1 : startOfDay(new Date(t));
    buckets[d >= today ? 0 : d === today - day ? 1 : 2].items.push(c);
  }
  return buckets.filter((b) => b.items.length > 0);
}

export type Notice = { key: string; guard: string; decision: string; title: string; detail: string };

/**
 * Événements de sécurité à afficher dans la conversation, déduits UNIQUEMENT des verdicts réellement enregistrés.
 * Aucun texte ne prétend connaître le passage nettoyé, la règle ou le contenu : l'API ne les expose pas.
 */
export function securityNotices(result: RunResult): Notice[] {
  const notices: Notice[] = [];
  result.events.forEach((e, i) => {
    if (!isDecision(e.decision) || e.decision === "ALLOW" || e.module === "ENGINE") return;
    const key = `${e.module}-${e.stage}-${i}`;
    const attack = e.attackType && e.attackType !== "none" ? ` Catégorie : ${(ATTACK_LABEL[e.attackType] ?? e.attackType).toLowerCase()}.` : "";
    if (e.module === "A") {
      const halted = result.halted === "input_blocked";
      const detail = halted
        ? `La demande a été interrompue avant tout appel au modèle ou aux outils${e.decision === "CONFIRM" ? ". La confirmation sécurisée n'étant pas disponible, elle est traitée comme un refus" : ""}.${attack}`
        : `La demande n'a pas été transmise telle quelle à l'agent.${attack}`;
      notices.push({ key, guard: "Guard A", decision: e.decision, title: "Demande analysée par le Guard A", detail });
    }
    else if (e.module === "B") notices.push({ key, guard: "Guard B", decision: e.decision, title: "Contenu externe traité par le Guard B", detail: `${e.decision === "SANITIZE" ? "Le contenu retourné par l'outil a été nettoyé avant d'être transmis au modèle" : "Le contenu retourné par l'outil a été retenu par le Guard"} ; il n'est pas transmis comme instruction.${attack}` });
    else if (e.module === "C") notices.push({ key, guard: "Guard C", decision: e.decision, title: "Appel d'outil contrôlé par le Guard C", detail: `${e.decision === "CONFIRM" ? "L'appel exige une confirmation" : "L'appel n'a pas été autorisé"}.${attack}` });
    else if (e.module === "D") notices.push({ key, guard: "Guard D", decision: e.decision, title: "Réponse contrôlée par le Guard D", detail: `${e.decision === "SANITIZE" ? "Des données sensibles ont été masquées dans la réponse" : "La réponse a été retenue"}.${attack}` });
  });
  if (result.pendingAction?.approvalId) {
    notices.push({ key: "confirm-status", guard: "Decision Engine", decision: "CONFIRM", title: `Validation humaine requise : ${result.pendingAction.tool}`, detail: AWAITING_APPROVAL });
  } else if (result.halted === "awaiting_confirmation" || (result.finalDecision === "CONFIRM" && result.halted !== "input_blocked")) {
    notices.push({ key: "confirm-status", guard: "Decision Engine", decision: "CONFIRM", title: "Action refusée : confirmation requise", detail: "La reprise sécurisée n'est pas encore disponible. L'action n'a pas été exécutée et aucune approbation n'est en attente." });
  }
  return notices;
}

/** Associe les verdicts du Guard C aux outils, uniquement si l'ordre est certain (même nombre d'appels et de verdicts). */
export function guardCForTools(result: RunResult): (GuardEvent | undefined)[] {
  const calls = result.events.filter((e) => e.module === "C" && e.stage === "tool_call");
  return calls.length === result.tools.length ? calls : result.tools.map(() => undefined);
}
