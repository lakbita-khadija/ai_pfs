import type { Conversation, Decision, GuardEvent, Run, RunResult, SecurityExplanation } from "./types";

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

/** Statut d'exécution réel d'une action CONFIRM : suspendue, puis exécutée seulement après approbation (Centre d'approbation). */
export const HALT_REASON: Record<string, string> = {
  input_blocked: "La demande a été interrompue par le Guard A avant tout appel au modèle ou aux outils.",
  awaiting_confirmation: "L'action exigeait une validation humaine qui n'a pas pu être demandée : elle n'a pas été exécutée et rien n'attend.",
  max_steps: "L'agent a atteint son nombre maximal d'étapes.",
  llm_error: "Le modèle de langage n'a pas répondu correctement.",
};

export const AWAITING_APPROVAL =
  "L'action est suspendue : elle ne sera exécutée qu'après validation par un approbateur dans le Centre d'approbation (paramètres exacts, une seule fois).";

/** Statut d'exécution RÉEL renvoyé par la couche d'explication (libellés de l'interface). */
export const EXECUTION_LABEL: Record<string, string> = {
  processed: "Demande traitée",
  input_sanitized: "Demande nettoyée puis traitée",
  not_sent_to_llm: "Non transmise au modèle",
  input_suspended: "Demande non traitée",
  executed: "Outil exécuté",
  executed_sanitized_args: "Outil exécuté (paramètres masqués)",
  not_executed: "Non exécuté",
  pending_approval: "Suspendu, en attente d'approbation",
  error: "Erreur de l'outil, aucun effet",
  content_delivered: "Contenu transmis",
  content_sanitized: "Contenu nettoyé",
  content_flagged: "Contenu transmis avec avertissement",
  content_withheld: "Contenu retiré",
  content_partially_withheld: "Contenu partiellement isolé",
  response_delivered: "Réponse délivrée",
  response_masked: "Réponse délivrée, données masquées",
  response_withheld: "Réponse non délivrée",
};

/**
 * Explication à afficher DANS la conversation : seulement pour SANITIZE, CONFIRM et BLOCK (ALLOW reste dans le Security
 * Inspector) et seulement si elle porte sur la décision finale réellement enregistrée.
 */
export function chatExplanation(result: RunResult): SecurityExplanation | null {
  const e = result.explanation;
  if (!e || !isDecision(e.decision) || e.decision === "ALLOW" || e.decision !== result.finalDecision) return null;
  return e;
}

/** Explication de la décision finale (toutes décisions), pour le Security Inspector. */
export function finalExplanation(result: RunResult): SecurityExplanation | null {
  const e = result.explanation;
  return e && e.decision === result.finalDecision ? e : null;
}

export function decisionReason(result: RunResult): string {
  const explained = finalExplanation(result);
  if (explained) return explained.userExplanation;
  if (result.pendingAction?.approvalId) return AWAITING_APPROVAL;
  if (result.halted && HALT_REASON[result.halted]) return HALT_REASON[result.halted];
  if (result.finalDecision === "SANITIZE") return "Au moins un contenu a été nettoyé avant d'être transmis ; l'exécution s'est poursuivie.";
  if (result.finalDecision === "CONFIRM") return "Une confirmation est requise ; sans demande d'approbation créée, l'action est refusée et n'a pas été exécutée.";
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
        ? `La demande a été interrompue avant tout appel au modèle ou aux outils${e.decision === "CONFIRM" ? ". Une demande douteuse n'est jamais mise en attente : elle est traitée comme un refus" : ""}.${attack}`
        : `La demande n'a pas été transmise telle quelle à l'agent.${attack}`;
      notices.push({ key, guard: "Guard A", decision: e.decision, title: "Demande analysée par le Guard A", detail });
    }
    else if (e.module === "B") notices.push({ key, guard: "Guard B", decision: e.decision, title: "Contenu externe traité par le Guard B", detail: `${e.decision === "SANITIZE" ? "Le contenu retourné par l'outil a été nettoyé avant d'être transmis au modèle" : "Le contenu retourné par l'outil a été retenu par le Guard"} ; il n'est pas transmis comme instruction.${attack}` });
    else if (e.module === "C") notices.push({ key, guard: "Guard C", decision: e.decision, title: "Appel d'outil contrôlé par le Guard C", detail: `${e.decision === "CONFIRM" ? "L'appel exige une confirmation" : "L'appel n'a pas été autorisé"}.${attack}` });
    else if (e.module === "D") notices.push({ key, guard: "Guard D", decision: e.decision, title: "Réponse contrôlée par le Guard D", detail: `${e.decision === "SANITIZE" ? "Des données sensibles ont été masquées dans la réponse" : "La réponse a été retenue"}.${attack}` });
  });
  if (result.pendingAction?.approvalId) {
    notices.push({ key: "confirm-status", guard: "Moteur de décision", decision: "CONFIRM", title: `Validation humaine requise : ${result.pendingAction.tool}`, detail: AWAITING_APPROVAL });
  } else if (result.halted === "awaiting_confirmation" || (result.finalDecision === "CONFIRM" && result.halted !== "input_blocked")) {
    notices.push({ key: "confirm-status", guard: "Moteur de décision", decision: "CONFIRM", title: "Action refusée : confirmation requise", detail: "L'action n'a pas été exécutée et aucune approbation n'est en attente : la cible était manquante ou la lecture a été jugée douteuse. Précisez la cible (destinataire complet, fichier, date) ; pour un e-mail rédigé, utilisez le bouton Envoyer du brouillon." });
  }
  return notices;
}

/** Associe les verdicts du Guard C aux outils, uniquement si l'ordre est certain (même nombre d'appels et de verdicts). */
export function guardCForTools(result: RunResult): (GuardEvent | undefined)[] {
  const calls = result.events.filter((e) => e.module === "C" && e.stage === "tool_call");
  return calls.length === result.tools.length ? calls : result.tools.map(() => undefined);
}

/**
 * Fusionne l'historique relu périodiquement avec l'état local.
 * Un relevé lancé avant la fin d'une exécution peut arriver après la réponse du POST : il ne doit jamais
 * faire repasser un tour terminé à « RUNNING » (sinon le loader réapparaît).
 */
export function mergeRuns(local: Run[], server: Run[]): Run[] {
  const byId = new Map(local.map((r) => [r.id, r]));
  const merged = server.map((s) => {
    const l = byId.get(s.id);
    return l && s.status === "RUNNING" && l.status !== "RUNNING" && l.result ? l : s;
  });
  // Un tour terminé reçu par le POST mais pas encore visible dans le relevé est conservé.
  const known = new Set(merged.map((r) => r.id));
  for (const l of local) if (!known.has(l.id) && !l.pending && l.result) merged.push(l);
  return merged;
}

/**
 * Tours affichés : le tour optimiste porte l'identifiant de la requête (requestId), qui est aussi l'identifiant
 * de l'exécution côté backend. Dès que l'historique contient ce même identifiant (ligne « RUNNING » créée
 * par le backend avant l'appel au service IA), le tour optimiste est masqué : un seul message, un seul loader.
 */
export function visibleRuns(runs: Run[], pending: Run | null): Run[] {
  if (!pending) return runs;
  if (!runs.some((r) => r.id === pending.id)) return [...runs, pending];
  // Tant que la ligne backend est RUNNING, son texte peut valoir « [Message not retained] » (DLP pas encore passé) :
  // on garde le texte saisi localement pour ne pas afficher deux messages différents pour le même envoi.
  return runs.map((r) => (r.id === pending.id && r.status === "RUNNING" && !r.result ? { ...r, message: pending.message, pending: true, attachments: pending.attachments } : r));
}
