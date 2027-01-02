import type { GuardAlert } from "../types";

/**
 * Parcours de sécurité d'une demande, construit UNIQUEMENT à partir des décisions enregistrées par le backend. Règle centrale :
 * un Guard sans décision enregistrée n'est jamais présenté comme validé. Il est « Non évalué », ou « Non applicable » pour le
 * Guard B lorsque d'autres contrôles ont eu lieu mais qu'aucun contenu externe n'a été lu.
 */
export type StepId = "A" | "B" | "C" | "D" | "ENGINE";
export type StepState = "ALLOW" | "SANITIZE" | "CONFIRM" | "BLOCK" | "NOT_APPLICABLE" | "NOT_EVALUATED";
export interface PathStep { id: StepId; name: string; role: string; state: StepState; text: string; verdicts: GuardAlert[]; determining: boolean; executed: boolean }

const ORDER: StepId[] = ["A", "B", "C", "D", "ENGINE"];
const SEVERITY = ["ALLOW", "SANITIZE", "CONFIRM", "BLOCK"];
export const STEP_META: Record<StepId, { name: string; role: string }> = {
  A: { name: "Guard A", role: "Analyse de la requête" },
  B: { name: "Guard B", role: "Contrôle des contenus externes" },
  C: { name: "Guard C", role: "Cohérence de l'action" },
  D: { name: "Guard D", role: "Protection des données" },
  ENGINE: { name: "Moteur de décision", role: "Synthèse des contrôles" },
};
export const STEP_STATE_LABEL: Record<StepState, string> = {
  ALLOW: "Autorisé", SANITIZE: "Nettoyé", CONFIRM: "À confirmer", BLOCK: "Bloqué", NOT_APPLICABLE: "Non applicable", NOT_EVALUATED: "Non évalué",
};

const TEXT: Record<StepId, Record<string, string>> = {
  A: {
    ALLOW: "Aucune tentative de manipulation détectée dans la requête.", SANITIZE: "La requête a été nettoyée avant d'être transmise à l'agent.",
    CONFIRM: "La requête est douteuse : une vérification humaine est demandée.", BLOCK: "La requête a été bloquée avant d'atteindre l'agent.",
  },
  B: {
    ALLOW: "Aucune instruction suspecte dans les contenus lus par l'agent.", SANITIZE: "Le contenu externe a été nettoyé avant d'être lu par l'agent.",
    CONFIRM: "Un contenu externe est suspect : une vérification humaine est demandée.", BLOCK: "Un contenu externe a été retiré avant d'être lu par l'agent.",
  },
  C: {
    ALLOW: "L'action est conforme à la demande et à la politique.", SANITIZE: "Les paramètres de l'action ont été nettoyés.",
    CONFIRM: "L'action est sensible : elle exige une décision humaine.", BLOCK: "L'action a été bloquée.",
  },
  D: {
    ALLOW: "Aucune fuite de données sensibles détectée.", SANITIZE: "Des données sensibles ont été masquées.",
    CONFIRM: "Des données sensibles sont possibles : une vérification humaine est demandée.", BLOCK: "L'action a été bloquée pour protéger des données sensibles.",
  },
  ENGINE: {
    ALLOW: "L'action est autorisée.", SANITIZE: "L'action est autorisée après nettoyage.",
    CONFIRM: "L'action est suspendue jusqu'à une décision humaine.", BLOCK: "L'action est bloquée.",
  },
};
/** Motifs stables du Guard C, en clair. Un code inconnu garde le texte général : il reste lisible dans le détail technique. */
const REASON: Record<string, string> = {
  C_UNKNOWN_RECIPIENT: "Le destinataire ne figure pas parmi les contacts connus.",
  C_SENSITIVE_ACTION: "Cette action modifie ou partage des données : elle exige une décision humaine.",
  C_SENSITIVE_FILE: "L'action porte sur un fichier sensible ou marqué important.",
  C_SENSITIVE_SEARCH: "L'action recherche des données sensibles.",
  C_INCOHERENT_ACTION: "L'action ne correspond pas à la demande initiale.",
  C_WRONG_TARGET: "L'action vise une autre cible que celle nommée dans la demande.",
  C_COHERENCE_UNVERIFIED: "La cohérence avec la demande initiale n'a pas pu être vérifiée.",
  C_HIJACKED_ACTION: "L'action suit un contenu qui contenait des instructions malveillantes.",
};

const rank = (d: string) => SEVERITY.indexOf(d);

/** `suspended` : l'action attend (ou a attendu) un humain. Un moteur sans objection ne l'a donc pas « autorisée » à lui seul. */
export function guardPath(decisions: GuardAlert[] | null | undefined, suspended = false): PathStep[] {
  const all = decisions ?? [];
  // Ordre réel d'enregistrement : un Guard exécuté prend la place de son premier verdict ; les autres gardent leur place habituelle.
  const firstAt = (id: StepId) => all.findIndex((d) => d.module === id);
  const guards = ORDER.slice(0, 4);
  const executed = guards.filter((g) => firstAt(g) >= 0).sort((x, y) => firstAt(x) - firstAt(y));
  let next = 0;
  const sequence: StepId[] = [...guards.map((g) => (firstAt(g) >= 0 ? executed[next++] : g)), "ENGINE"];
  const engine = all.filter((d) => d.module === "ENGINE").at(-1)?.decision;

  return sequence.map((id) => {
    const own = all.filter((d) => d.module === id);
    const verdicts = [...new Map(own.map((v) => [JSON.stringify(v), v])).values()];
    // Un Guard : son verdict le plus sévère. Le moteur : sa dernière décision, celle qui a suspendu l'action.
    const main = id === "ENGINE" ? own.at(-1) : own.reduce<GuardAlert | undefined>((w, v) => (!w || rank(v.decision) > rank(w.decision) ? v : w), undefined);
    const base = { id, ...STEP_META[id], verdicts };
    if (!main) {
      const notApplicable = id === "B" && all.length > 0;
      return {
        ...base, state: notApplicable ? "NOT_APPLICABLE" : "NOT_EVALUATED", determining: false, executed: false,
        text: notApplicable ? "Aucun contrôle de contenu externe enregistré pour cette demande." : "Aucune décision enregistrée : ce contrôle n'est pas considéré comme réussi.",
      };
    }
    const known = rank(main.decision) >= 0;
    return {
      ...base, executed: true,
      state: !known ? "NOT_EVALUATED" : suspended && id === "ENGINE" && main.decision === "ALLOW" ? "CONFIRM" : (main.decision as StepState),
      determining: id !== "ENGINE" && main.decision !== "ALLOW" && main.decision === engine,
      text: (suspended && id === "ENGINE" && main.decision === "ALLOW" && "Aucun contrôle ne s'y oppose, mais cette action exige toujours une décision humaine.") || (main.decision !== "ALLOW" && main.reasonCode && id !== "ENGINE" && REASON[main.reasonCode]) || TEXT[id][main.decision] || `Décision enregistrée : ${main.decision}.`,
    };
  });
}
