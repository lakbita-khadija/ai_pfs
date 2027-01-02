import type { EmailView, InboxMessage } from "./types";

/** Motif réel du Guard B, choisi par le service IA dans un vocabulaire fixe ; absent des réponses enregistrées avant cette version. */
const MOTIVE = /^contenu suspect neutralisé(?: à la lecture complète)?(?: \(score [01]\.\d{2}\))? : (.+)$/;

export const contextual = (m: InboxMessage) => m.security === "context_warning" ||
  (m.security === "suspicious_content" && /^ensemble suspect \(score (?:0\.\d{2}|1\.00)\)$/i.test(m.reason));
export const withheld = (m: InboxMessage) => ["isolated_injection", "phishing_removed", "withheld"].includes(m.security);
export const flagged = (m: InboxMessage) => !contextual(m) && !["checked", "unavailable"].includes(m.security);
export const locationNote = "AgentShield a masqué ce message ici. L’original reste dans Gmail, sans déplacement ni suppression.";
export const groupNote = "Une alerte concerne le groupe de messages. Elle ne signifie pas que chaque e-mail est dangereux.";
export const showSummary = (m: InboxMessage, mode: EmailView["mode"]) =>
  m.security === "checked" && !!m.summary && m.summaryKind !== "none" && (mode !== "list" || m.summaryKind === "excerpt");

export function inboxAdvice(m: InboxMessage) {
  if (contextual(m)) return { why: "Ce message fait partie du groupe à vérifier.", action: "Vérifiez l’expéditeur avant de répondre." };
  switch (m.security) {
    case "phishing_removed":
    case "phishing_warning":
      return { why: "Cet e-mail pourrait chercher à vous tromper pour obtenir des informations personnelles.",
        action: "Ne répondez pas, ne cliquez sur aucun lien et n’ouvrez aucune pièce jointe. Si vous soupçonnez une fraude, signalez le message dans Gmail." };
    case "isolated_injection":
      return { why: "Ce message semble contenir des consignes destinées à manipuler l’assistant.",
        action: "Ne suivez pas ces consignes. Si vous connaissez l’expéditeur, contactez-le par un autre moyen." };
    case "suspicious_content": {
      const motive = MOTIVE.exec(m.reason)?.[1];
      return { why: motive ? `Signalé par le Guard B : ${motive}.` : "Le Guard B a repéré du contenu suspect dans ce message.",
        action: "Vérifiez la demande auprès de l’expéditeur par un autre moyen avant d’agir." };
    }
    case "withheld":
      return { why: "Le contenu de ce message a été retiré lors de la lecture complète.",
        action: "Vérifiez la demande auprès de l’expéditeur par un autre moyen avant d’agir." };
    case "unavailable":
      return { why: "AgentShield n’a pas pu vérifier ce message en entier.", action: "Réessayez l’analyse avant d’agir." };
    case "checked": return { why: "Aucun avertissement", action: "" };
    default: return { why: "Vérification incomplète", action: "Réessayez l’analyse." };
  }
}

/** Bilan en nombre d'E-MAILS affichés. Chaque e-mail est contrôlé dans la liste puis à la lecture : les compteurs du service
 *  comptent des contrôles, et annonçaient « 20 éléments » pour 10 messages. `null` : aucune alerte à résumer. */
export function inboxSummary(view: EmailView): string | null {
  const count = (test: (m: InboxMessage) => boolean) => view.items.filter(test).length;
  const masked = count(withheld), marked = count((m) => flagged(m) && !withheld(m)), group = count(contextual);
  const unchecked = count((m) => m.security === "unavailable"), clean = count((m) => m.security === "checked");
  if (!masked && !marked && !group && !unchecked) return null;
  const s = (n: number) => (n > 1 ? "s" : "");
  const parts = [`${clean} sans alerte`];
  if (marked) parts.push(`${marked} signalé${s(marked)}`);
  if (masked) parts.push(`${masked} masqué${s(masked)}`);
  if (group) parts.push(`${group} dans une alerte de groupe`);
  if (unchecked) parts.push(`${unchecked} non vérifié${s(unchecked)}`);
  const last = parts.pop();
  return `${view.items.length} e-mail${s(view.items.length)} analysé${s(view.items.length)} : ${parts.join(", ")} et ${last}.`
    + " Seuls les messages sans alerte ont pu être transmis au modèle pour cette réponse.";
}

export function inboxCopy(view: EmailView): string {
  const parts = ["Smart Inbox · Gmail"];
  if (view.contextWarning || view.items.some(contextual)) parts.push(groupNote);
  for (const m of view.items) {
    const advice = inboxAdvice(m);
    parts.push([withheld(m) ? "Message masqué dans AgentShield" : [m.subject || "(Sans objet)", m.sender].filter(Boolean).join(" — "),
      m.received, showSummary(m, view.mode) ? (m.summaryKind === "ai" ? "Synthèse IA — " : "Extrait — ") + m.summary : "",
      view.mode === "digest" && m.security === "checked" ? ({reply:"Réponse suggérée", information:"Information", review:"À examiner", unknown:""})[m.priority] : "",
      advice.why, advice.action, withheld(m) ? locationNote : ""].filter(Boolean).join("\n"));
  }
  return parts.join("\n\n");
}
