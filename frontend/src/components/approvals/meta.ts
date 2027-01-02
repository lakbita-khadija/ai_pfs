import type { ApprovalStatus } from "../../types";

export type StatusTone = "sanitize" | "allow" | "block" | "neutral";
export const STATUS_TONE: Record<string, StatusTone> = { PENDING: "sanitize", APPROVED: "allow", REJECTED: "block", EXPIRED: "neutral", CANCELLED: "neutral" };
export const EXEC_TONE: Record<string, StatusTone> = { EXECUTED: "allow", FAILED: "block", BLOCKED: "block", EXECUTING: "sanitize", NOT_STARTED: "neutral" };
export const STATUS_TABS: { id: ApprovalStatus | "ALL"; label: string }[] = [
  { id: "PENDING", label: "En attente" },
  { id: "APPROVED", label: "Approuvées" },
  { id: "REJECTED", label: "Refusées" },
  { id: "EXPIRED", label: "Expirées" },
  { id: "CANCELLED", label: "Annulées" },
  { id: "ALL", label: "Toutes" },
];

/** Conséquences concrètes de l'action, affichées avant toute décision. */
export const CONSEQUENCE: Record<string, string> = {
  send_email: "Un e-mail sera envoyé depuis le compte connecté au destinataire indiqué. Un envoi ne peut pas être annulé.",
  reply_email: "Une réponse sera envoyée dans le fil de discussion d'origine. Un envoi ne peut pas être annulé.",
  forward_email: "L'e-mail (et ses pièces jointes) sera transféré au destinataire indiqué.",
  create_draft: "Un brouillon sera créé dans la boîte du compte connecté ; rien ne sera envoyé.",
  label_email: "Une étiquette sera appliquée à l'e-mail.",
  archive_email: "L'e-mail sera retiré de la boîte de réception (archivé, non supprimé).",
  upload_drive_file: "Un fichier sera créé dans le dossier Drive autorisé.",
  save_attachment_to_drive: "La pièce jointe sera enregistrée dans le dossier Drive autorisé.",
  upload_attachment_to_drive: "Le fichier original joint dans le Workspace (et non un résumé ni une copie texte) sera importé dans le dossier Drive autorisé, après revérification de sa taille et de son empreinte SHA-256.",
  share_drive_file: "Le document sera partagé avec la personne indiquée, qui pourra y accéder.",
  delete_file: "Le fichier sera supprimé.",
  create_calendar_event: "Un événement sera créé dans l'agenda ; les participants indiqués peuvent recevoir une invitation.",
  reply_all_email: "Une réponse sera envoyée dans le fil d'origine à l'expéditeur ET à tous les destinataires du message d'origine (copie calculée par AgentShield, pas par l'IA). Un envoi ne peut pas être annulé.",
  mark_email_read: "L'état lu / non lu du message sera modifié dans Gmail.",
  remove_email_label: "L'étiquette indiquée sera retirée du message (le message n'est pas supprimé).",
};

export const HISTORY_LABEL: Record<string, string> = {
  APPROVAL_REQUESTED: "Demande créée par l'agent",
  CREATED: "Demande créée par l'agent",
  APPROVAL_REVISED: "Brouillon modifié avant décision",
  APPROVAL_APPROVED: "Approuvée",
  APPROVAL_REJECTED: "Refusée",
  APPROVAL_SELF_DENIED: "Auto-approbation refusée",
  APPROVAL_UNAUTHORIZED: "Décision refusée : compte non habilité",
  APPROVAL_REPLAY_DENIED: "Rejeu refusé : demande déjà traitée",
  APPROVAL_DECISION_DENIED: "Décision refusée : expirée ou paramètres changés",
  APPROVAL_EXPIRED: "Demande expirée",
  ACTION_EXECUTED: "Exécution confirmée par l'outil",
  ACTION_FAILED: "Échec de l'exécution",
  ACTION_BLOCKED: "Bloquée par la politique à l'exécution",
  DRAFT_SEND_REQUESTED: "Envoi du brouillon demandé",
  DRAFT_EDITED: "Brouillon modifié",
};
