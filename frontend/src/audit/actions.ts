import {
  Ban, CalendarX2, CheckCheck, CircleX, ClipboardPlus, Download, FilePenLine, FolderKanban, KeyRound, LogIn, LogOut, MessageSquareText, NotebookPen, Plug, RotateCcw,
  Send, ShieldX, ThumbsUp, type LucideIcon,
} from "lucide-react";
import type { AuditLogEntry } from "../types";

export type EventTone = "allow" | "block" | "sanitize" | "brand" | "neutral";
interface Meta { label: string; icon: LucideIcon; tone: EventTone; /** Décision humaine portée par l'événement, distincte du résultat technique. */ human?: "Approuvée" | "Refusée" | "Expirée" }

const META: Record<string, Meta> = {
  AUTH_LOGIN: { label: "Connexion", icon: LogIn, tone: "neutral" },
  AUTH_LOGOUT: { label: "Déconnexion", icon: LogOut, tone: "neutral" },
  WORKSPACE_RUN: { label: "Message traité par l'agent", icon: MessageSquareText, tone: "brand" },
  APPROVAL_REQUESTED: { label: "Demande d'approbation créée", icon: ClipboardPlus, tone: "brand" },
  APPROVAL_REVISED: { label: "Demande révisée", icon: FilePenLine, tone: "neutral" },
  APPROVAL_APPROVED: { label: "Demande approuvée", icon: ThumbsUp, tone: "allow", human: "Approuvée" },
  APPROVAL_REJECTED: { label: "Demande refusée", icon: Ban, tone: "block", human: "Refusée" },
  APPROVAL_SELF_DENIED: { label: "Auto-approbation refusée", icon: ShieldX, tone: "block" },
  APPROVAL_UNAUTHORIZED: { label: "Décision refusée : compte non habilité", icon: KeyRound, tone: "block" },
  APPROVAL_REPLAY_DENIED: { label: "Rejeu refusé : demande déjà traitée", icon: RotateCcw, tone: "block" },
  APPROVAL_DECISION_DENIED: { label: "Décision refusée : expirée ou paramètres changés", icon: ShieldX, tone: "block" },
  APPROVAL_EXPIRED: { label: "Demande expirée", icon: CalendarX2, tone: "sanitize", human: "Expirée" },
  ACTION_EXECUTED: { label: "Action exécutée", icon: CheckCheck, tone: "allow" },
  ACTION_FAILED: { label: "Échec d'exécution", icon: CircleX, tone: "block" },
  ACTION_BLOCKED: { label: "Action bloquée à l'exécution", icon: ShieldX, tone: "block" },
  DRAFT_SEND_REQUESTED: { label: "Envoi d'un brouillon demandé", icon: Send, tone: "brand" },
  DRAFT_EDITED: { label: "Brouillon modifié", icon: FilePenLine, tone: "neutral" },
  INCIDENT_OPENED: { label: "Incident ouvert", icon: FolderKanban, tone: "sanitize" },
  INCIDENT_STATUS_CHANGED: { label: "Statut d'incident modifié", icon: FolderKanban, tone: "neutral" },
  INCIDENT_NOTE_ADDED: { label: "Note d'incident ajoutée", icon: NotebookPen, tone: "neutral" },
  INTEGRATIONS_CHECKED: { label: "Intégrations vérifiées", icon: Plug, tone: "neutral" },
  AUDIT_EXPORTED: { label: "Journal exporté", icon: Download, tone: "neutral" },
};

export const ACTION_LABEL: Record<string, string> = Object.fromEntries(Object.entries(META).map(([k, v]) => [k, v.label]));
/** Un code inconnu (version plus récente du serveur) garde son nom technique : il n'est jamais masqué. */
export const actionMeta = (action: string): Meta => META[action] ?? { label: action, icon: NotebookPen, tone: "neutral" };

export const actorName = (actor: string) => (actor === "system" ? "Système" : actor);
export const RESOURCE_LABEL: Record<string, string> = { approval: "Demande", conversation: "Conversation", incident: "Incident", session: "Session", audit: "Journal", integration: "Intégration", integrations: "Intégrations" };

/** Résultat TECHNIQUE de l'opération journalisée. Un refus d'approbation bien enregistré est « Réussi » : ce n'est pas une approbation. */
export const OUTCOME: Record<string, { label: string; tone: "allow" | "block" | "sanitize" }> = {
  SUCCESS: { label: "Réussi", tone: "allow" },
  FAILURE: { label: "Échec", tone: "block" },
  DENIED: { label: "Refusé", tone: "sanitize" },
};

export function explain(e: AuditLogEntry): string | null {
  if (e.action === "APPROVAL_REJECTED" && e.outcome === "SUCCESS") return "La demande a été refusée : l'action n'a pas été exécutée. « Réussi » signifie seulement que ce refus a été correctement enregistré.";
  if (e.action === "APPROVAL_APPROVED" && e.outcome === "SUCCESS") return "La demande a été approuvée. L'exécution est une étape distincte, tracée par son propre événement.";
  if (e.action === "APPROVAL_EXPIRED") return "Aucune décision n'a été prise dans le délai : l'action n'a pas été exécutée.";
  if (e.action === "WORKSPACE_RUN" && e.decision === "BLOCK") return "Le message a été bloqué par les contrôles. « Réussi » signifie que ce traitement s'est déroulé et a été enregistré normalement.";
  if (e.outcome === "DENIED") return "L'opération a été refusée par le serveur : elle n'a eu aucun effet.";
  if (e.outcome === "FAILURE") return "L'opération n'a pas abouti.";
  return null;
}
