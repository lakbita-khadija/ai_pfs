import { Check, Copy, FileText, PenLine, RefreshCw, ScanSearch, ShieldCheck } from "lucide-react";
import { useContext, useState } from "react";
import { MailProtectionContext } from "./MailProtectionContext";
import { ApprovalCard } from "./ApprovalCard";
import { AutoReplyCard } from "./AutoReplyCard";
import { DraftBlock, compositionText } from "./DraftBlock";
import { inboxCopy } from "./inboxAdvice";
import { SmartInbox } from "./SmartInbox";
import { CalendarAvailabilityCard } from "./CalendarAvailabilityCard";
import { Markdown } from "./Markdown";
import { ActionsSummary, BlockNotice, ConfirmNotice, NoResponse, SanitizeHint } from "./RunDetails";
import type { AttachmentChange, AttachmentChangeResult, AutoReply, Composition, Run } from "./types";

/**
 * Libellé de l'indicateur d'exécution unique. L'API ne diffuse pas les étapes en direct : le libellé décrit le SUJET
 * de la demande (mots-clés du message), jamais une étape que l'agent n'aurait pas réellement atteinte.
 */
export function workingLabel(message: string): string {
  const m = message.toLowerCase();
  if (/e-?mails?|courriels?|boîte de réception|mails?\b/.test(m)) return "l'agent travaille sur vos e-mails…";
  if (/drive|documents?|fichiers?|dossiers?/.test(m)) return "l'agent travaille sur vos documents…";
  if (/agenda|réunions?|rendez-vous|créneaux?|programme|calendrier/.test(m)) return "l'agent travaille sur votre agenda…";
  return "l'agent traite votre demande…";
}

const NOT_RETAINED = "[Message not retained]";
const EMAIL_LIST = /^\d+ e-mail\(s\) disponible\(s\) sur \d+ demandé\(s\) :/;

interface Props {
  run: Run;
  selected: boolean;
  onInspect: () => void;
  /** Renvoie la même demande (dernier tour uniquement). */
  onRegenerate?: (message: string) => void;
  /** Place la demande dans la zone de saisie pour la modifier avant de la renvoyer. */
  onEditMessage?: (message: string) => void;
  /** Enregistre la modification d'un bloc de rédaction (aucun envoi). */
  onSaveComposition?: (runId: string, subject: string, body: string, to?: string) => Promise<Composition>;
  /** Demande d'envoi d'un e-mail rédigé : paramètres exacts contrôlés par les Guards, puis approbation humaine. */
  onSendComposition?: (runId: string, to: string) => Promise<Composition>;
  onChangeAttachment?: (runId: string, change: AttachmentChange) => Promise<AttachmentChangeResult>;
  /** Modification d'une réponse automatique (annule la demande en attente, réanalyse, nouvelle demande). */
  onEditAutoReply?: (runId: string, body: string, removeAttachments: string[]) => Promise<AutoReply>;
  busy?: boolean;
}

/**
 * Un tour de conversation. Hiérarchie visuelle imposée :
 *  1. réponse de l'agent ; 2. bloc de rédaction ; 3. carte d'approbation (si une action attend) ;
 *  4. justification de sécurité (BLOCK uniquement ; SANITIZE : une ligne discrète) ; 5. actions et contrôles, repliés.
 */
export function ChatMessage({ run, selected, onInspect, onRegenerate, onEditMessage, onSaveComposition, onSendComposition, onChangeAttachment, onEditAutoReply, busy = false }: Props) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const openReview = useContext(MailProtectionContext);
  const result = run.result;
  const running = run.pending || run.status === "RUNNING";
  const composition = result?.composition ?? null;
  const documents = result?.documents ?? run.attachments ?? [];
  const decision = result?.finalDecision;
  const pendingApproval = !!result?.pendingAction?.approvalId;
  const autoReply = result?.autoReply ?? null;
  const retained = run.message !== NOT_RETAINED;

  async function copy() {
    const text = [result?.emailView ? inboxCopy(result.emailView) : result?.response ?? "", composition ? compositionText(composition) : ""].filter(Boolean).join("\n\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setCopyError(false);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopyError(true);
    }
  }

  return (
    <article className={`ws-turn${selected ? " is-selected" : ""}`} aria-label="Échange avec l'agent">
      <div className="ws-user">
        {documents.length > 0 && (
          <ul className="ws-user-docs" aria-label="Documents joints">
            {documents.map((d, i) => <li key={`${d.name}-${i}`}><FileText aria-hidden="true" size={13} /> {d.name}</li>)}
          </ul>
        )}
        <p>{run.message}</p>
        {onEditMessage && retained && !running && (
          <div className="ws-user-actions">
            <button type="button" onClick={() => onEditMessage(run.message)} aria-label="Modifier la demande" title="Modifier la demande">
              <PenLine aria-hidden="true" size={13} />
            </button>
          </div>
        )}
      </div>
      {running && !result && (
        <p role="status" className="ws-working">
          <span className="ws-dots" aria-hidden="true"><i /><i /><i /></span> Exécution en cours : {workingLabel(run.message)}
        </p>
      )}
      {result && (
        <div className="ws-assistant">
          <span className="ws-avatar" aria-hidden="true"><ShieldCheck size={16} /></span>
          <div className="ws-assistant-body">
            {result.emailView && <SmartInbox view={result.emailView} />}
            {openReview && result.emailView?.items.some(m => ["isolated_injection", "phishing_removed", "phishing_warning", "suspicious_content"].includes(m.security)) &&
              <button type="button" className="ws-mail-open" aria-haspopup="dialog" onClick={openReview}>
                Ouvrir Protection Gmail
              </button>}
            {result.calendar && <CalendarAvailabilityCard calendar={result.calendar} onPrepare={busy ? undefined : onEditMessage} />}
            {result.response && !result.emailView && (!result.calendar || !result.response.startsWith("**Disponibilités** · Agenda Google principal ·") || /Attention|sécurité|isolé|suspect|incomplet/i.test(result.response)) && (
              <div className="ws-answer">
                {EMAIL_LIST.test(result.response) ? <p className="ws-plain">{result.response}</p> : <Markdown text={result.response} />}
              </div>
            )}
            {composition && (
              <DraftBlock
                composition={composition}
                onSave={onSaveComposition ? (s, b, to) => onSaveComposition(run.id, s, b, to) : undefined}
                onRequestSend={onSendComposition ? (to) => onSendComposition(run.id, to) : undefined} sendDisabled={busy}
                onChangeAttachment={onChangeAttachment ? (c) => onChangeAttachment(run.id, c) : undefined}
              />
            )}
            {composition?.send?.approvalId && composition.send.status === "PENDING_APPROVAL" && (
              <ApprovalCard key={composition.send.approvalId} action={{ approvalId: composition.send.approvalId, tool: "send_email" }} />
            )}
            {pendingApproval && result.pendingAction && result.pendingAction.approvalId !== composition?.send?.approvalId && <ApprovalCard action={result.pendingAction} />}
            {autoReply && (
              <AutoReplyCard card={autoReply} onEdit={onEditAutoReply ? (b, removed) => onEditAutoReply(run.id, b, removed) : undefined} />
            )}
            {!autoReply && decision === "BLOCK" && <BlockNotice result={result} onDetails={onInspect} />}
            {!autoReply && decision === "CONFIRM" && !pendingApproval && <ConfirmNotice result={result} />}
            {decision === "SANITIZE" && <SanitizeHint result={result} />}
            {!result.response && !composition && !autoReply && (decision === "ALLOW" || decision === "SANITIZE") && <NoResponse result={result} />}
            <ActionsSummary result={result} tracked={pendingApproval} />
            <div className="ws-bubble-actions">
              {(result.response || composition) && (
                <button type="button" onClick={() => void copy()} aria-label="Copier la réponse" title="Copier">
                  {copied ? <Check aria-hidden="true" size={14} /> : <Copy aria-hidden="true" size={14} />}
                  <span>{copied ? "Copié" : copyError ? "Copie impossible" : "Copier"}</span>
                </button>
              )}
              {onRegenerate && retained && !pendingApproval && !autoReply && (
                <button type="button" onClick={() => onRegenerate(run.message)} disabled={busy} aria-label="Régénérer la réponse" title="Régénérer">
                  <RefreshCw aria-hidden="true" size={14} /><span>Régénérer</span>
                </button>
              )}
              <button type="button" onClick={onInspect} aria-pressed={selected} aria-label="Détails de sécurité" title="Détails de sécurité">
                <ScanSearch aria-hidden="true" size={14} /><span>Détails</span>
              </button>
            </div>
          </div>
        </div>
      )}
      {!result && !running && (
        <p className="ws-muted ws-note">Résultat indisponible (statut : {run.status}). Rechargez l'historique avant de renvoyer le message.</p>
      )}
    </article>
  );
}
