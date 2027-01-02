import { ChevronDown, Hand, Info, ShieldX, ShieldCheck } from "lucide-react";
import { GuardChecklist } from "./GuardChecklist";
import { inboxSummary } from "./inboxAdvice";
import { chatExplanation, decisionReason, securityNotices } from "./model";
import type { RunResult } from "./types";

/**
 * Résumé compact des actions réellement tentées par l'agent : « 2 actions effectuées », replié par défaut. Seules les actions
 * dont `executed` est vrai sont comptées comme effectuées ; les autres sont nommées pour ce qu'elles sont (en attente, refusée…).
 */
export function actionsSummary(result: RunResult): string {
  const tools = result.tools;
  const done = tools.filter((t) => t.executed).length;
  const pending = tools.filter((t) => !t.executed && t.status === "pending").length;
  const stopped = tools.filter((t) => !t.executed && ["blocked", "refused"].includes(t.status)).length;
  const failed = tools.filter((t) => !t.executed && t.status === "error").length;
  const parts: string[] = [];
  if (done) parts.push(`${done} action${done > 1 ? "s" : ""} effectuée${done > 1 ? "s" : ""}`);
  if (pending) parts.push(`${pending} en attente`);
  if (stopped) parts.push(`${stopped} non exécutée${stopped > 1 ? "s" : ""}`);
  if (failed) parts.push(`${failed} en erreur`);
  if (!parts.length) return tools.length ? `${tools.length} action${tools.length > 1 ? "s" : ""} ignorée${tools.length > 1 ? "s" : ""}` : "Contrôles de sécurité";
  return parts.join(" · ");
}

/** Actions et contrôles détaillés : toujours repliés par défaut, jamais plus visibles que la réponse. */
export function ActionsSummary({ result, tracked = false }: { result: RunResult; /** L'état réel de l'action est suivi par la carte d'approbation : le relevé du tour, figé à la demande, ne doit pas le contredire. */ tracked?: boolean }) {
  if (result.tools.length === 0 && result.finalDecision === "ALLOW") return null;
  return (
    <details className="ws-actions">
      <summary>
        <span>{tracked ? "Contrôles effectués à la demande" : actionsSummary(result)}</span>
        <ChevronDown aria-hidden="true" size={14} className="ws-actions-chevron" />
      </summary>
      <div className="ws-actions-body">
        <GuardChecklist result={result} />
      </div>
    </details>
  );
}

const BLOCK_LABELS = {
  fr: { risk: "Risque détecté", protect: "Ce qui est protégé", next: "Comment continuer", external: "Aucun envoi ni modification externe n'a été exécuté.", externalDone: "Une action externe a été exécutée.", details: "Détails techniques" },
  en: { risk: "Detected risk", protect: "What is protected", next: "How to continue", external: "No external send or modification was executed.", externalDone: "An external action was executed.", details: "Technical details" },
};

/**
 * Justification d'un BLOCK, la SEULE décision expliquée en détail dans la conversation : pourquoi (phrase principale), risque
 * détecté, ce qui est protégé, comment continuer. Les textes viennent de la couche
 * d'explication déterministe (verdicts réels, filtrés par le backend) : jamais du LLM, jamais inventés. Ni score, ni règle, ni
 * nom de Guard : ces détails restent dans le Security Inspector et les pages de supervision.
 */
export function BlockNotice({ result, onDetails }: { result: RunResult; onDetails?: () => void }) {
  const e = chatExplanation(result);
  const t = e?.language === "en" ? BLOCK_LABELS.en : BLOCK_LABELS.fr;
  return (
    <section className="ws-block" aria-label={e?.language === "en" ? "Request blocked" : "Demande bloquée"}>
      <header><span className="ws-block-icon" aria-hidden="true"><ShieldX size={18} /></span><strong>{e?.title ?? "Demande bloquée"}</strong></header>
      <p className="ws-block-lead">{e ? e.userExplanation : decisionReason(result)}</p>
      {e && (
        <dl className="ws-block-grid">
          {e.detectedThreat && <div><dt>{t.risk}</dt><dd>{e.detectedThreat}</dd></div>}
          {e.enforcementAction && <div><dt>{t.protect}</dt><dd>{e.enforcementAction}</dd></div>}
          {e.safeAlternative && <div><dt>{t.next}</dt><dd>{e.safeAlternative}</dd></div>}
        </dl>
      )}
      <footer>
        <span className={e?.externalActionExecuted ? "ws-block-done" : undefined}>{e?.externalActionExecuted ? t.externalDone : t.external}</span>
        {onDetails && <button type="button" className="ws-link-btn" onClick={onDetails}>{t.details}</button>}
      </footer>
    </section>
  );
}

/** SANITIZE : une seule ligne discrète, seulement si quelque chose a réellement été masqué ou filtré. */
/** « 5 contrôles de contenu : 4 transmis et 1 isolé. » Compteurs réels : un même élément, listé puis lu, compte deux contrôles. */
export function isolationSummary(result: RunResult): string | null {
  const c = result.contentIsolation;
  if (!c || c.analyzed <= 0) return null;
  const removed = c.isolated + c.phishingRemoved;
  if (removed <= 0 && c.sanitized <= 0 && c.phishingFlagged <= 0) return null;
  const plural = (n: number, one: string, many: string) => `${n} ${n > 1 ? many : one}`;
  const delivered = [c.sanitized && plural(c.sanitized, "nettoyé", "nettoyés"), c.phishingFlagged && plural(c.phishingFlagged, "signalé (hameçonnage possible)", "signalés (hameçonnage possible)")].filter(Boolean);
  const parts = [`${plural(c.delivered, "transmis", "transmis")}${delivered.length ? `, dont ${delivered.join(" et ")}` : ""}`];
  if (c.isolated) parts.push(plural(c.isolated, "isolé (injection)", "isolés (injection)"));
  if (c.phishingRemoved) parts.push(plural(c.phishingRemoved, "retiré (hameçonnage)", "retirés (hameçonnage)"));
  const last = parts.pop();
  return `${plural(c.analyzed, "contrôle de contenu", "contrôles de contenu")} : ${parts.length ? `${parts.join(", ")} et ${last}` : last}.`;
}

export function sanitizeHint(result: RunResult): string | null {
  if (result.finalDecision !== "SANITIZE") return null;
  // Liste d'e-mails affichée : bilan en e-mails, sinon bilan des contrôles.
  const inbox = result.emailView ? inboxSummary(result.emailView) : null;
  if (inbox) return inbox;
  const isolation = result.emailView ? null : isolationSummary(result);
  const removed = (result.contentIsolation?.isolated ?? 0) + (result.contentIsolation?.phishingRemoved ?? 0);
  if (isolation) return removed > 0 ? `${isolation} Le contenu retiré n'a pas été transmis au modèle.` : isolation;
  const by = (m: string, stage?: string) => result.events.some((e) => e.module === m && (!stage || e.stage === stage) && (e.decision === "SANITIZE" || e.decision === "BLOCK"));
  const parts: string[] = [];
  if (by("D")) parts.push("des données sensibles ont été masquées");
  if (by("B")) parts.push("une partie du contenu lu a été filtrée");
  if (by("A")) parts.push("votre demande a été nettoyée avant traitement");
  if (!parts.length) return "Le contenu a été sécurisé avant l'affichage.";
  const text = parts.join(" et ");
  return `${text.charAt(0).toUpperCase()}${text.slice(1)} par sécurité.`;
}

export function SanitizeHint({ result }: { result: RunResult }) {
  const hint = sanitizeHint(result);
  if (!hint) return null;
  return <p className="ws-hint"><ShieldCheck aria-hidden="true" size={13} /> {hint}</p>;
}

/** CONFIRM sans demande d'approbation créée : l'action n'a PAS été exécutée, rien n'attend. Message court et factuel. */
export function ConfirmNotice({ result }: { result: RunResult }) {
  const notice = securityNotices(result).find((n) => n.key === "confirm-status");
  return (
    <p className="ws-hint ws-hint-confirm" role="note">
      <Hand aria-hidden="true" size={13} />
      <span><strong>{notice?.title ?? "Confirmation requise"}</strong> · {notice?.detail ?? decisionReason(result)}</span>
    </p>
  );
}

/** Aucune réponse délivrée sans BLOCK (ex. erreur du modèle) : statut réel, sans justification inventée. */
export function NoResponse({ result }: { result: RunResult }) {
  return <p className="ws-hint"><Info aria-hidden="true" size={13} /> {decisionReason(result)}</p>;
}
