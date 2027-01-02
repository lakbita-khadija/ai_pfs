import { contextual, groupNote, inboxAdvice, locationNote, showSummary, withheld } from "./inboxAdvice";
import { useState } from "react";
import { ExternalLink, Mail, ShieldAlert, ShieldCheck } from "lucide-react";
import { AppIcon } from "../ds/identity";
import type { EmailView, InboxMessage } from "./types";
import "./SmartInbox.css";

const securityLabels: Record<InboxMessage["security"], string> = {
  checked: "Aucun avertissement", isolated_injection: "Consignes suspectes", phishing_removed: "Phishing suspecté",
  phishing_warning: "Phishing possible", suspicious_content: "Contenu signalé", unavailable: "Lecture incomplète",
  withheld: "Contenu masqué", context_warning: "Alerte de groupe",
};
const priorityLabels: Record<InboxMessage["priority"], string> = {
  reply: "Réponse suggérée", information: "Information", review: "À examiner", unknown: "Non évalué",
};
const flagged = (m: InboxMessage) => !contextual(m) && !["checked", "unavailable"].includes(m.security);
const caution = (m: InboxMessage) => flagged(m) || contextual(m) || m.security === "unavailable";
const priorityExplanations: Record<InboxMessage["priority"], string> = {
  reply: "Une question ou une demande a été repérée.",
  information: "Le message semble informatif ou constitue un accusé de réception.",
  review: "Le besoin de réponse n’est pas suffisamment clair.",
  unknown: "",
};
const readLabel = (m: InboxMessage) => m.readState === "unread" ? "Non lu" : m.readState === "read" ? "Lu" : "État inconnu";
type Filter = "all" | "unread" | "reply" | "review" | "flagged" | "context";

export function SmartInbox({ view }: { view: EmailView }) {
  const [filter, setFilter] = useState<Filter>("all");
  const items = view.items;
  const unread = items.filter(m => m.readState === "unread").length;
  const replies = items.filter(m => m.priority === "reply").length;
  const review = items.filter(m => m.priority === "review").length;
  const warnings = items.filter(flagged).length;
  const removed = items.filter(withheld).length;
  const contextCount = items.filter(contextual).length;
  const contextWarning = view.contextWarning || items.find(contextual)?.reason;
  const unavailable = items.filter(m => m.security === "unavailable").length;
  const visible = items.filter(m => filter === "all" || (filter === "unread" && m.readState === "unread") ||
    (filter === "reply" && m.priority === "reply") || (filter === "review" && m.priority === "review") ||
    (filter === "flagged" && flagged(m)) || (filter === "context" && contextual(m)));
  const filters: { id: Filter; label: string; count: number }[] = [
    { id: "all", label: "Tous", count: items.length },
    { id: "unread", label: "Non lus", count: unread },
    ...(view.mode === "digest" ? [{ id: "reply" as const, label: "Réponse suggérée", count: replies },
      { id: "review" as const, label: "À examiner", count: review }] : []),
    { id: "flagged", label: "Signalés", count: warnings },
    ...(contextCount ? [{ id: "context" as const, label: "Alerte de groupe", count: contextCount }] : []),
  ];
  return <section className="smart-inbox" aria-label="Smart Inbox">
    <header className="si-header">
      <AppIcon app="Gmail" size={40} />
      <div className="si-heading">
        <h3>{view.mode === "security" ? "Analyse de sécurité" : view.mode === "digest" ? "Smart Inbox · Synthèse" : "Smart Inbox"}</h3>
        <p>Gmail · Boîte de réception</p>
      </div>
      <a className="si-gmail" href="https://mail.google.com/mail/" target="_blank" rel="noopener noreferrer">Gmail <ExternalLink size={14} aria-hidden="true" /></a>
    </header>
    <p className="si-scope">{items.length} sur {view.requested} demandé(s) · {view.scope}</p>
    <div className="si-metrics" aria-label="Indicateurs de la sélection">
      <div><span>E-mails</span><strong>{items.length}</strong></div>
      <div><span>Non lus</span><strong>{unread}</strong></div>
      {view.mode === "digest" && <div className="si-metric-priority"><span>Réponse suggérée</span><strong>{replies}</strong></div>}
      <div className={warnings ? "si-metric-warning" : ""}><span>Signalés individuellement</span><strong>{warnings}</strong></div>
      {removed > 0 && <div className="si-metric-warning"><span>Dont masqués ici</span><strong>{removed}</strong></div>}
      {contextCount > 0 && <div className="si-metric-warning"><span>Alerte de groupe</span><strong>{contextCount}</strong></div>}
    </div>
    {contextWarning && <div className="si-context" role="note"><ShieldAlert size={18} aria-hidden="true" />
      <div><strong>Alerte sur la sélection</strong><p>{groupNote}</p></div>
    </div>}
    <div className="si-filters" aria-label="Filtrer les e-mails">
      {filters.map(f => <button key={f.id} type="button" aria-pressed={filter === f.id}
        className={filter === f.id ? "is-active" : ""} onClick={() => setFilter(f.id)}>{f.label} <span>{f.count}</span></button>)}
    </div>
    <div className="si-items" aria-label="E-mails de la sélection">
      {!visible.length && <p className="si-empty">{items.length ? "Aucun e-mail dans ce filtre." : "Aucun e-mail pour cette recherche."}</p>}
      {visible.map(m => {
        const closed = withheld(m);
        const hasSummary = showSummary(m, view.mode);
        const advice = inboxAdvice(m);
        const headline = closed ? "Message masqué dans AgentShield" : m.subject || "(Sans objet)";
        return <article className={"si-mail" + (m.readState === "unread" ? " is-unread" : "")} key={m.number}>
          <div className="si-mail-main">
            <span className={"si-avatar" + (caution(m) ? " si-alert-avatar" : "")}>
              {caution(m) ? <ShieldAlert size={18} aria-hidden="true" /> : <Mail size={18} aria-hidden="true" />}
            </span>
            <div className="si-mail-content">
              <div className="si-mail-top"><span className="si-sender">{closed ? "Expéditeur non affiché" : m.sender || "Expéditeur inconnu"}</span>
                {m.received && <time>{m.received}</time>}</div>
              <strong className="si-subject">{headline}</strong>
              <div className="si-badges">
                <span className={"si-badge" + (m.readState === "unread" ? " si-unread" : "")}>{readLabel(m)}</span>
                {view.mode === "digest" && m.security === "checked" && m.priority !== "unknown" && <span className={"si-badge si-priority-" + m.priority}>{priorityLabels[m.priority]}</span>}
                <span className={"si-badge si-security-" + (closed ? "removed" : m.security === "unavailable" ? "unknown" : caution(m) ? "warning" : "checked")}>
                  {contextual(m) ? securityLabels.context_warning : securityLabels[m.security]}</span>
              </div>
              {hasSummary && <div className="si-insight si-summary">
                <h4>{m.summaryKind === "ai" ? "Synthèse IA" : "Extrait contrôlé"}</h4><p>{m.summary}</p>
              </div>}
              {view.mode === "digest" && m.security === "checked" && m.priority !== "unknown" &&
                <p className="si-priority-reason">{priorityExplanations[m.priority]}</p>}
              {m.security !== "checked" && <div className={"si-insight si-explanation" + (closed ? " is-removed" : m.security === "unavailable" ? " is-unknown" : " is-warning")}>
                <ShieldAlert size={16} aria-hidden="true" />
                <div><p>{advice.why}</p>
                  <h4 className="si-next-step">Action recommandée</h4><p>{advice.action}</p>
                  {closed && <p className="si-location">{locationNote}</p>}
                </div>
              </div>}
              {m.security === "checked" && /^[0-9a-fA-F]{8,64}$/.test(m.threadId) &&
                <a className="si-thread" href={`https://mail.google.com/mail/u/0/#all/${m.threadId}`} target="_blank" rel="noopener noreferrer">
                  Voir le fil dans Gmail <ExternalLink size={13} aria-hidden="true" /></a>}
            </div>
          </div>
        </article>;
      })}
    </div>
    <footer className="si-footer">
      <ShieldCheck size={15} aria-hidden="true" />
      <span>{view.mode === "list" ? "Cette liste affiche les extraits disponibles. Demandez une synthèse pour en savoir plus." :
        "Les résumés portent sur les messages vérifiés. L’absence d’alerte ne garantit pas l’authenticité de l’expéditeur."}
        {view.mode === "digest" && " La priorité est une suggestion, pas un verdict de sécurité."}
        {unavailable > 0 && ` ${unavailable} lecture(s) non validée(s).`}
        {" Aucun e-mail envoyé."}</span>
    </footer>
  </section>;
}
