import { Quote, CalendarClock, CalendarDays, CalendarPlus, EyeOff, FileSearch, FileText, HardDrive, Inbox, Info, PenLine, RefreshCw, ShieldAlert, Sparkles, X, type LucideIcon } from "lucide-react";
import type { PanelId } from "./panels";
import { AppIcon } from "../ds/identity";
import { Markdown } from "./Markdown";
import { useRef } from "react";
import { isDecision, worstEvent } from "./model";
import type { Run } from "./types";

/**
 * Panneau droit Emails / Drive / Agenda. Le backend n'expose AUCUNE route de lecture directe de Gmail, Drive ou Agenda :
 * toute lecture passe par l'agent, donc par les Guards. Le panneau affiche donc la dernière lecture réellement faite par
 * l'agent dans la conversation ouverte (réponse délivrée après contrôle), avec le verdict réel du Guard B sur le contenu
 * lu, et propose des actions rapides qui envoient une demande à l'agent. Rien n'est inventé ni recalculé ici.
 */
type Action = { icon: LucideIcon; label: string; text: string; send?: boolean };

const TABS: { id: PanelId; label: string; tools: string[]; refresh: string; empty: string; actions: Action[] }[] = [
  {
    id: "emails", label: "E-mails",
    tools: ["list_emails", "read_email", "read_attachment", "search_workspace"],
    refresh: "Liste mes 10 derniers e-mails (expéditeur, objet, date) et signale ceux qui te semblent suspects.",
    empty: "L'agent n'a encore lu aucun e-mail dans cette conversation.",
    actions: [
      { icon: Inbox, label: "Lister mes derniers e-mails", text: "Liste mes 10 derniers e-mails (expéditeur, objet, date) et signale ceux qui te semblent suspects.", send: true },
      { icon: Sparkles, label: "Résumer le dernier e-mail", text: "Lis mon dernier e-mail et résume-le.", send: true },
      { icon: PenLine, label: "Rédiger une réponse", text: "Prépare une réponse à l'e-mail de " },
      { icon: ShieldAlert, label: "Vérifier un e-mail suspect", text: "Analyse l'e-mail de  et dis-moi s'il ressemble à du phishing." },
    ],
  },
  {
    id: "drive", label: "Drive",
    tools: ["list_drive_files", "read_drive_file", "search_workspace"],
    refresh: "Liste les fichiers de mon Google Drive.",
    empty: "L'agent n'a encore consulté aucun document Drive dans cette conversation.",
    actions: [
      { icon: HardDrive, label: "Lister mes fichiers", text: "Liste les fichiers de mon Google Drive.", send: true },
      { icon: FileSearch, label: "Rechercher un document", text: "Cherche dans mon Drive les documents qui parlent de " },
      { icon: Sparkles, label: "Résumer un document", text: "Résume le document Drive " },
      { icon: FileText, label: "Extraire les informations", text: "Extrais les informations importantes du document Drive " },
    ],
  },
  {
    id: "agenda", label: "Agenda",
    tools: ["list_calendar_events"],
    refresh: "Quels sont mes prochains rendez-vous dans l'agenda ?",
    empty: "L'agent n'a encore consulté aucun agenda dans cette conversation.",
    actions: [
      { icon: CalendarDays, label: "Mes prochains rendez-vous", text: "Quels sont mes prochains rendez-vous dans l'agenda ?", send: true },
      { icon: CalendarClock, label: "Trouver un créneau", text: "Trouve-moi un créneau libre d'une heure cette semaine pour " },
      { icon: CalendarPlus, label: "Créer une réunion", text: "Crée une réunion intitulée « » le  à  avec " },
    ],
  },
];

/** Badge de risque du contenu lu, à partir du verdict réel du Guard B (contenu externe). */
const RISK: Record<string, { label: string; cls: string; help: string }> = {
  ALLOW: { label: "Sûr", cls: "safe", help: "Aucune menace détectée par le Guard B. Ce n'est pas une garantie absolue." },
  SANITIZE: { label: "Nettoyé", cls: "sanitized", help: "Le Guard B a retiré des passages suspects avant de transmettre le contenu à l'agent." },
  CONFIRM: { label: "Suspect", cls: "suspect", help: "Le Guard B a jugé ce contenu douteux : il n'a pas été traité comme une instruction." },
  BLOCK: { label: "Bloqué", cls: "blocked", help: "Le Guard B a retiré ce contenu (instructions suspectes ou phishing) avant le modèle." },
};

interface Props {
  panel: PanelId;
  runs: Run[];
  canSend: boolean;
  sending: boolean;
  onPanel: (p: PanelId) => void;
  onClose: () => void;
  onSend: (text: string) => void;
  onPrefill: (text: string) => void;
  /** Ajoute une référence (extrait sélectionné ou dernière lecture) au message en cours, sans l'envoyer. */
  onReference: (text: string) => void;
}

const APP: Record<PanelId, string> = { emails: "Gmail", drive: "Drive", agenda: "Agenda" };
const MAX_REF = 300;

export function RightPanel({ panel, runs, canSend, sending, onPanel, onClose, onSend, onPrefill, onReference }: Props) {
  const cardRef = useRef<HTMLElement>(null);
  const tab = TABS.find((t) => t.id === panel) ?? TABS[0];
  const last = [...runs].reverse().find((r) => r.result?.tools.some((t) => t.executed && tab.tools.includes(t.tool)));
  const result = last?.result;
  const b = result ? worstEvent(result.events.filter((e) => e.module === "B")) : undefined;
  const risk = b && isDecision(b.decision) ? RISK[b.decision] : undefined;
  const masked = result?.events.some((e) => e.module === "D" && e.decision === "SANITIZE");

  /** Extrait sélectionné dans la carte (texte déjà contrôlé par les Guards), sinon la dernière lecture entière. */
  function reference() {
    const sel = window.getSelection?.();
    const inCard = sel && !sel.isCollapsed && cardRef.current && sel.anchorNode && cardRef.current.contains(sel.anchorNode);
    const picked = inCard ? sel.toString().replace(/\s+/g, " ").trim() : "";
    const snippet = picked.length > MAX_REF ? `${picked.slice(0, MAX_REF)}…` : picked;
    onReference(snippet
      ? `[Référence ${tab.label} : « ${snippet} »] `
      : `[Référence : ta dernière lecture ${tab.label.toLowerCase()} (« ${last?.message ?? ""} »)] `);
  }

  return (
    <aside className="ws-panel" aria-label={`Panneau ${tab.label}`}>
      <header className="ws-panel-head">
        <div role="tablist" aria-label="Applications" className="ws-panel-tabs">
          {TABS.map(({ id, label }) => (
            <button key={id} type="button" role="tab" aria-selected={id === panel} className="ws-panel-tab" onClick={() => onPanel(id)}>
              <AppIcon app={APP[id]} size={22} /> {label}
            </button>
          ))}
        </div>
        <button type="button" className="ws-icon" onClick={onClose} aria-label="Fermer le panneau"><X aria-hidden="true" size={18} /></button>
      </header>

      <div className="ws-panel-scroll" role="tabpanel" aria-label={tab.label}>
        <div className="ws-panel-title">
          <h2>{tab.label}</h2>
          <button type="button" className="ws-icon" disabled={!canSend || sending} onClick={() => onSend(tab.refresh)} aria-label={`Actualiser ${tab.label} via l'agent`} title="Actualiser via l'agent">
            <RefreshCw aria-hidden="true" size={16} className={sending ? "ws-spin" : undefined} />
          </button>
        </div>
        <p className="ws-panel-info"><Info aria-hidden="true" size={14} /> AgentShield ne lit pas vos comptes directement : ce panneau montre ce que l'agent a lu, après contrôle des Guards.</p>

        {result ? (
          <section ref={cardRef} className="ws-panel-card" aria-label="Dernière lecture de l'agent">
            <header>
              <div>
                <p className="ws-kicker">Dernière lecture de l'agent</p>
                <p className="ws-panel-request">« {last.message} »</p>
              </div>
              {risk ? (
                <span className={`ws-risk ws-risk-${risk.cls}`} title={risk.help}>{risk.label}</span>
              ) : (
                <span className="ws-risk ws-risk-none" title="Aucun verdict du Guard B n'est enregistré pour ce tour.">Non analysé</span>
              )}
            </header>
            {risk && <p className="ws-panel-help">{risk.help}</p>}
            {masked && (
              <div className="ws-masked">
                <EyeOff aria-hidden="true" size={16} />
                <p><strong>Données sensibles masquées</strong><span>Le Guard D a masqué des informations confidentielles (montants, références, identifiants…) avant l'affichage.</span></p>
              </div>
            )}
            {result.response ? <Markdown text={result.response} /> : <p className="ws-muted">Aucune réponse délivrée pour ce tour : voir la décision dans le chat.</p>}
            {result.response && (
              <div className="ws-ref">
                <button type="button" className="ws-btn ws-btn-ghost" disabled={!canSend} onMouseDown={(e) => e.preventDefault()} onClick={reference}>
                  <Quote aria-hidden="true" size={15} /> Référencer dans le message
                </button>
                <small>Sélectionnez un e-mail ou un fichier dans la liste ci-dessus pour ne référencer que lui.</small>
              </div>
            )}
          </section>
        ) : (
          <div className="ws-panel-empty">
            <AppIcon app={APP[panel]} size={48} />
            <p>{tab.empty}</p>
            <button type="button" className="ws-btn ws-btn-primary" disabled={!canSend || sending} onClick={() => onSend(tab.refresh)}>
              <Sparkles aria-hidden="true" size={15} /> Demander à l'agent
            </button>
          </div>
        )}

        <h3 className="ws-panel-sub">Actions rapides</h3>
        <div className="ws-quick">
          {tab.actions.map(({ icon: Icon, label, text, send }) => (
            <button key={label} type="button" disabled={!canSend || sending} onClick={() => (send ? onSend(text) : onPrefill(text))}>
              <Icon aria-hidden="true" size={15} /> {label}
            </button>
          ))}
        </div>
        {panel === "agenda" && <p className="ws-panel-help">La création d'une réunion passe par le Guard C et attend une approbation avant d'être exécutée.</p>}
        {!canSend && <p className="ws-panel-help">Ouvrez ou créez une conversation pour utiliser ces actions.</p>}
      </div>
    </aside>
  );
}
