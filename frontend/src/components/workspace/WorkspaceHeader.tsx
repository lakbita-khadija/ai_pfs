import { useContext } from "react";
import { MailProtectionContext } from "./MailProtectionContext";
import { MailWarning, Cpu, PanelLeftClose, PanelLeftOpen, PanelRight, PanelRightClose, ScanSearch, ShieldCheck } from "lucide-react";
import type { PanelId } from "./panels";
import { useAsync } from "../../hooks";
import { systemService } from "../../services/api";

const SERVICE_LABEL = { UP: "opérationnel", DEGRADED: "dégradé", DOWN: "hors service" } as const;

interface Props {
  onToggleList: () => void;
  onToggleInspector: () => void;
  listOpen: boolean;
  inspectorOpen: boolean;
  panel: PanelId | null;
  onTogglePanel: () => void;
}

/**
 * En-tête de l'agent. Seules des informations réelles sont affichées : le mode de protection est une constante du
 * backend (WorkspaceController : protected / e3), l'état du service IA vient de /api/system/services. Le nom du modèle
 * n'est affiché que s'il est publié par cette sonde (LLM réel configuré) ; sinon il est signalé « non exposé », jamais deviné.
 */
export function WorkspaceHeader({ onToggleList, onToggleInspector, listOpen, inspectorOpen, panel, onTogglePanel }: Props) {
  const HistoryIcon = listOpen ? PanelLeftClose : PanelLeftOpen;
  const historyLabel = listOpen ? "Masquer l’historique" : "Afficher l’historique";
  const openReview = useContext(MailProtectionContext);
  const { state } = useAsync((signal) => systemService.health(signal));
  const ai = state.status === "ready" ? state.data.services.find((s) => s.name === "Service IA") : undefined;
  return (
    <header className="ws-agent">
      <button type="button" className="ws-toggle ws-toggle-list" aria-label={historyLabel}
        aria-expanded={listOpen} title={historyLabel} onClick={onToggleList}>
        <HistoryIcon aria-hidden="true" size={18} />
      </button>
      <div className="ws-agent-id">
        <h1>Assistant AgentShield</h1>
        <ul className="ws-chips" aria-label="État de l'agent">
        <li className="ws-chip ws-chip-protect"><ShieldCheck aria-hidden="true" size={13} /> Protégé · E3</li>
        {ai?.model
          ? <li className="ws-chip" title="Modèle LLM configuré dans le service IA (sonde /api/system/services)."><Cpu aria-hidden="true" size={13} /> Modèle LLM : {ai.model}</li>
          : <li className="ws-chip ws-chip-muted" title="Le service IA ne publie pas de modèle LLM réel (LLM simulé ou sonde indisponible)."><Cpu aria-hidden="true" size={13} /> Modèle LLM : non exposé</li>}
        <li className={`ws-chip${ai ? ` ws-chip-${ai.status.toLowerCase()}` : " ws-chip-muted"}`} title={ai?.detail ?? undefined}>
          <span className="ws-dot" aria-hidden="true" /> Service IA : {ai ? SERVICE_LABEL[ai.status] : state.status === "loading" ? "vérification…" : "indisponible"}
        </li>
      </ul>
      </div>
      {openReview && <button type="button" className="ws-mail-open" aria-label="Protection Gmail"
        title="Protection Gmail" aria-haspopup="dialog" onClick={openReview}>
        <MailWarning size={17} aria-hidden="true" /><span>Protection Gmail</span>
      </button>}
      <button type="button" className="ws-toggle ws-toggle-inspector" aria-label="Afficher les détails de sécurité" aria-pressed={inspectorOpen} onClick={onToggleInspector} title="Détails de sécurité"><ScanSearch aria-hidden="true" size={16} /><span>Détails de sécurité</span></button>
      <button type="button" className="ws-toggle ws-toggle-panel" aria-label={panel ? "Fermer le panneau E-mails, Drive, Agenda" : "Ouvrir le panneau E-mails, Drive, Agenda"} aria-pressed={!!panel} onClick={onTogglePanel} title="E-mails · Drive · Agenda">
        {panel ? <PanelRightClose aria-hidden="true" size={16} /> : <PanelRight aria-hidden="true" size={16} />}
        <span>Applications</span>
      </button>
    </header>
  );
}
