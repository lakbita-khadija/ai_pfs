import { Cpu, History, PanelRight, PanelRightClose, ScanSearch, ShieldCheck } from "lucide-react";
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
  const { state } = useAsync((signal) => systemService.health(signal));
  const ai = state.status === "ready" ? state.data.services.find((s) => s.name === "Service IA") : undefined;
  return (
    <header className="ws-agent">
      <button type="button" className="ws-toggle ws-toggle-list" aria-label="Afficher les conversations" aria-pressed={listOpen} onClick={onToggleList}><History aria-hidden="true" size={17} /><span>Historique</span></button>
      <div className="ws-agent-id">
        <h1>Assistant AgentShield</h1>
        <p>E-mails, documents et agenda sous contrôle des quatre Guards</p>
      </div>
      <ul className="ws-chips" aria-label="État de l'agent">
        <li className="ws-chip ws-chip-protect"><ShieldCheck aria-hidden="true" size={13} /> Protégé · E3</li>
        {ai?.model
          ? <li className="ws-chip" title="Modèle LLM configuré dans le service IA (sonde /api/system/services)."><Cpu aria-hidden="true" size={13} /> Modèle LLM : {ai.model}</li>
          : <li className="ws-chip ws-chip-muted" title="Le service IA ne publie pas de modèle LLM réel (LLM simulé ou sonde indisponible)."><Cpu aria-hidden="true" size={13} /> Modèle LLM : non exposé</li>}
        <li className={`ws-chip${ai ? ` ws-chip-${ai.status.toLowerCase()}` : " ws-chip-muted"}`} title={ai?.detail ?? undefined}>
          <span className="ws-dot" aria-hidden="true" /> Service IA : {ai ? SERVICE_LABEL[ai.status] : state.status === "loading" ? "vérification…" : "indisponible"}
        </li>
      </ul>
      <button type="button" className="ws-toggle ws-toggle-inspector" aria-label="Afficher le Security Inspector" aria-pressed={inspectorOpen} onClick={onToggleInspector} title="Détails de sécurité"><ScanSearch aria-hidden="true" size={17} /></button>
      <button type="button" className="ws-toggle ws-toggle-panel" aria-label={panel ? "Fermer le panneau Emails, Drive, Agenda" : "Ouvrir le panneau Emails, Drive, Agenda"} aria-pressed={!!panel} onClick={onTogglePanel} title="Emails · Drive · Agenda">
        {panel ? <PanelRightClose aria-hidden="true" size={17} /> : <PanelRight aria-hidden="true" size={17} />}
      </button>
    </header>
  );
}
