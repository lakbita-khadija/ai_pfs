import { loadHistoryHidden, saveHistoryHidden } from "../preferences";
import { createPortal } from "react-dom";
import { Drawer } from "../components/ds";
import { useAuth } from "../auth/AuthContext";
import { can } from "../permissions";
import { MailReview } from "./MailReview";
import { MailProtectionContext } from "../components/workspace/MailProtectionContext";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { panelFrom, type PanelId } from "../components/workspace/panels";
import { ChatComposer } from "../components/workspace/ChatComposer";
import { ChatPanel } from "../components/workspace/ChatPanel";
import { ConversationSidebar } from "../components/workspace/ConversationSidebar";
import { RightPanel } from "../components/workspace/RightPanel";
import { SecurityInspector } from "../components/workspace/SecurityInspector";
import { WorkspaceHeader } from "../components/workspace/WorkspaceHeader";
import { useWorkspace } from "../components/workspace/useWorkspace";
import "./LiveWorkspace.css";
import "../styles/workspace.css";

const MOBILE = "(max-width: 860px)";

/**
 * Chat avec l'agent : historique · conversation · panneau Emails / Drive / Agenda rétractable.
 * Le panneau est piloté par l'URL (?panel=emails) : l'ouvrir ou changer d'onglet ne recharge pas la conversation.
 * Les détails techniques des Guards (Security Inspector) s'ouvrent à la demande, par-dessus le panneau.
 */
export default function LiveWorkspace() {
  const ws = useWorkspace();
  const { user } = useAuth();
  const allowed = can(user, "integrations:manage");
  const [reviewOpen, setReviewOpen] = useState(false);
  const [params, setParams] = useSearchParams();
  const panel = panelFrom(`?${params.toString()}`);
  const [listOpen, setListOpen] = useState(false);
  const [mobile, setMobile] = useState(() => window.matchMedia?.(MOBILE)?.matches ?? false);
  const [historyHidden, setHistoryHidden] = useState(loadHistoryHidden);
  const overlay = mobile || !!panel;
  useEffect(() => {
    const query = window.matchMedia?.(MOBILE);
    if (!query) return;
    const resize = () => {
      setMobile(query.matches);
      setListOpen(false);
    };
    query.addEventListener?.("change", resize);
    return () => query.removeEventListener?.("change", resize);
  }, []);
  const [previousPanel, setPreviousPanel] = useState(panel);
  if (previousPanel !== panel) {
    setPreviousPanel(panel);
    setListOpen(false);
  }
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [prefill, setPrefill] = useState<{ text: string; nonce: number; append?: boolean } | null>(null);
  const toggleHistory = () => {
    setInspectorOpen(false);
    if (overlay) {
      setListOpen((open) => !open);
      return;
    }
    const nextHidden = !historyHidden;
    setHistoryHidden(nextHidden);
    saveHistoryHidden(nextHidden);
  };
  const openReview = allowed ? () => {
    setListOpen(false);
    setInspectorOpen(false);
    setReviewOpen(true);
  } : null;
  const selected = ws.runs.find((r) => r.id === ws.selectedId);
  const position = ws.runs.filter((r) => !r.pending).findIndex((r) => r.id === ws.selectedId) + 1;

  const setPanel = (p: PanelId | null) => {
    const next = new URLSearchParams(params);
    if (p) next.set("panel", p);
    else next.delete("panel");
    setParams(next, { replace: true });
  };
  // Lien d'une notification (?conversation=<id>) : ouvre la conversation concernée (brouillon de réponse automatique, etc.).
  const target = params.get("conversation");
  useEffect(() => {
    if (target && ws.conversations.some((c) => c.id === target) && ws.activeId !== target) ws.switchTo(target);
  }, [target, ws.conversations, ws.activeId, ws]);

  const fill = (text: string, append = false) => setPrefill((old) => ({ text, append, nonce: (old?.nonce ?? 0) + 1 }));

  return (
    <MailProtectionContext.Provider value={openReview}>
    <section className={`ws${panel ? " has-panel" : ""}${!overlay && historyHidden ? " ws-history-hidden" : ""}`} aria-label="AI Agent Workspace">
      <ConversationSidebar
        conversations={ws.conversations} activeId={ws.activeId} loading={ws.loading} open={listOpen}
        onSelect={(id) => { ws.switchTo(id); setListOpen(false); }}
        onCreate={() => { void ws.create(); setListOpen(false); }}
        onRename={ws.rename} onArchive={ws.archive}
      />
      {listOpen && <button type="button" className="ws-scrim" aria-label="Fermer l'historique" onClick={() => setListOpen(false)} />}
      <div className="ws-chat">
        <WorkspaceHeader
          listOpen={overlay ? listOpen : !historyHidden} inspectorOpen={inspectorOpen} panel={panel}
          onToggleList={toggleHistory}
          onToggleInspector={() => { setInspectorOpen((v) => !v); setListOpen(false); }}
          onTogglePanel={() => setPanel(panel ? null : "emails")}
        />
        {ws.error && (
          <div role="alert" className="ws-error">
            <span>{ws.error}</span>
            <button type="button" onClick={ws.clearError} aria-label="Fermer le message d'erreur">Fermer</button>
          </div>
        )}
        <ChatPanel
          runs={ws.runs} selectedId={ws.selectedId} hasConversation={!!ws.activeId} onSuggest={(t) => fill(t)}
          onSend={(t) => void ws.send(t)} sending={ws.sending} onSaveComposition={ws.editComposition} onSendComposition={ws.sendComposition} onChangeAttachment={ws.changeAttachment} onEditAutoReply={ws.editAutoReply}
          onInspect={(id) => { ws.setSelectedId(id); setInspectorOpen(true); setListOpen(false); }}
        />
        <ChatComposer
          disabled={!ws.activeId} sending={ws.sending} onSend={ws.send} prefill={prefill}
          documents={ws.documents} uploads={ws.uploads} onAttach={(f) => void ws.attach(f)} onDetach={(id) => void ws.detach(id)} onDismissUpload={ws.dismissUpload}
        />
      </div>
      {panel && (
        <RightPanel
          panel={panel} runs={ws.runs} canSend={!!ws.activeId} sending={ws.sending}
          onPanel={setPanel} onClose={() => setPanel(null)} onSend={(t) => void ws.send(t)} onPrefill={(t) => fill(t)} onReference={(t) => fill(t, true)}
        />
      )}
      <SecurityInspector run={selected} position={position} open={inspectorOpen} onClose={() => setInspectorOpen(false)} />
    </section>
    {allowed && reviewOpen && createPortal(
      <Drawer label="Protection Gmail" title="Protection Gmail" eyebrow="AI Agent Workspace" onClose={() => setReviewOpen(false)}>
        <MailReview />
      </Drawer>, document.body)}
    </MailProtectionContext.Provider>
  );
}
