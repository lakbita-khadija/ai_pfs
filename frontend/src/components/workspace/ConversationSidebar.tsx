import { Archive, Pencil, Plus, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { DecisionBadge } from "./DecisionBadge";
import { groupConversations } from "./model";
import type { Conversation } from "./types";
import { displayTitle } from "./useWorkspace";

interface Props {
  conversations: Conversation[];
  activeId: string;
  loading: boolean;
  onSelect: (id: string) => void;
  onCreate: () => void;
  onRename: (id: string, title: string) => Promise<boolean>;
  onArchive: (id: string) => Promise<boolean>;
  open: boolean;
}

export function ConversationSidebar({ conversations, activeId, loading, onSelect, onCreate, onRename, onArchive, open }: Props) {
  const [query, setQuery] = useState("");
  const [renaming, setRenaming] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    return groupConversations(q ? conversations.filter((c) => displayTitle(c.title).toLowerCase().includes(q)) : conversations);
  }, [conversations, query]);

  async function commitRename(id: string) {
    if (await onRename(id, title)) setRenaming(null);
  }

  return (
    <aside className={`ws-conversations${open ? " is-open" : ""}`} aria-label="Conversations">
      <button type="button" className="ws-new" onClick={onCreate} disabled={loading}>
        <Plus aria-hidden="true" size={16} /> Nouvelle conversation
      </button>
      <label className="ws-search">
        <Search aria-hidden="true" size={15} />
        <input type="search" placeholder="Rechercher…" aria-label="Rechercher une conversation" value={query} onChange={(e) => setQuery(e.target.value)} />
      </label>
      <div className="ws-conv-scroll">
        {loading && <p className="ws-muted ws-pad">Chargement…</p>}
        {!loading && conversations.length === 0 && <p className="ws-muted ws-pad">Aucune conversation. Créez-en une pour commencer.</p>}
        {!loading && conversations.length > 0 && groups.length === 0 && <p className="ws-muted ws-pad">Aucun résultat.</p>}
        {groups.map((g) => (
          <section key={g.label} aria-label={g.label}>
            <h3 className="ws-group">{g.label}</h3>
            <ul className="ws-conv-list">
              {g.items.map((c) => (
                <li key={c.id} className={`ws-conv${c.id === activeId ? " is-active" : ""}`}>
                  {renaming === c.id ? (
                    <form className="ws-rename" onSubmit={(e) => { e.preventDefault(); void commitRename(c.id); }}>
                      <input aria-label="Titre de la conversation" autoFocus maxLength={100} value={title} onChange={(e) => setTitle(e.target.value)} onKeyDown={(e) => e.key === "Escape" && setRenaming(null)} />
                      <button type="submit" disabled={!title.trim()}>OK</button>
                    </form>
                  ) : (
                    <>
                      <button type="button" className="ws-conv-main" aria-current={c.id === activeId ? "true" : undefined} onClick={() => onSelect(c.id)}>
                        <span className="ws-conv-title">{displayTitle(c.title)}</span>
                        {c.lastDecision && <DecisionBadge decision={c.lastDecision} size="sm" />}
                      </button>
                      <span className="ws-conv-actions">
                        <button type="button" aria-label={`Renommer ${displayTitle(c.title)}`} onClick={() => { setTitle(displayTitle(c.title)); setRenaming(c.id); }}><Pencil aria-hidden="true" size={13} /></button>
                        <button type="button" aria-label={`Archiver ${displayTitle(c.title)}`} onClick={() => { if (window.confirm("Archiver cette conversation ? Les enregistrements d'audit de sécurité sont conservés.")) void onArchive(c.id); }}><Archive aria-hidden="true" size={13} /></button>
                      </span>
                    </>
                  )}
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </aside>
  );
}
