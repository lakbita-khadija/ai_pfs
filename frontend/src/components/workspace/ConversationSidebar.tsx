import { Pencil, Plus, Search, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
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

/** Heure de création le jour même et la veille (le groupe donne déjà le jour), date sinon. Absente si le backend ne la fournit pas. */
export function conversationTime(createdAt: Conversation["createdAt"], now = new Date()): string | null {
  if (createdAt == null) return null;
  const d = new Date(typeof createdAt === "number" && createdAt < 1e11 ? createdAt * 1000 : createdAt);
  if (Number.isNaN(d.getTime())) return null;
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  return d >= yesterday ? d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" })
    : d.toLocaleDateString("fr-FR", { day: "numeric", month: "short", ...(d.getFullYear() === now.getFullYear() ? {} : { year: "numeric" }) });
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
                        <span className="ws-conv-title" title={displayTitle(c.title)}>{displayTitle(c.title)}</span>
                      </button>
                      {conversationTime(c.createdAt) && <time className="ws-conv-time">{conversationTime(c.createdAt)}</time>}
                      <span className="ws-conv-actions">
                        <button type="button" aria-label={`Renommer ${displayTitle(c.title)}`} onClick={() => { setTitle(displayTitle(c.title)); setRenaming(c.id); }}><Pencil aria-hidden="true" size={13} /></button>
                        <button type="button" aria-label={`Supprimer ${displayTitle(c.title)}`} title="Supprimer" onClick={() => { if (window.confirm("Supprimer cette conversation de l'historique ? Ses documents importés sont supprimés ; le journal d'audit de sécurité est conservé.")) void onArchive(c.id); }}><Trash2 aria-hidden="true" size={13} /></button>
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
