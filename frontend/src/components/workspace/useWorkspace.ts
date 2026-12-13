import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { request } from "../../services/http";
import { ApiError } from "../../services/http";
import { invalidate } from "../../lib/dataVersion";
import { approvalsStore } from "../../approvals/approvalsStore";
import { localDocumentError, uploadErrorMessage, workspaceDocuments } from "../../services/workspaceDocuments.service";
import { lastDecisionOf, mergeRuns, visibleRuns } from "./model";
import type { Composition, Conversation, Decision, Run, WorkspaceDocument } from "./types";

/** Fichier en cours d'import (ou refusé) affiché dans la zone de saisie, avant de devenir un document de la conversation. */
export interface UploadState {
  key: string;
  name: string;
  size: number;
  status: "uploading" | "error";
  error?: string;
}

/** Titre posé par le backend à la création (WorkspaceController / ConversationTitles.DEFAULT). */
export const DEFAULT_TITLE = "New conversation";
export const isDefaultTitle = (t: string | undefined) => !t || t === DEFAULT_TITLE;
export const displayTitle = (t: string | undefined) => (isDefaultTitle(t) ? "Nouvelle conversation" : (t as string));

const BASE = "/api/workspace/conversations";
const POLL_MS = 5000;

/**
 * État du Workspace. Corrige les défauts de l'ancienne page :
 *  - une réponse tardive d'une conversation précédente n'est plus ajoutée à la conversation affichée ;
 *  - les chargements périodiques sont annulables (AbortController) et ne s'empilent pas ;
 *  - le message de l'utilisateur apparaît tout de suite (tour « pending ») et le brouillon est restauré si l'envoi échoue ;
 *  - la dernière décision connue de chaque conversation visitée est mémorisée pour la liste ;
 *  - un seul envoi à la fois (verrou synchrone : un double clic ou deux « Entrée » rapides ne créent pas deux
 *    exécutions), et le tour optimiste est dédoublonné avec la ligne « RUNNING » relue depuis le backend
 *    (même identifiant = requestId), ce qui supprimait le double message et le double loader.
 */
export function useWorkspace() {
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [activeId, setActiveId] = useState("");
  const [runs, setRuns] = useState<Run[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [pending, setPending] = useState<Run | null>(null);
  const [sending, setSending] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [known, setKnown] = useState<Record<string, Decision>>({});
  const [documents, setDocuments] = useState<WorkspaceDocument[]>([]);
  const [uploads, setUploads] = useState<UploadState[]>([]);
  const activeRef = useRef("");
  const runsRef = useRef<Run[]>([]);
  useEffect(() => {
    runsRef.current = runs;
  }, [runs]);
  const documentsRef = useRef<WorkspaceDocument[]>([]);
  const inFlight = useRef(false);
  const titles = useRef<Record<string, string>>({});
  const titleSources = useRef<Record<string, string | undefined>>({});
  useEffect(() => {
    titles.current = Object.fromEntries(conversations.map((c) => [c.id, c.title]));
    titleSources.current = Object.fromEntries(conversations.map((c) => [c.id, c.titleSource]));
  }, [conversations]); // verrou synchrone : l'état `sending` n'est visible qu'au rendu suivant
  useEffect(() => {
    activeRef.current = activeId;
  }, [activeId]);
  useEffect(() => {
    documentsRef.current = documents;
  }, [documents]);

  const switchTo = useCallback((id: string) => {
    if (id === activeRef.current) return;
    activeRef.current = id; // les réponses en vol de l'ancienne conversation sont désormais ignorées
    setActiveId(id);
    setRuns([]);
    setSelectedId("");
    setPending(null);
    setError("");
    setDocuments([]);
    setUploads([]);
  }, []);

  const refreshList = useCallback(async (signal?: AbortSignal) => {
    const list = await request<Conversation[]>(BASE, {}, signal);
    setConversations(list);
    return list;
  }, []);

  // Chargement initial de la liste.
  useEffect(() => {
    const controller = new AbortController();
    request<Conversation[]>(BASE, {}, controller.signal)
      .then((list) => {
        if (controller.signal.aborted) return;
        setConversations(list);
        setActiveId((old) => old || list[0]?.id || "");
      })
      .catch(() => !controller.signal.aborted && setError("Impossible de charger les conversations."))
      .finally(() => !controller.signal.aborted && setLoading(false));
    return () => controller.abort();
  }, []);

  // Historique de la conversation active, rafraîchi tant qu'elle est affichée.
  useEffect(() => {
    if (!activeId) return;
    const controller = new AbortController();
    const load = () =>
      request<Run[]>(`${BASE}/${activeId}/runs`, {}, controller.signal)
        .then((items) => {
          if (controller.signal.aborted || activeRef.current !== activeId) return;
          setRuns((old) => mergeRuns(old, items));
          setSelectedId((old) => (items.some((r) => r.id === old) ? old : (items.at(-1)?.id ?? "")));
          const d = lastDecisionOf(items);
          if (d) setKnown((k) => (k[activeId] === d ? k : { ...k, [activeId]: d }));
        })
        .catch(() => !controller.signal.aborted && setError("Impossible de charger l'historique d'exécution."));
    void load();
    const timer = window.setInterval(() => void load(), POLL_MS);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [activeId]);

  // Documents actifs de la conversation (texte conservé côté serveur, durée limitée). Échec silencieux : le chat reste utilisable.
  useEffect(() => {
    if (!activeId) return;
    const controller = new AbortController();
    workspaceDocuments.list(activeId, controller.signal)
      .then((list) => { if (!controller.signal.aborted && activeRef.current === activeId && Array.isArray(list)) setDocuments(list); })
      .catch(() => undefined);
    return () => controller.abort();
  }, [activeId]);

  /** Importe un ou plusieurs fichiers dans la conversation active (contrôles locaux, puis serveur et service IA). */
  const attach = useCallback(async (files: File[]) => {
    const id = activeRef.current;
    if (!id) return;
    for (const file of files) {
      const key = crypto.randomUUID();
      const local = localDocumentError(file);
      if (local) {
        setUploads((u) => [...u, { key, name: file.name, size: file.size, status: "error", error: local }]);
        continue;
      }
      setUploads((u) => [...u, { key, name: file.name, size: file.size, status: "uploading" }]);
      try {
        const doc = await workspaceDocuments.upload(id, file);
        if (activeRef.current !== id) return;
        setUploads((u) => u.filter((x) => x.key !== key));
        setDocuments((d) => [...d.filter((x) => x.id !== doc.id), doc]);
      } catch (e) {
        if (activeRef.current !== id) return;
        setUploads((u) => u.map((x) => (x.key === key ? { ...x, status: "error", error: uploadErrorMessage(e, file.name) } : x)));
      }
    }
  }, []);

  const detach = useCallback(async (docId: string) => {
    const id = activeRef.current;
    if (!id) return;
    try {
      await workspaceDocuments.remove(id, docId);
    } catch {
      /* déjà expiré ou supprimé : on le retire de l'affichage dans tous les cas */
    }
    setDocuments((d) => d.filter((x) => x.id !== docId));
  }, []);

  const dismissUpload = useCallback((key: string) => setUploads((u) => u.filter((x) => x.key !== key)), []);

  /** Enregistre la modification d'un bloc de rédaction (jamais envoyé). Renvoie le bloc tel que conservé par le serveur. */
  const versionOf = (runId: string) => runsRef.current.find((r) => r.id === runId)?.result?.composition?.version;
  const editComposition = useCallback(async (runId: string, subject: string, body: string, to?: string): Promise<Composition> => {
    const id = activeRef.current;
    const { composition } = await workspaceDocuments.editComposition(id, runId, subject, body, to, versionOf(runId));
    setRuns((old) => old.map((r) => (r.id === runId && r.result ? { ...r, result: { ...r.result, composition } } : r)));
    return composition;
  }, []);

  /** Demande d'envoi d'un e-mail rédigé : l'état affiché est celui renvoyé par le serveur (jamais un succès supposé). */
  const sendComposition = useCallback(async (runId: string, to: string): Promise<Composition> => {
    const id = activeRef.current;
    const { composition } = await workspaceDocuments.sendComposition(id, runId, to, versionOf(runId));
    setRuns((old) => old.map((r) => (r.id === runId && r.result ? { ...r, result: { ...r.result, composition } } : r)));
    approvalsStore.changed(); // compteur de l'Approval Center
    return composition;
  }, []);

  const create = useCallback(async () => {
    setError("");
    try {
      const c = await request<Conversation>(BASE, { method: "POST", json: {} });
      setConversations((old) => [{ ...c, createdAt: c.createdAt ?? new Date().toISOString() }, ...old]);
      switchTo(c.id);
    } catch {
      setError("Impossible de créer la conversation.");
    }
  }, [switchTo]);

  const send = useCallback(async (message: string): Promise<boolean> => {
    const text = message.trim();
    const id = activeRef.current;
    if (!id || !text || inFlight.current) return false;
    inFlight.current = true;
    setSending(true);
    setError("");
    // Un identifiant par envoi volontaire : il sert de clé d'idempotence côté backend et d'identifiant du tour.
    const requestId = crypto.randomUUID();
    // Titre automatique : le backend le déduit du premier message (filtré par le DLP) avant d'appeler l'agent.
    // On relit la liste peu après l'envoi, puis à la fin, tant que la conversation porte le titre par défaut.
    const untitled = isDefaultTitle(titles.current[id]);
    const titleTimer = untitled ? window.setTimeout(() => void refreshList().catch(() => undefined), 1500) : undefined;
    setPending({ id: requestId, status: "RUNNING", message: text, result: null, pending: true, attachments: documentsRef.current.map((d) => ({ name: d.name })) });
    try {
      const run = await request<Run>(`${BASE}/${id}/runs`, { method: "POST", json: { requestId, message: text } });
      invalidate("events"); // nouveaux verdicts : tableaux de bord et moniteur se rechargent
      if (run.result && "pendingAction" in run.result && run.result.pendingAction) approvalsStore.changed();
      if (activeRef.current !== id) return true; // l'utilisateur a changé de conversation : l'historique sera rechargé à son retour
      setRuns((old) => [...old.filter((r) => r.id !== run.id), run]);
      setSelectedId(run.id);
      const d = lastDecisionOf([run]);
      if (d) setKnown((k) => ({ ...k, [id]: d }));
      return true;
    } catch (e) {
      if (activeRef.current === id) {
        setError(
          e instanceof ApiError && e.status === 409
            ? "Une exécution est déjà en cours dans cette conversation. Attendez sa fin avant d'envoyer un nouveau message."
            : "L'exécution a échoué ou son résultat est inconnu. Consultez l'historique avant de renvoyer le message.",
        );
      }
      return false;
    } finally {
      window.clearTimeout(titleTimer);
      if (untitled || titleSources.current[id] === "auto") {
        void refreshList().catch(() => undefined);
        // Titre généré par l'IA en arrière-plan (quelques secondes après la réponse) : deux relectures légères, sans boucle.
        for (const delay of [4000, 12000]) window.setTimeout(() => { if (activeRef.current === id) void refreshList().catch(() => undefined); }, delay);
      }
      inFlight.current = false;
      setSending(false);
      setPending(null);
    }
  }, [refreshList]);

  const rename = useCallback(
    async (id: string, title: string) => {
      const t = title.trim();
      if (!t) return false;
      try {
        await request(`${BASE}/${id}`, { method: "PUT", json: { title: t } });
        await refreshList();
        return true;
      } catch {
        setError("Impossible de renommer la conversation.");
        return false;
      }
    },
    [refreshList],
  );

  const archive = useCallback(
    async (id: string) => {
      try {
        await request(`${BASE}/${id}`, { method: "DELETE" });
        const list = await refreshList();
        if (activeRef.current === id) switchTo(list[0]?.id ?? "");
        return true;
      } catch {
        setError("Impossible d'archiver la conversation.");
        return false;
      }
    },
    [refreshList, switchTo],
  );

  const withDecisions = useMemo(() => conversations.map((c) => ({ ...c, lastDecision: c.lastDecision ?? known[c.id] ?? null })), [conversations, known]);
  const shownRuns = useMemo(() => visibleRuns(runs, pending), [runs, pending]);

  return {
    conversations: withDecisions, activeId, runs: shownRuns, selectedId, setSelectedId, sending, loading, error,
    clearError: () => setError(""), switchTo, create, send, rename, archive,
    documents, uploads, attach, detach, dismissUpload, editComposition, sendComposition,
  };
}
