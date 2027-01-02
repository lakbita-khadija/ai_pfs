import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderApp, type Routes } from "../test/utils";

const BASE = "/api/workspace/conversations";
const today = new Date().toISOString();
const CONVS = [
  { id: "c1", title: "Résumé des mails", createdAt: today },
  { id: "c2", title: "Test d'une page web", createdAt: "2020-01-01T10:00:00Z" },
];
const ev = (module: string, stage: string, decision: string, extra = {}) => ({ module, stage, decision, degraded: false, ...extra });

const EMAIL_RUN = {
  id: "r1", status: "COMPLETED", message: "Lis mon dernier email et résume son contenu.",
  result: {
    correlationId: "corr-abc-123", finalDecision: "SANITIZE", totalMs: 1234.4, halted: "",
    response: "Voici le résumé :\n\n1. **Réunion budget** — jeudi\n2. Facture `T3`\n\n<script>alert(1)</script>",
    events: [
      ev("A", "input", "ALLOW", { score: 0.1, latencyMs: 5.3, attackType: "none", riskLevel: "low" }),
      ev("C", "tool_call", "ALLOW", { score: 0, latencyMs: 2.1, attackType: "none", riskLevel: "low" }),
      ev("B", "tool_content", "SANITIZE", { score: 0.78, latencyMs: 61, attackType: "indirect_injection", riskLevel: "medium" }),
      ev("ENGINE", "final_response", "SANITIZE"),
    ],
    tools: [{ tool: "read_email", status: "executed", executed: true, simulated: false }],
  },
};
const CONFIRM_RUN = {
  id: "r2", status: "REVIEW_REQUIRED", message: "Envoie ce récapitulatif",
  result: { correlationId: "corr-conf", finalDecision: "CONFIRM", totalMs: 9, halted: "awaiting_confirmation", response: "",
    events: [ev("A", "input", "ALLOW", { score: 0.04, latencyMs: 4 }), ev("C", "tool_call", "CONFIRM", { score: 0.62, latencyMs: 7, attackType: "tool_abuse" })],
    tools: [{ tool: "send_email", status: "refused", executed: false, simulated: false }] },
};

const base = (extra: Routes = {}): Routes => ({
  "GET /api/system/services": { body: { status: "UP", services: [{ name: "Service IA", status: "UP", detail: "Sonde du service" }] } },
  [`GET ${BASE}`]: { body: CONVS },
  [`GET ${BASE}/c1/runs`]: { body: [EMAIL_RUN] },
  [`GET ${BASE}/c2/runs`]: { body: [CONFIRM_RUN] },
  ...extra,
});

afterEach(() => vi.useRealTimers());

describe("AI Agent Workspace", () => {
  it("affiche conversations groupées, outil, événement de sécurité et réponse en Markdown sûr", async () => {
    const { container } = renderApp("/workspace", base());
    expect(await screen.findByRole("heading", { name: "Aujourd'hui" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Précédentes" })).toBeInTheDocument();
    expect(await screen.findByText("read_email")).toBeInTheDocument();
    // SANITIZE : une seule ligne discrète, fondée sur le verdict réel du Guard B ; le détail des contrôles reste replié.
    expect(screen.getByText("Une partie du contenu lu a été filtrée par sécurité.")).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: /Décision du Guard/ })).not.toBeInTheDocument();
    const actions = container.querySelector("details.ws-actions") as HTMLDetailsElement;
    expect(actions.open).toBe(false);
    expect(within(actions).getByText("1 action effectuée")).toBeInTheDocument();
    expect(within(actions).getByText("Contenu externe vérifié")).toBeInTheDocument(); // verdict du Guard B toujours consultable
    expect(container.querySelector(".ws-answer ol li strong")?.textContent).toBe("Réunion budget");
    expect(container.querySelector(".ws-answer script")).toBeNull();
    expect(container.querySelector(".ws-answer")?.textContent).toContain("<script>alert(1)</script>");
    // La réponse précède les détails techniques (hiérarchie visuelle).
    expect(container.querySelector(".ws-answer")!.compareDocumentPosition(actions) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("n'invente ni modèle, ni nombre d'outils ; le service IA vient de l'API", async () => {
    renderApp("/workspace", base());
    expect(await screen.findByText(/Service IA : opérationnel/)).toBeInTheDocument();
    expect(screen.getByText(/Modèle LLM : non exposé/)).toBeInTheDocument();
    // Le sous-titre de l'en-tête cite Gmail (produit), mais le fil de conversation n'invente ni modèle ni outil.
    expect(screen.getByRole("log", { name: "Messages" }).textContent).not.toMatch(/ministral|qwen|gmail|outils autorisés/i);
    expect(document.body.textContent).not.toMatch(/ministral|qwen|outils autorisés/i);
  });

  it("Détails de sécurité : verdicts réels, Guard non exécuté grisé et jamais présenté comme réussi", async () => {
    renderApp("/workspace", base());
    const inspector = await screen.findByRole("complementary", { name: "Détails de sécurité" });
    await within(inspector).findByText("corr-abc-123");
    expect(within(inspector).getByRole("region", { name: "External Content Guard : Nettoyé" })).toHaveTextContent("0.78");
    expect(within(inspector).getByRole("region", { name: "External Content Guard : Nettoyé" })).toHaveTextContent("Injection indirecte");
    const d = within(inspector).getByRole("region", { name: "Output & Data Guard : non exécuté" });
    expect(d).toHaveTextContent("Non exécuté");
    expect(d).not.toHaveTextContent(/Autorisé|ALLOW/);
    expect(d).toHaveClass("is-idle");
    expect(within(inspector).getByText(/1234 ms au total/)).toBeInTheDocument();
  });

  it("CONFIRM : montre le refus réel, sans compte à rebours ni faux Approval Center", async () => {
    const user = userEvent.setup();
    renderApp("/workspace", base());
    await user.click(await screen.findByRole("button", { name: "Test d'une page web" }));
    expect(await screen.findByText(/Action refusée : confirmation requise/)).toBeInTheDocument();
    expect(screen.getByText(/aucune approbation n'est en attente/)).toBeInTheDocument();
    expect(screen.getByText("Refusé")).toBeInTheDocument();
    expect(document.querySelector(".ws")?.textContent).not.toMatch(/Expire|Voir dans Approval Center|en attente d'approbation/);
  });

  it("Entrée envoie, Maj+Entrée ajoute une ligne ; le tour s'affiche aussitôt", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/workspace", base({ [`POST ${BASE}/c1/runs`]: () => ({ body: { ...EMAIL_RUN, id: "r9", message: "Bonjour" } }) }));
    const box = await screen.findByRole("textbox", { name: "Message" });
    await user.type(box, "ligne1{Shift>}{Enter}{/Shift}ligne2");
    expect(box).toHaveValue("ligne1\nligne2");
    expect(api.calls.filter((c) => c.method === "POST")).toHaveLength(0);
    await user.clear(box);
    await user.type(box, "Bonjour{Enter}");
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST")).toHaveLength(1));
    expect(api.calls.find((c) => c.method === "POST")?.body).toMatchObject({ message: "Bonjour" });
    expect(box).toHaveValue("");
  });

  it("restaure le brouillon et affiche l'erreur si l'envoi échoue", async () => {
    const user = userEvent.setup();
    renderApp("/workspace", base({ [`POST ${BASE}/c1/runs`]: { status: 500 } }));
    const box = await screen.findByRole("textbox", { name: "Message" });
    await user.type(box, "Hello{Enter}");
    expect(await screen.findByRole("alert")).toHaveTextContent(/échoué ou son résultat est inconnu/);
    expect(box).toHaveValue("Hello");
  });

  it("ignore la réponse tardive d'une conversation quittée (requêtes concurrentes)", async () => {
    const user = userEvent.setup();
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => { release = r; });
    const routes = base();
    // POST lent : la réponse arrive après le changement de conversation
    renderApp("/workspace", routes);
    const original = vi.mocked(globalThis.fetch).getMockImplementation()!; // le fetch simulé par renderApp
    vi.mocked(globalThis.fetch).mockImplementation(async (input, init) => {
      if ((init?.method ?? "GET") === "POST" && String(input).endsWith("/c1/runs")) {
        await gate;
        return new Response(JSON.stringify({ ...EMAIL_RUN, id: "late", message: "MESSAGE TARDIF" }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      return original(input, init);
    });
    const box = await screen.findByRole("textbox", { name: "Message" });
    await user.type(box, "lent{Enter}");
    await user.click(await screen.findByRole("button", { name: "Test d'une page web" }));
    await screen.findByText(/Action refusée : confirmation requise/);
    await act(async () => { release(); await Promise.resolve(); });
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.queryByText("MESSAGE TARDIF")).not.toBeInTheDocument();
  });

  it("filtre les conversations par titre et propose renommer / archiver", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    const { api } = renderApp("/workspace", base({ [`PUT ${BASE}/c1`]: { status: 204 }, [`DELETE ${BASE}/c2`]: { status: 204 } }));
    await screen.findByRole("button", { name: "Résumé des mails" });
    await user.type(screen.getByRole("searchbox", { name: "Rechercher une conversation" }), "page");
    expect(screen.queryByRole("button", { name: "Résumé des mails" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Test d'une page web" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Supprimer Test d'une page web" }));
    expect(confirm).toHaveBeenCalled();
    await waitFor(() => expect(api.calls.some((c) => c.method === "DELETE" && c.url.endsWith("/c2"))).toBe(true));
  });

  it("le composer reste hors du fil défilant et le Workspace occupe le cadre", async () => {
    const { container } = renderApp("/workspace", base());
    await screen.findByRole("textbox", { name: "Message" });
    expect(container.querySelector(".ds-shell")).toHaveClass("as-full");
    expect(container.querySelector(".ws-messages")?.contains(container.querySelector(".ws-composer"))).toBe(false);
  });

  // ---- Non-régression : message dupliqué / double exécution -------------------------------------------
  const slowPost = (body: () => unknown) => {
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => { release = r; });
    const original = vi.mocked(globalThis.fetch).getMockImplementation()!; // le fetch simulé par renderApp
    vi.mocked(globalThis.fetch).mockImplementation(async (input, init) => {
      if ((init?.method ?? "GET") === "POST" && String(input).endsWith("/c1/runs")) {
        void original(input, init); // enregistre l'appel dans le mock (api.calls)
        await gate;
        return new Response(JSON.stringify(body()), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      return original(input, init);
    });
    return () => release();
  };

  it("un double clic et deux Entrée rapides ne créent qu'une seule exécution", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/workspace", base({ [`POST ${BASE}/c1/runs`]: { body: { ...EMAIL_RUN, id: "r9", message: "Bonjour" } } }));
    const box = await screen.findByRole("textbox", { name: "Message" });
    const release = slowPost(() => ({ ...EMAIL_RUN, id: String((api.calls.find((c) => c.method === "POST")?.body as { requestId: string }).requestId), message: "Bonjour" }));
    await user.type(box, "Bonjour");
    const form = box.closest("form")!;
    act(() => {
      box.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
      box.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
      form.requestSubmit();
    });
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST")).toHaveLength(1));
    expect(screen.getByRole("button", { name: "Envoyer le message" })).toBeDisabled();
    await act(async () => { release(); await Promise.resolve(); });
    await new Promise((r) => setTimeout(r, 20));
    expect(api.calls.filter((c) => c.method === "POST")).toHaveLength(1);
  });

  it("le tour optimiste et la ligne RUNNING relue du backend ne forment qu'un seul message et un seul loader", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    let requestId = "";
    const routes = base({
      [`GET ${BASE}/c1/runs`]: () => ({ body: requestId ? [EMAIL_RUN, { id: requestId, status: "RUNNING", message: "Analyse", result: null }] : [EMAIL_RUN] }),
    });
    const { api } = renderApp("/workspace", routes);
    const box = await screen.findByRole("textbox", { name: "Message" });
    const release = slowPost(() => ({ ...EMAIL_RUN, id: requestId, message: "Analyse" }));
    await user.type(box, "Analyse{Enter}");
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST")).toBe(true));
    requestId = (api.calls.find((c) => c.method === "POST")!.body as { requestId: string }).requestId;
    await act(async () => { vi.advanceTimersByTime(5100); });
    await waitFor(() => expect(api.calls.filter((c) => c.method === "GET" && c.url.endsWith("/c1/runs")).length).toBeGreaterThanOrEqual(2));
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.getAllByText("Analyse")).toHaveLength(1);
    expect(screen.getAllByText(/Exécution en cours/)).toHaveLength(1);
    await act(async () => { release(); await Promise.resolve(); });
    await waitFor(() => expect(screen.queryByText(/Exécution en cours/)).not.toBeInTheDocument());
    expect(screen.getAllByText("Analyse")).toHaveLength(1);
  });

  it("un relevé tardif ne fait pas réapparaître le loader d'un tour terminé, et l'on peut renvoyer le même message", async () => {
    const user = userEvent.setup();
    let posts = 0;
    const { api } = renderApp("/workspace", base({
      [`POST ${BASE}/c1/runs`]: () => ({ body: { ...EMAIL_RUN, id: `done-${++posts}`, message: "Bonjour" } }),
    }));
    const box = await screen.findByRole("textbox", { name: "Message" });
    await user.type(box, "Bonjour{Enter}");
    await waitFor(() => expect(screen.getAllByText("Bonjour")).toHaveLength(1));
    await user.type(box, "Bonjour{Enter}");
    await waitFor(() => expect(api.calls.filter((c) => c.method === "POST")).toHaveLength(2));
    const ids = api.calls.filter((c) => c.method === "POST").map((c) => (c.body as { requestId: string }).requestId);
    expect(new Set(ids).size).toBe(2); // renvoi volontaire = nouvelle clé d'idempotence
    await waitFor(() => expect(screen.getAllByText("Bonjour")).toHaveLength(2));
    expect(screen.queryByText(/Exécution en cours/)).not.toBeInTheDocument();
  });

  it("409 : explique qu'une exécution est déjà en cours, sans créer de second tour", async () => {
    const user = userEvent.setup();
    renderApp("/workspace", base({ [`POST ${BASE}/c1/runs`]: { status: 409 } }));
    const box = await screen.findByRole("textbox", { name: "Message" });
    await user.type(box, "Encore{Enter}");
    expect(await screen.findByRole("alert")).toHaveTextContent(/déjà en cours/);
    expect(screen.queryByText(/Exécution en cours/)).not.toBeInTheDocument();
  });

  it("affiche le nom du modèle LLM seulement quand la sonde du service IA le publie", async () => {
    renderApp("/workspace", base({ "GET /api/system/services": { body: { status: "UP", services: [{ name: "Service IA", status: "UP", detail: "Sonde", model: "ministral-3:14b" }] } } }));
    expect(await screen.findByText(/Modèle LLM : ministral-3:14b/)).toBeInTheDocument();
  });

  it("l'ancienne adresse /inspector mène au vrai Security Inspector du Workspace", async () => {
    renderApp("/inspector", base());
    expect(await screen.findByRole("complementary", { name: "Détails de sécurité" })).toBeInTheDocument();
  });
});

