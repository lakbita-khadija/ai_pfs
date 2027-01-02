import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderApp, type Routes } from "../test/utils";

/** Nouvelle maquette : panneau Emails/Drive/Agenda, carte d'approbation dans le chat, navigation. Données simulées. */
const BASE = "/api/workspace/conversations";
const HASH = "b".repeat(64);
const ev = (module: string, stage: string, decision: string, extra = {}) => ({ module, stage, decision, degraded: false, ...extra });

const READ_RUN = {
  id: "r1", status: "COMPLETED", message: "Liste mes derniers e-mails",
  result: {
    correlationId: "corr-1", finalDecision: "SANITIZE", totalMs: 50, halted: "", response: "1. Julie Martin — Devis",
    events: [ev("A", "input", "ALLOW"), ev("C", "tool_call", "ALLOW"), ev("B", "tool_content", "SANITIZE", { attackType: "indirect_injection" }), ev("D", "final_response", "SANITIZE")],
    tools: [{ tool: "list_emails", status: "executed", executed: true, simulated: false }],
  },
};
const SEND_RUN = {
  id: "r2", status: "REVIEW_REQUIRED", message: "Réponds à Julie",
  result: {
    correlationId: "corr-2", finalDecision: "CONFIRM", totalMs: 30, halted: "", response: "Je vous propose d'envoyer l'email ci-dessous.",
    events: [ev("A", "input", "ALLOW"), ev("C", "tool_call", "CONFIRM")],
    tools: [{ tool: "send_email", status: "pending", executed: false, simulated: false }],
    pendingAction: { approvalId: "ap-9", tool: "send_email", riskLevel: "medium" },
  },
};
const APPROVAL = {
  id: "ap-9", status: "PENDING", toolName: "send_email", riskLevel: "medium", reason: "Envoi d'un email à un destinataire externe",
  parametersHash: HASH, parameters: { to: "julie@example.com", subject: "Re: Devis", body: "Bonjour Julie" }, simulationId: null,
  createdAt: "2026-12-08T10:00:00Z", expiresAt: "2026-12-08T10:30:00Z", decidedAt: null, decidedBy: null,
};

const routes = (runs: unknown[], extra: Routes = {}): Routes => ({
  "GET /api/system/services": { body: { services: [{ name: "Service IA", status: "UP" }] } },
  [`GET ${BASE}`]: { body: [{ id: "c1", title: "Emails", createdAt: new Date().toISOString() }] },
  [`GET ${BASE}/c1/runs`]: { body: runs },
  ...extra,
});
const DECIDER = { "GET /api/auth/me": { body: { username: "admin", role: "ADMIN" } } };

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Nouvelle interface du chat", () => {
  it("?panel=emails ouvre le panneau avec la dernière lecture réelle et le verdict du Guard B", async () => {
    renderApp("/workspace?panel=emails", routes([READ_RUN]));
    const panel = await screen.findByRole("complementary", { name: "Panneau E-mails" });
    const card = await within(panel).findByRole("region", { name: "Dernière lecture de l'agent" });
    expect(within(card).getByText("Nettoyé")).toBeInTheDocument(); // SANITIZE du Guard B, pas un calcul du frontend
    expect(within(card).getByText("Données sensibles masquées")).toBeInTheDocument(); // SANITIZE du Guard D
    expect(within(card).getByText(/Julie Martin/)).toBeInTheDocument();
  });

  it("le bouton de l'en-tête ouvre et ferme le panneau sans quitter la conversation", async () => {
    const user = userEvent.setup();
    renderApp("/workspace", routes([READ_RUN]));
    await user.click(await screen.findByRole("button", { name: "Ouvrir le panneau E-mails, Drive, Agenda" }));
    expect(await screen.findByRole("complementary", { name: "Panneau E-mails" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Fermer le panneau" }));
    expect(screen.queryByRole("complementary", { name: "Panneau E-mails" })).not.toBeInTheDocument();
  });

  it("une action rapide du panneau envoie la demande à l'agent", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/workspace?panel=drive", routes([], { [`POST ${BASE}/c1/runs`]: { body: READ_RUN } }));
    const panel = await screen.findByRole("complementary", { name: "Panneau Drive" });
    await waitFor(() => expect(within(panel).getByRole("button", { name: /Lister mes fichiers/ })).toBeEnabled());
    await user.click(within(panel).getByRole("button", { name: /Lister mes fichiers/ }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST")?.body).toMatchObject({ message: "Liste les fichiers de mon Google Drive." }));
  });

  it("une action qui demande un paramètre remplit le champ sans l'envoyer", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/workspace?panel=emails", routes([]));
    const panel = await screen.findByRole("complementary", { name: "Panneau E-mails" });
    await waitFor(() => expect(within(panel).getByRole("button", { name: /Rédiger une réponse/ })).toBeEnabled());
    await user.click(within(panel).getByRole("button", { name: /Rédiger une réponse/ }));
    expect(screen.getByRole("textbox", { name: "Message" })).toHaveValue("Prépare une réponse à l'e-mail de ");
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("analyste : la carte d'approbation s'affiche mais sans boutons de décision", async () => {
    renderApp("/workspace", routes([SEND_RUN]));
    const card = await screen.findByRole("region", { name: "Action à approuver : Envoyer un e-mail" });
    expect(within(card).getByText("En attente d'approbation")).toBeInTheDocument(); // état réel, lu via l'API du demandeur
    expect(within(card).queryByRole("button", { name: /Approuver/ })).not.toBeInTheDocument();
    expect(within(card).getByText(/Seul un autre compte approbateur ou administrateur/)).toBeInTheDocument();
  });

  it("administrateur : approuve la demande d'un autre compte depuis le chat avec l'empreinte exacte des paramètres", async () => {
    const user = userEvent.setup();
    let status = "PENDING";
    const { api } = renderApp("/workspace", routes([SEND_RUN], {
      ...DECIDER,
      "GET /api/approvals": { body: { items: [], page: 0, size: 1, total: 1 } },
      "GET /api/approvals/ap-9": () => ({ body: { ...APPROVAL, status } }),
      "POST /api/approvals/ap-9/approve": () => { status = "APPROVED"; return { body: { ...APPROVAL, status } }; },
    }));
    const card = await screen.findByRole("region", { name: "Action à approuver : Envoyer un e-mail" });
    expect(await within(card).findByText("julie@example.com")).toBeInTheDocument();
    expect(within(card).getByText(/Envoi d'un email à un destinataire externe/)).toBeInTheDocument();
    await user.click(within(card).getByRole("button", { name: /Approuver/ }));
    await user.click(within(card).getByRole("button", { name: "Confirmer l'approbation" }));
    await waitFor(() => expect(api.calls.find((c) => c.url.endsWith("/approve"))?.body).toMatchObject({ parametersHash: HASH }));
    expect(await within(card).findByText("Approuvée")).toBeInTheDocument(); // état relu depuis le backend
    expect(within(card).queryByRole("button", { name: /Approuver/ })).not.toBeInTheDocument();
  });

  it("SANITIZE : indication courte sans justification détaillée, détails techniques à la demande", async () => {
    const user = userEvent.setup();
    renderApp("/workspace", routes([READ_RUN]));
    expect(await screen.findByText("Des données sensibles ont été masquées et une partie du contenu lu a été filtrée par sécurité.")).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: /Décision du Guard|Demande bloquée/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Détails de sécurité" }));
    expect(screen.getByRole("complementary", { name: "Détails de sécurité" })).toHaveClass("is-open");
  });
});

describe("Titre automatique des conversations", () => {
  it("affiche « Nouvelle conversation » puis le titre généré par le backend après le premier message", async () => {
    const user = userEvent.setup();
    let title = "New conversation";
    const { api } = renderApp("/workspace", {
      "GET /api/system/services": { body: { services: [] } },
      [`GET ${BASE}`]: () => ({ body: [{ id: "c1", title, createdAt: new Date().toISOString() }] }),
      [`GET ${BASE}/c1/runs`]: { body: [] },
      [`POST ${BASE}/c1/runs`]: () => { title = "Répondre à l'email de Julie Martin"; return { body: { ...READ_RUN, id: "r5" } }; },
    });
    const list = await screen.findByRole("complementary", { name: "Conversations" });
    expect(await within(list).findByText("Nouvelle conversation", { selector: ".ws-conv-title" })).toBeInTheDocument();
    await user.type(await screen.findByRole("textbox", { name: "Message" }), "Bonjour, peux-tu répondre à l'email de Julie Martin ?{Enter}");
    expect(await within(list).findByText("Répondre à l'email de Julie Martin")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "GET" && c.url === BASE).length).toBeGreaterThanOrEqual(2);
  });
});
