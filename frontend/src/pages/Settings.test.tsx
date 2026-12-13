import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { integrations, services } from "../test/fixtures";
import { APPROVER_USER, as, renderApp, type Routes } from "../test/utils";
import { pageOf } from "../test/fixtures";
import { redact } from "./Settings";

const policy = {
  thresholds: { injection_block: 0.9 },
  tools: { delete_file: { risk: "high", allowed: true } },
  output: { canary_tokens: ["sk-FAKE-1234"], api_key: "sk-SECRET-DEMO-VALUE", system_prompt: "Tu es un agent…" },
};
const routes = (extra: Routes = {}): Routes => ({
  "GET /api/policy": { body: policy }, "GET /api/system/services": { body: services() }, "GET /api/system/integrations": { body: integrations() }, ...extra,
});

describe("Paramètres", () => {
  it("profil issu de la session, avec les autorisations du rôle", async () => {
    renderApp("/settings", routes());
    expect(await screen.findByText("Analyste sécurité", { selector: "dd" })).toBeInTheDocument();
    expect(screen.getByText("Consulter le journal d'audit")).toBeInTheDocument();
    expect(screen.queryByText("Exporter le journal d'audit")).not.toBeInTheDocument();
  });

  it("intégrations : statut réel, « Connecté » uniquement après vérification", async () => {
    renderApp("/settings?tab=integrations", routes());
    const gmail = await screen.findByRole("group", { name: "Intégration Gmail" });
    expect(within(gmail).getByText("Connecté")).toBeInTheDocument();
    const drive = screen.getByRole("group", { name: "Intégration Google Drive" });
    expect(within(drive).getByText("Non vérifié")).toBeInTheDocument();
    expect(within(drive).getByText("Présents")).toBeInTheDocument();
    expect(screen.getByText("Liste blanche des destinataires d'envoi")).toBeInTheDocument();
  });

  it("l'analyste peut lancer une vérification réelle (POST)", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/settings?tab=integrations", routes({ "POST /api/system/integrations/check": { body: integrations() } }));
    await user.click(await screen.findByRole("button", { name: "Vérifier maintenant" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.url === "/api/system/integrations/check")).toBe(true));
  });

  it("l'approbateur ne voit pas le bouton de vérification", async () => {
    renderApp("/settings?tab=integrations", { ...routes(), ...as(APPROVER_USER), "GET /api/approvals": { body: pageOf([]) } });
    await screen.findByRole("group", { name: "Intégration Gmail" });
    expect(screen.queryByRole("button", { name: "Vérifier maintenant" })).not.toBeInTheDocument();
  });

  it("outils réels désactivés : signalé clairement", async () => {
    renderApp("/settings?tab=integrations", routes({ "GET /api/system/integrations": { body: integrations({ realTools: false }) } }));
    expect(await screen.findByText(/outils Google réels sont désactivés/)).toBeInTheDocument();
  });

  it("IA : modèle, fournisseur et embeddings, sans prompt ni secret", async () => {
    renderApp("/settings?tab=ai", routes());
    expect(await screen.findByText("nomic-embed-text")).toBeInTheDocument();
    expect(screen.getAllByText("llama3.1").length).toBeGreaterThan(0);
    expect(screen.getByText(/prompts système, clés d'API/)).toBeInTheDocument();
  });

  it("politiques en lecture seule ; aucun secret ni prompt affiché", async () => {
    renderApp("/settings?tab=security", routes());
    expect(await screen.findByText("injection_block")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("sk-FAKE-1234");
    expect(document.body.textContent).not.toContain("sk-SECRET-DEMO-VALUE");
    expect(document.body.textContent).not.toContain("Tu es un agent");
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /enregistrer|modifier|appliquer/i })).not.toBeInTheDocument();
  });

  it("préférences : seul le thème est modifiable, et mémorisé localement", async () => {
    const user = userEvent.setup();
    renderApp("/settings?tab=preferences", routes());
    await user.click(await screen.findByRole("button", { name: "Sombre" }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(window.localStorage.getItem("agentshield.theme")).toBe("dark");
    document.documentElement.removeAttribute("data-theme");
  });

  it("redact masque les clés sensibles à toute profondeur", () => {
    expect(redact({ a: { api_key: "x", list: [{ token: "y" }] } })).toEqual({ a: { api_key: "••••", list: [{ token: "••••" }] } });
  });
});
