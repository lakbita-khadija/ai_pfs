import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderApp, type Routes } from "../test/utils";

const BASE = "/api/workspace/conversations";
const DOC = { id: "d1", name: "rapport.pdf", mimeType: "application/pdf", sizeBytes: 1258291, characters: 1200, truncated: false, sensitive: true, createdAt: "2026-12-09T10:00:00Z", expiresAt: "2026-12-09T11:00:00Z" };
const routes = (extra: Routes = {}): Routes => ({
  "GET /api/system/services": { body: { services: [] } },
  [`GET ${BASE}`]: { body: [{ id: "c1", title: "Docs", createdAt: new Date().toISOString() }] },
  [`GET ${BASE}/c1/runs`]: { body: [] },
  [`GET ${BASE}/c1/documents`]: { body: [] },
  ...extra,
});
const pdf = () => new File(["%PDF-1.4 contenu"], "rapport.pdf", { type: "application/pdf" });

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Import de documents dans le chat", () => {
  it("la liste de demandes suggérées n'apparaît plus dans le Workspace", async () => {
    renderApp("/workspace", routes());
    expect(await screen.findByText("Comment puis-je vous aider ?")).toBeInTheDocument();
    expect(screen.queryByLabelText("Suggestions de demandes")).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /actions en attente d'approbation/ })).not.toBeInTheDocument();
  });

  it("trombone : importe un PDF, affiche nom, type et taille, puis permet de le retirer", async () => {
    const user = userEvent.setup();
    let removed = false;
    const { api } = renderApp("/workspace", routes({
      [`POST ${BASE}/c1/documents`]: { status: 201, body: DOC },
      [`DELETE ${BASE}/c1/documents/d1`]: () => { removed = true; return { status: 204 }; },
    }));
    const attach = await screen.findByRole("button", { name: "Joindre un document" });
    await waitFor(() => expect(attach).toBeEnabled());
    await user.upload(screen.getByTestId("document-input"), pdf());
    const list = await screen.findByRole("list", { name: "Documents joints" });
    expect(await within(list).findByText("rapport.pdf")).toBeInTheDocument();
    expect(within(list).getByText("PDF · 1,2 Mo")).toBeInTheDocument();
    expect(within(list).getByText("Données sensibles détectées")).toBeInTheDocument();
    const call = api.calls.find((c) => c.method === "POST" && c.url.endsWith("/documents"));
    expect(call?.body).toBeInstanceOf(FormData);
    expect((call?.body as FormData).get("file")).toBeInstanceOf(File);
    expect(screen.getByRole("textbox", { name: "Message" })).toHaveAttribute("placeholder", "Posez une question sur vos documents…");
    await user.click(within(list).getByRole("button", { name: "Retirer rapport.pdf" }));
    await waitFor(() => expect(removed).toBe(true));
    expect(screen.queryByRole("list", { name: "Documents joints" })).not.toBeInTheDocument();
  });

  it("refuse localement un format non pris en charge, sans appel au serveur", async () => {
    const user = userEvent.setup({ applyAccept: false });
    const { api } = renderApp("/workspace", routes());
    await waitFor(() => expect(screen.getByRole("button", { name: "Joindre un document" })).toBeEnabled());
    await user.upload(screen.getByTestId("document-input"), new File(["MZ"], "outil.exe", { type: "application/octet-stream" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("format non pris en charge");
    expect(api.calls.some((c) => c.method === "POST" && c.url.endsWith("/documents"))).toBe(false);
  });

  it("affiche le message clair du serveur quand un document est refusé (macro, fichier malformé, taille)", async () => {
    const user = userEvent.setup();
    renderApp("/workspace", routes({ [`POST ${BASE}/c1/documents`]: { status: 422, body: { status: 422, code: "UNPROCESSABLE_ENTITY", message: "Les documents contenant des macros ne sont pas acceptés." } } }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Joindre un document" })).toBeEnabled());
    await user.upload(screen.getByTestId("document-input"), new File(["PK"], "macro.docx"));
    expect(await screen.findByRole("alert")).toHaveTextContent("« macro.docx » : Les documents contenant des macros ne sont pas acceptés.");
  });

  it("indique le traitement en cours et bloque l'envoi jusqu'à la fin de l'import", async () => {
    const user = userEvent.setup();
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => { release = r; });
    renderApp("/workspace", routes());
    const routed = vi.mocked(globalThis.fetch).getMockImplementation()!;
    vi.mocked(globalThis.fetch).mockImplementation(async (input, init) => {
      if (String(input).endsWith("/documents") && init?.method === "POST") {
        await gate;
        return new Response(JSON.stringify(DOC), { status: 201, headers: { "Content-Type": "application/json" } });
      }
      return routed(input, init);
    });
    await waitFor(() => expect(screen.getByRole("button", { name: "Joindre un document" })).toBeEnabled());
    await user.upload(screen.getByTestId("document-input"), pdf());
    expect(await screen.findByText("Analyse du document…")).toBeInTheDocument();
    await user.type(screen.getByRole("textbox", { name: "Message" }), "Résume ce document.");
    expect(screen.getByRole("button", { name: "Envoyer le message" })).toBeDisabled();
    release();
    await waitFor(() => expect(screen.getByRole("button", { name: "Envoyer le message" })).toBeEnabled());
  });

  it("une question sur le document importé est envoyée normalement ; le tour affiche le document utilisé", async () => {
    const user = userEvent.setup();
    const run = { id: "r9", status: "COMPLETED", message: "Résume ce document.", result: { correlationId: "c", finalDecision: "ALLOW", totalMs: 5, halted: "", response: "Le rapport présente le budget.", events: [], tools: [{ tool: "read_file", status: "executed", executed: true, simulated: false }], documents: [{ name: "rapport.pdf" }] } };
    const { api } = renderApp("/workspace", routes({ [`GET ${BASE}/c1/documents`]: { body: [DOC] }, [`POST ${BASE}/c1/runs`]: { body: run } }));
    await screen.findByText("rapport.pdf");
    await user.type(screen.getByRole("textbox", { name: "Message" }), "Résume ce document.{Enter}");
    expect(await screen.findByText("Le rapport présente le budget.")).toBeInTheDocument();
    const post = api.calls.find((c) => c.method === "POST" && c.url.endsWith("/runs"));
    expect(post?.body).toMatchObject({ message: "Résume ce document." }); // le document n'est jamais concaténé au message
    expect(screen.getByText("1 action effectuée")).toBeInTheDocument();
  });
});
