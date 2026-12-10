import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Approval, ApprovalPage } from "../types";
import { renderApp, type Routes } from "../test/utils";

const APPROVER = { body: { username: "valideur", role: "APPROVER", email: "valideur@exemple.test" } };
const HASH = "a".repeat(64);
const approval = (over: Partial<Approval> = {}): Approval => ({
  id: "ap-1", status: "PENDING", toolName: "delete_file", riskLevel: "high", reason: "Suppression d'un fichier utilisateur",
  parametersHash: HASH, parameters: { path: "/documents/rapport_final.docx" }, simulationId: "sim-1",
  createdAt: "2026-12-01T10:00:00Z", expiresAt: "2026-12-01T10:30:00Z", decidedAt: null, decidedBy: null, ...over,
});
const page = (items: Approval[]): ApprovalPage => ({ items, page: 0, size: 20, total: items.length });
const routes = (items: Approval[], extra: Routes = {}): Routes => ({
  "GET /api/auth/me": APPROVER,
  "GET /api/approvals": { body: page(items) },
  "GET /api/approvals/ap-1": { body: items[0] ?? approval() },
  ...extra,
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Approval Center", () => {
  it("liste les demandes en attente avec les colonnes demandées", async () => {
    const { api } = renderApp("/approvals", routes([approval()]));
    const table = await screen.findByRole("table", { name: "Demandes de validation" });
    for (const col of ["Approval ID", "Agent", "Tool", "Requested Action", "Risk Level", "Requested At", "Status"]) {
      expect(within(table).getByRole("columnheader", { name: col })).toBeInTheDocument();
    }
    expect(within(table).getByText("delete_file")).toBeInTheDocument();
    expect(within(table).getByText("Élevée")).toBeInTheDocument();
    expect(within(table).getByText("En attente")).toBeInTheDocument();
    expect(within(table).getAllByText("Laboratoire").length).toBeGreaterThan(0); // pas de demandeur : simulation du laboratoire
    expect(api.calls.find((c) => c.url.startsWith("/api/approvals?"))?.url).toContain("status=PENDING");
  });

  it("filtre par statut côté serveur", async () => {
    const { api } = renderApp("/approvals", routes([approval()]));
    await screen.findByRole("table");
    await userEvent.selectOptions(screen.getByLabelText("Statut"), "APPROVED");
    await vi.waitFor(() => expect(api.calls.some((c) => c.url.includes("status=APPROVED") && c.url.includes("page=0"))).toBe(true));
  });

  it("gère l'état vide et l'état d'erreur avec nouvelle tentative", async () => {
    renderApp("/approvals", routes([]));
    expect(await screen.findByText("Aucune demande de validation pour ce statut.")).toBeInTheDocument();
    cleanup();
    renderApp("/approvals", routes([], { "GET /api/approvals": { status: 500 } }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Impossible de charger les données.");
    expect(screen.getByRole("button", { name: "Réessayer" })).toBeInTheDocument();
  });

  it("un rôle sans droit (403) voit un message d'accès, pas un tableau", async () => {
    renderApp("/approvals", routes([], { "GET /api/approvals": { status: 403 } }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Accès réservé aux approbateurs");
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("affiche le détail : paramètres masqués en texte échappé, justification, empreinte", async () => {
    const hostile = approval({ parameters: { note: "<img src=x onerror=alert(1)>", api_key: "[MASQUE]" }, reason: "<b>gras</b>" });
    const { container } = renderApp("/approvals", routes([hostile]));
    await userEvent.click(await screen.findByRole("button", { name: "Voir la demande ap-1" }));
    const panel = await screen.findByRole("complementary", { name: "Détail de la demande" });
    expect(within(panel).getByText(/\[MASQUE\]/)).toBeInTheDocument();
    expect(within(panel).getByText(/<img src=x onerror=alert\(1\)>/)).toBeInTheDocument(); // texte, pas du HTML
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect(within(panel).getByText(HASH)).toBeInTheDocument();
    expect(within(panel).getByText("Non fournie par l'API")).toBeInTheDocument();
  });

  it("approuve après confirmation explicite, avec l'empreinte lue dans la demande", async () => {
    const { api } = renderApp("/approvals", routes([approval()], { "POST /api/approvals/ap-1/approve": { body: approval({ status: "APPROVED", decidedBy: "valideur" }) } }));
    await userEvent.click(await screen.findByRole("button", { name: "Voir la demande ap-1" }));
    await userEvent.click(await screen.findByRole("button", { name: "Approve" }));

    const dialog = screen.getByRole("alertdialog", { name: "Confirmation de la décision" });
    expect(dialog).toHaveTextContent("sera exécuté avec ces paramètres exacts");
    expect(api.calls.some((c) => c.method === "POST")).toBe(false); // rien n'est envoyé avant la confirmation

    await userEvent.type(within(dialog).getByLabelText("Commentaire (facultatif)"), "vérifié");
    await userEvent.click(within(dialog).getByRole("button", { name: "Confirmer l'approbation" }));

    expect(await screen.findByText("Demande ap-1 approuvée.")).toBeInTheDocument();
    const post = api.calls.find((c) => c.method === "POST");
    expect(post?.url).toBe("/api/approvals/ap-1/approve");
    expect(post?.body).toEqual({ parametersHash: HASH, comment: "vérifié" });
    expect(api.calls.filter((c) => c.method === "GET" && c.url.startsWith("/api/approvals?")).length).toBeGreaterThanOrEqual(2); // liste rechargée
  });

  it("refuse (Reject) sans jamais appeler approve", async () => {
    const { api } = renderApp("/approvals", routes([approval()], { "POST /api/approvals/ap-1/reject": { body: approval({ status: "REJECTED" }) } }));
    await userEvent.click(await screen.findByRole("button", { name: "Voir la demande ap-1" }));
    await userEvent.click(await screen.findByRole("button", { name: "Reject" }));
    expect(screen.getByRole("alertdialog")).toHaveTextContent("ne sera pas exécuté");
    await userEvent.click(screen.getByRole("button", { name: "Confirmer le refus" }));

    expect(await screen.findByText("Demande ap-1 rejetée.")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.method === "POST").map((c) => c.url)).toEqual(["/api/approvals/ap-1/reject"]);
  });

  it("annuler la confirmation n'envoie rien", async () => {
    const { api } = renderApp("/approvals", routes([approval()]));
    await userEvent.click(await screen.findByRole("button", { name: "Voir la demande ap-1" }));
    await userEvent.click(await screen.findByRole("button", { name: "Approve" }));
    await userEvent.click(screen.getByRole("button", { name: "Annuler" }));
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it.each([
    [409, /déjà été traitée, a expiré ou ses paramètres ont changé/],
    [403, /Droits insuffisants/],
    [502, /Service IA indisponible/],
    [500, /n'a pas pu être enregistrée/],
  ])("erreur %i : message clair, sans détail interne, la demande reste affichée", async (status, message) => {
    renderApp("/approvals", routes([approval()], { "POST /api/approvals/ap-1/approve": { status, body: { status, code: "X", message: "trace interne secrète" } } }));
    await userEvent.click(await screen.findByRole("button", { name: "Voir la demande ap-1" }));
    await userEvent.click(await screen.findByRole("button", { name: "Approve" }));
    await userEvent.click(screen.getByRole("button", { name: "Confirmer l'approbation" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(message);
    expect(alert).not.toHaveTextContent("trace interne secrète");
    expect(screen.getByRole("complementary", { name: "Détail de la demande" })).toBeInTheDocument();
  });

  it("une demande déjà décidée n'offre ni Approve ni Reject et montre l'auteur", async () => {
    const decided = approval({ status: "APPROVED", decidedBy: "valideur", decidedAt: "2026-12-01T10:05:00Z" });
    renderApp("/approvals", routes([decided]));
    await userEvent.click(await screen.findByRole("button", { name: "Voir la demande ap-1" }));
    const panel = await screen.findByRole("complementary", { name: "Détail de la demande" });
    expect(within(panel).queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: "Reject" })).not.toBeInTheDocument();
    expect(within(panel).getByText(/valideur/)).toBeInTheDocument();
  });
});
