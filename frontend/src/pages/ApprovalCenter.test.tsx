import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { approval, approvalStats, pageOf } from "../test/fixtures";
import { ADMIN_USER, APPROVER_USER, as, renderApp, type Routes } from "../test/utils";
import type { Approval } from "../types";

const HASH = "a".repeat(64);
const routes = (items: Approval[] = [approval()], extra: Routes = {}): Routes => ({
  ...as(APPROVER_USER),
  "GET /api/approvals": { body: pageOf(items) },
  "GET /api/approvals/stats": { body: approvalStats() },
  "GET /api/approvals/ap-1": { body: items[0] ?? approval() },
  "GET /api/approvals/ap-1/history": { body: [{ timestamp: "2026-12-13T09:00:00Z", action: "APPROVAL_REQUESTED", actor: "analyste", outcome: "SUCCESS" }] },
  ...extra,
});
const open = async () => {
  await userEvent.click(await screen.findByRole("button", { name: "Voir la demande ap-1" }));
  return screen.findByRole("dialog", { name: "Détail de la demande" });
};

describe("Approval Center", () => {
  it("KPI réels : en attente, approuvées, rejetées, expirées, exécutées, échecs", async () => {
    renderApp("/approvals", routes());
    const kpi = async (l: string) => (await screen.findByText(l, { selector: ".ds-kpi-label" })).closest(".ds-kpi") as HTMLElement;
    expect(await within(await kpi("En attente")).findByText("2")).toBeInTheDocument();
    expect(within(await kpi("Approuvées")).getByText("5")).toBeInTheDocument();
    expect(within(await kpi("Exécutées")).getByText("4")).toBeInTheDocument();
    expect(within(await kpi("Échecs d'exécution")).getByText("1")).toBeInTheDocument();
  });

  it("onglets et recherche filtrent côté serveur", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/approvals", routes());
    await screen.findByRole("table", { name: "Demandes de validation" });
    expect(api.calls.find((c) => c.url.startsWith("/api/approvals?"))?.url).toContain("status=PENDING");
    await user.click(screen.getByRole("tab", { name: /Approuvées/ }));
    await waitFor(() => expect(api.calls.some((c) => c.url.includes("status=APPROVED") && c.url.includes("page=0"))).toBe(true));
    await user.type(screen.getByRole("searchbox", { name: "Rechercher une demande" }), "rapport");
    await waitFor(() => expect(api.calls.some((c) => c.url.includes("search=rapport"))).toBe(true));
  });

  it("filtres par risque et par application : appliqués aux demandes réelles, et annoncés comme partiels au-delà de la limite", async () => {
    const user = userEvent.setup();
    const items = [approval(), approval({ id: "ap-2", riskLevel: "low", toolName: "create_calendar_event", parameters: { summary: "Revue" } })];
    renderApp("/approvals", routes(items, { "GET /api/approvals": { body: pageOf(items, 900) } }));
    await screen.findAllByRole("button", { name: "Voir la demande ap-2" });
    await user.selectOptions(screen.getByLabelText("Risque"), "high");
    await waitFor(() => expect(screen.queryByRole("button", { name: "Voir la demande ap-2" })).not.toBeInTheDocument());
    expect(screen.getAllByRole("button", { name: "Voir la demande ap-1" }).length).toBeGreaterThan(0);
    expect(await screen.findByText(/demandes les plus récentes sur 900/)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Application"), "Agenda");
    await waitFor(() => expect(screen.queryByRole("button", { name: "Voir la demande ap-1" })).not.toBeInTheDocument());
  });

  it("détail : action exacte, destinataire, contenu, conséquences, empreinte et historique", async () => {
    renderApp("/approvals", routes());
    const panel = await open();
    expect(await within(panel).findByText("client@exemple.test")).toBeInTheDocument();
    expect(within(panel).getByText(/Bonjour, voici le rapport/)).toBeInTheDocument();
    expect(within(panel).getByText(/Un envoi ne peut pas être annulé/)).toBeInTheDocument();
    expect(within(panel).getByText(HASH)).toBeInTheDocument();
    expect(await within(panel).findByText("Demande créée par l'agent")).toBeInTheDocument();
  });

  it("approuver envoie l'empreinte affichée ; le succès n'est annoncé qu'après confirmation de l'outil", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/approvals", routes([approval()], { "POST /api/approvals/ap-1/approve": { body: approval({ status: "APPROVED", executionStatus: "EXECUTED" }) } }));
    const panel = await open();
    await user.click(await within(panel).findByRole("button", { name: "Approuver" }));
    const modal = await screen.findByRole("alertdialog", { name: "Confirmer l'approbation" });
    await user.click(within(modal).getByRole("button", { name: "Confirmer l'approbation" }));
    await waitFor(() => expect(api.calls.find((c) => c.url === "/api/approvals/ap-1/approve")?.body).toEqual({ parametersHash: HASH }));
    expect(await screen.findByText(/l'outil a confirmé l'exécution/)).toBeInTheDocument();
  });

  it("approbation sans confirmation de l'outil : aucun message de succès", async () => {
    const user = userEvent.setup();
    renderApp("/approvals", routes([approval()], { "POST /api/approvals/ap-1/approve": { body: approval({ status: "APPROVED", executionStatus: "FAILED" }) } }));
    const panel = await open();
    await user.click(await within(panel).findByRole("button", { name: "Approuver" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Confirmer l'approbation" }));
    expect(await screen.findByText(/l'exécution a échoué : rien n'a été confirmé/)).toBeInTheDocument();
    expect(screen.queryByText(/l'outil a confirmé/)).not.toBeInTheDocument();
  });

  it("refuser n'appelle jamais approve", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/approvals", routes([approval()], { "POST /api/approvals/ap-1/reject": { body: approval({ status: "REJECTED" }) } }));
    const panel = await open();
    await user.click(await within(panel).findByRole("button", { name: "Refuser" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Confirmer le refus" }));
    await waitFor(() => expect(api.calls.some((c) => c.url === "/api/approvals/ap-1/reject")).toBe(true));
    expect(api.calls.some((c) => c.url.endsWith("/approve"))).toBe(false);
  });

  it("annuler la confirmation n'envoie rien", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/approvals", routes());
    const panel = await open();
    await user.click(await within(panel).findByRole("button", { name: "Approuver" }));
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Annuler" }));
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it.each([[409, "a déjà été traitée"], [403, "Droits insuffisants"], [502, "Service IA indisponible"], [500, "n'a pas pu être enregistrée"]])(
    "erreur %s : message clair sans détail interne", async (status, text) => {
      const user = userEvent.setup();
      renderApp("/approvals", routes([approval()], { "POST /api/approvals/ap-1/approve": { status, body: { message: "java.lang.IllegalStateException" } } }));
      const panel = await open();
      await user.click(await within(panel).findByRole("button", { name: "Approuver" }));
      await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Confirmer l'approbation" }));
      expect(await within(panel).findByText(new RegExp(text))).toBeInTheDocument();
      expect(document.body.textContent).not.toContain("java.lang");
    });

  it("une demande décidée n'offre plus de décision et montre l'auteur", async () => {
    renderApp("/approvals", routes([approval({ status: "APPROVED", decidedBy: "valideur", decidedAt: "2026-12-13T09:10:00Z", executionStatus: "EXECUTED" })]));
    const panel = await open();
    expect((await within(panel).findAllByText(/valideur le/)).length).toBeGreaterThan(0);
    expect(within(panel).queryByRole("button", { name: "Approuver" })).not.toBeInTheDocument();
  });

  it("états vide et erreur", async () => {
    renderApp("/approvals", routes([]));
    expect(await screen.findByText("Aucune demande en attente")).toBeInTheDocument();
    cleanup();
    renderApp("/approvals", routes([], { "GET /api/approvals": { status: 500 } }));
    expect(await screen.findByText("Impossible de charger les données.")).toBeInTheDocument();
  });

  it.each([["OWN_REQUEST", /En attente d'une approbation indépendante/, "Retirer ma demande"], ["EDITED_CONTENT", /Vous avez modifié le contenu/, "Refuser"],
    ["UNKNOWN_REQUESTER", /Le demandeur est inconnu/, "Refuser"]] as const)(
    "%s : aucun bouton Approuver, même pour un administrateur", async (approvalBlock, note, reject) => {
      renderApp("/approvals", { ...routes([approval({ approvalBlock, ownRequest: approvalBlock === "OWN_REQUEST" })]), ...as(ADMIN_USER) });
      const panel = await open();
      expect(await within(panel).findByText(note)).toBeInTheDocument();
      expect(within(panel).queryByRole("button", { name: "Approuver" })).not.toBeInTheDocument();
      expect(within(panel).getByRole("button", { name: reject })).toBeEnabled();
    });

  it("l'onglet En attente ne demande que les demandes à traiter par ce compte", async () => {
    const { api } = renderApp("/approvals", routes([approval()], { "GET /api/approvals/stats": { body: approvalStats({ decidable: 1 }) } }));
    expect(await screen.findByText("dont 1 à traiter par vous")).toBeInTheDocument();
    expect(api.calls.filter((c) => c.url.startsWith("/api/approvals?")).every((c) => c.url.includes("scope=decidable"))).toBe(true);
  });

  it("contexte pour l'approbateur : demandeur, demande initiale et alertes des Guards", async () => {
    renderApp("/approvals", routes([approval({ initialRequest: "Envoie le rapport au client",
      guardDecisions: [{ module: "D", stage: "tool_call", decision: "ALLOW", attackType: "data_leak", riskLevel: "low", reasonCode: "D_OK" }, { module: "C", stage: "tool_call", decision: "CONFIRM", attackType: "none", riskLevel: "high", reasonCode: "C_UNKNOWN_RECIPIENT" }] })]));
    const panel = await open();
    expect(await within(panel).findByText("Envoie le rapport au client")).toBeInTheDocument();
    const verdicts = within(panel).getByRole("list", { name: "Décisions des Guards" });
    const d = within(verdicts).getByText("Guard D").closest("li")!;
    expect(d).toHaveTextContent("Autorisé");
    expect(d).toHaveTextContent("Aucune fuite de données sensibles détectée.");
    expect(d).not.toHaveTextContent(/gravité|D_OK|· Fuite de données/); // jamais présenté comme une fuite si rien n'est détecté
    for (const g of ["Guard A", "Moteur de décision"]) expect(within(verdicts).getByText(g).closest("li")).toHaveTextContent("Non évalué"); // aucun verdict : jamais « validé »
    expect(within(verdicts).getByText("Guard B").closest("li")).toHaveTextContent("Non applicable");
    expect(within(verdicts).getByText("Guard C")).toBeInTheDocument();
    expect(within(verdicts).getAllByText("À confirmer").length).toBeGreaterThan(0);
    expect(within(verdicts).getByText("Appel d'outil · gravité élevée")).toBeInTheDocument();
    expect(within(verdicts).getByText("C_UNKNOWN_RECIPIENT")).toBeInTheDocument();
    expect(within(panel).getAllByText("analyste").length).toBeGreaterThan(0);
  });

  it("envoi depuis un brouillon : contrôles de l'envoi, origine expliquée, moteur jamais « autorisé » pour une action suspendue", async () => {
    const alert = (module: string, decision: string, reasonCode: string | null = null) => ({ module, stage: "tool_call", decision, attackType: "none", riskLevel: "medium", reasonCode });
    renderApp("/approvals", routes([approval({ initialRequest: "Résume le courriel de Marwa", fromDraft: true,
      guardDecisions: [alert("A", "ALLOW"), alert("C", "CONFIRM", "C_UNKNOWN_RECIPIENT"), alert("D", "ALLOW"), alert("ENGINE", "ALLOW")] })]));
    const panel = await open();
    expect(await within(panel).findByText("Demande qui a produit le brouillon")).toBeInTheDocument();
    expect(within(panel).getByText(/demandé par un clic sur « Envoyer »/)).toBeInTheDocument();
    const path = within(panel).getByRole("list", { name: "Décisions des Guards" });
    expect(within(path).getByText("Guard C").closest("li")).toHaveTextContent("Le destinataire ne figure pas parmi les contacts connus.");
    const engine = within(path).getByText("Moteur de décision").closest("li")!;
    expect(engine).toHaveTextContent("À confirmer");
    expect(engine).not.toHaveTextContent("L'action est autorisée");
  });

  it("analyste : voit ses demandes et leur statut, sans décision ni appel réservé aux approbateurs", async () => {
    const mine = approval({ ownRequest: true, approvalBlock: "NOT_AUTHORIZED" });
    const { api } = renderApp("/approvals", { "GET /api/workspace/approvals": { body: pageOf([mine, approval({ id: "ap-2", status: "REJECTED", decidedBy: "valideur" })]) },
      "GET /api/workspace/approvals/ap-1": { body: mine } });
    expect(await screen.findByRole("heading", { name: "Mes demandes d'approbation" })).toBeInTheDocument();
    expect(await screen.findByText("En attente d'une approbation indépendante")).toBeInTheDocument();
    expect(screen.getByText("valideur")).toBeInTheDocument();
    const panel = await open();
    expect(await within(panel).findByText(/un autre compte habilité doit décider/)).toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: /Approuver|Refuser|Retirer/ })).not.toBeInTheDocument();
    expect(api.calls.some((c) => c.url.startsWith("/api/approvals"))).toBe(false);
  });

  it("approbateur : file à traiter seule, sans « Mes demandes »", async () => {
    renderApp("/approvals", routes());
    await screen.findByRole("table", { name: "Demandes de validation" });
    expect(screen.queryByRole("tab", { name: "Mes demandes" })).not.toBeInTheDocument();
  });

  it("administrateur : bascule entre À traiter et Mes demandes", async () => {
    const user = userEvent.setup();
    renderApp("/approvals", routes([approval()], { ...as(ADMIN_USER), "GET /api/workspace/approvals": { body: pageOf([]) } }));
    await user.click(await screen.findByRole("tab", { name: "Mes demandes" }));
    expect(await screen.findByText("Aucune demande")).toBeInTheDocument();
  });

  it("l'administrateur peut aussi décider", async () => {
    renderApp("/approvals", { ...routes(), ...as(ADMIN_USER) });
    const panel = await open();
    expect(await within(panel).findByRole("button", { name: "Approuver" })).toBeInTheDocument();
  });
});
