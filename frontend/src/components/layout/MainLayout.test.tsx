import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { pageOf, summary } from "../../test/fixtures";
import { ADMIN_USER, APPROVER_USER, as, renderApp } from "../../test/utils";
import { NAV_GROUPS, NAV_ITEMS } from "./navigation";

const links = async () => within(await screen.findByRole("navigation", { name: "Navigation principale" })).getAllByRole("link").map((l) => l.getAttribute("href"));

describe("Navigation et rôles", () => {
  it("8 pages en 4 groupes, sans Attack Simulation Lab", () => {
    expect(NAV_ITEMS).toHaveLength(8);
    expect(NAV_GROUPS).toEqual(["ESPACE DE TRAVAIL", "OPÉRATIONS DE SÉCURITÉ", "ANALYSE ET TRAÇABILITÉ", "ADMINISTRATION"]);
    expect(NAV_ITEMS.map((i) => i.to)).not.toContain("/lab");
    expect(NAV_ITEMS.some((i) => /simulation|lab/i.test(i.label))).toBe(false);
  });

  it("analyste : journal d'audit visible, Approval Center limité à ses propres demandes", async () => {
    renderApp("/", { "GET /api/dashboard/summary": { body: summary() } });
    const hrefs = await links();
    expect(hrefs).toEqual(["/", "/workspace", "/monitor", "/threats", "/approvals", "/audit", "/analytics", "/settings"]);
  });

  it("approbateur : Approval Center visible avec le vrai nombre en attente, journal d'audit masqué", async () => {
    renderApp("/", { ...as(APPROVER_USER), "GET /api/dashboard/summary": { body: summary() }, "GET /api/approvals": { body: pageOf([], 3) } });
    const nav = await screen.findByRole("navigation", { name: "Navigation principale" });
    expect(await within(nav).findByRole("link", { name: "Approval Center (3 en attente)" })).toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: "Journal d'audit" })).not.toBeInTheDocument();
  });

  it("administrateur : toutes les pages", async () => {
    renderApp("/", { ...as(ADMIN_USER), "GET /api/dashboard/summary": { body: summary() }, "GET /api/approvals": { body: pageOf([], 0) } });
    expect(await links()).toHaveLength(8);
  });

  it("les permissions envoyées par le serveur priment sur le rôle", async () => {
    renderApp("/", { ...as({ ...ADMIN_USER, permissions: ["overview:view", "settings:view"] }), "GET /api/dashboard/summary": { body: summary() } });
    expect(await links()).toEqual(["/", "/settings"]);
  });

  it("une page non autorisée n'est pas rendue et n'appelle aucune API de données", async () => {
    const { api } = renderApp("/audit", { ...as(APPROVER_USER) });
    expect(await screen.findByText("Accès non autorisé pour votre rôle")).toBeInTheDocument();
    expect(api.calls.some((c) => c.url.startsWith("/api/audit"))).toBe(false);
  });

  it("/lab n'existe plus : page introuvable", async () => {
    renderApp("/lab", {});
    expect(await screen.findByText("Page introuvable")).toBeInTheDocument();
    expect(screen.queryByText(/Attack Simulation Lab/)).not.toBeInTheDocument();
  });

  it("la barre latérale est réductible sans perdre les libellés accessibles", async () => {
    const user = userEvent.setup();
    renderApp("/", { "GET /api/dashboard/summary": { body: summary() } });
    const toggle = await screen.findByRole("button", { name: "Réduire le menu" });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    await user.click(toggle);
    expect(screen.getByRole("button", { name: "Développer le menu" })).toHaveAttribute("aria-expanded", "false");
    expect(within(screen.getByRole("navigation", { name: "Navigation principale" })).getByRole("link", { name: "Live Security Monitor" })).toBeInTheDocument();
  });

  it("menu utilisateur : identité, rôle et déconnexion", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/", { "GET /api/dashboard/summary": { body: summary() }, "POST /api/auth/logout": { status: 204 } });
    await user.click(await screen.findByRole("button", { name: "Menu utilisateur analyste" }));
    const menu = screen.getByRole("menu", { name: "Compte" });
    expect(within(menu).getByText("analyste")).toBeInTheDocument();
    await user.click(within(menu).getByRole("menuitem", { name: /Déconnexion/ }));
    expect(api.calls.some((c) => c.method === "POST" && c.url === "/api/auth/logout")).toBe(true);
    expect(await screen.findByRole("button", { name: /^(se connecter|sign in)$/i })).toBeInTheDocument();
  });

  it("l'état des services n'est jamais « opérationnel » sans réponse du serveur", async () => {
    renderApp("/", { "GET /api/dashboard/summary": { body: summary() } });
    expect(await screen.findByRole("link", { name: "État de la plateforme : État des services inconnu" })).toBeInTheDocument();
  });
});
