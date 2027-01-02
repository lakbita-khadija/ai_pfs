import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { integrations, services, summary } from "../test/fixtures";
import { renderApp, type Routes } from "../test/utils";
import { invalidate } from "../lib/dataVersion";

const routes = (s = summary(), extra: Routes = {}): Routes => ({
  "GET /api/dashboard/summary": { body: s },
  "GET /api/system/services": { body: services() },
  "GET /api/system/integrations": { body: integrations() },
  ...extra,
});
const kpi = async (label: string) => (await screen.findByText(label, { selector: ".ds-kpi-label, .ds-kpi-label a" })).closest(".ds-kpi") as HTMLElement;

describe("Vue d'ensemble", () => {
  it("affiche les six KPI réels renvoyés par le serveur", async () => {
    renderApp("/", routes());
    expect(within(await kpi("Requêtes analysées")).getByText("42")).toBeInTheDocument();
    expect(within(await kpi("Menaces bloquées")).getByText("6")).toBeInTheDocument();
    expect(within(await kpi("Contenus nettoyés")).getByText("3")).toBeInTheDocument();
    expect(within(await kpi("Approbations en attente")).getByText("2")).toBeInTheDocument();
    expect(within(await kpi("Requêtes autorisées")).getByText("31")).toBeInTheDocument();
    expect(within(await kpi("E-mails suspects")).getByText("4")).toBeInTheDocument();
  });

  it("d'autres données donnent d'autres chiffres (aucune valeur codée en dur)", async () => {
    renderApp("/", routes(summary({}, { analyzedRequests: 7 })));
    const card = await kpi("Requêtes analysées");
    expect(within(card).getByText("7")).toBeInTheDocument();
    expect(within(card).queryByText("42")).not.toBeInTheDocument();
  });

  it("compare les volumes, y compris les zéros, sans pourcentage", async () => {
    const { container } = renderApp("/", routes());
    expect(within(await kpi("Requêtes analysées")).getByText("24 h précédentes · 21")).toBeInTheDocument();
    expect(within(await kpi("Contenus nettoyés")).getByText("24 h précédentes · 0")).toBeInTheDocument();
    expect(container.querySelector(".ds-legend-table")).toBeInTheDocument();
    expect(container.querySelector(".ds-legend-table em")).toBeNull();
    expect(container.querySelector(".ds-grid.kpis")).not.toHaveTextContent(/%|Variation non calculable/);
  });

  it("omet les comparaisons si la période précédente manque", async () => {
    const s = summary();
    renderApp("/", routes({ ...s, previous: { available: false, from: s.previous.from, to: s.previous.to } }));
    expect(await kpi("Requêtes analysées")).not.toHaveTextContent(/précédente|Variation|%/);
  });

  it("le sélecteur de période interroge le serveur avec la période et le fuseau", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/", routes());
    await kpi("Requêtes analysées");
    await user.click(screen.getByRole("button", { name: "30 jours" }));
    await waitFor(() => expect(api.calls.some((c) => c.url.includes("/api/dashboard/summary?range=30d") && c.url.includes("tz="))).toBe(true));
    expect(api.calls.every((c) => !c.url.includes("includeSimulations=true"))).toBe(true);
  });

  it("une période personnalisée incohérente est refusée côté interface", async () => {
    const user = userEvent.setup();
    renderApp("/", routes());
    await kpi("Requêtes analysées");
    await user.click(screen.getByRole("button", { name: "Personnalisée" }));
    const from = screen.getByLabelText("Du");
    await user.clear(from);
    await user.type(from, "2099-12-20T10:00");
    await user.click(screen.getByRole("button", { name: "Appliquer" }));
    expect(await screen.findByText("La date de début doit précéder la date de fin.")).toBeInTheDocument();
  });

  it("état vide honnête quand aucune requête n'a été analysée", async () => {
    renderApp("/", routes(summary({ recent: [], timeline: [], decisions: {}, byGuard: {}, byCategory: {} }, { analyzedRequests: 0, threats: 0, blocked: 0, sanitized: 0, allowed: 0, suspiciousEmails: 0 })));
    expect(await screen.findByText("Aucune requête analysée sur cette période")).toBeInTheDocument();
    expect(screen.getByText("Aucune menace détectée sur la période")).toBeInTheDocument();
  });

  it("erreur serveur : message sans détail interne et bouton Réessayer", async () => {
    renderApp("/", routes(summary(), { "GET /api/dashboard/summary": { status: 500 } }));
    const alert = (await screen.findAllByRole("alert"))[0];
    expect(alert).toHaveTextContent("Impossible de charger les données.");
    expect(within(alert).getByRole("button", { name: "Réessayer" })).toBeInTheDocument();
  });

  it("graphiques : décisions, Guards et catégories reflètent les données reçues", async () => {
    renderApp("/", routes());
    expect(await screen.findByRole("img", { name: /Décisions finales : Autorisé 31, Nettoyé 3, À confirmer 2, Bloqué 6/ })).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /Guard A : Autorisé 38, Nettoyé 0, À confirmer 0, Bloqué 4/ })).toBeInTheDocument();
    const categories = (screen.getByRole("heading", { name: "Catégories de menaces" })).closest("section") as HTMLElement;
    expect(within(categories).getByText("Injection directe")).toBeInTheDocument();
    expect(within(categories).getAllByText("Phishing").length).toBeGreaterThan(0);
  });

  it("état réel des Guards et des intégrations (aucun statut supposé)", async () => {
    renderApp("/", routes());
    const guards = (await screen.findByRole("heading", { name: "État des Guards" })).closest("section") as HTMLElement;
    expect(await within(guards).findByText("Dégradé")).toBeInTheDocument();
    const google = (screen.getByRole("heading", { name: "Intégrations Google" })).closest("section") as HTMLElement;
    expect(await within(google).findByText("Connecté")).toBeInTheDocument();
    expect(within(google).getByText("Non vérifié")).toBeInTheDocument();
    expect(within(google).getByText("Non configuré")).toBeInTheDocument();
  });

  it("se recharge quand une autre vue signale un changement (synchronisation des compteurs)", async () => {
    const { api } = renderApp("/", routes());
    await kpi("Requêtes analysées");
    const before = api.calls.filter((c) => c.url.startsWith("/api/dashboard/summary")).length;
    invalidate("approvals");
    await waitFor(() => expect(api.calls.filter((c) => c.url.startsWith("/api/dashboard/summary")).length).toBeGreaterThan(before));
  });
});
