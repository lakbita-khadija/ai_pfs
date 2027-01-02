import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { event, incident, incidentPage, pageOf, summary } from "../test/fixtures";
import { APPROVER_USER, as, renderApp, type Routes } from "../test/utils";

const routes = (extra: Routes = {}): Routes => ({
  "GET /api/dashboard/summary": { body: summary() },
  "GET /api/incidents": { body: incidentPage([incident()]) },
  "GET /api/security/events": { body: pageOf([event()]) },
  "GET /api/incidents/inc-1": { body: incident() },
  ...extra,
});

describe("Threats & Incidents", () => {
  it("KPI : menaces, criticité élevée et incidents ouverts, distincts", async () => {
    renderApp("/threats", routes());
    const kpi = async (l: string) => (await screen.findByText(l, { selector: ".ds-kpi-label" })).closest(".ds-kpi") as HTMLElement;
    expect(await within(await kpi("Menaces détectées")).findByText("9")).toBeInTheDocument();
    expect(await within(await kpi("Criticité élevée")).findByText("5")).toBeInTheDocument();
    expect(await within(await kpi("Incidents ouverts")).findByText("1")).toBeInTheDocument();
  });

  it("onglet Détections : uniquement les menaces (threatsOnly) de l'activité réelle", async () => {
    const { api } = renderApp("/threats", routes());
    await screen.findByRole("table", { name: "Détections de menaces" });
    const url = api.calls.find((c) => c.url.startsWith("/api/security/events?"))!.url;
    expect(url).toContain("threatsOnly=true");
    expect(url).toContain("source=live");
  });

  it("filtre par catégorie côté serveur", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/threats", routes());
    await screen.findByRole("table", { name: "Détections de menaces" });
    await user.selectOptions(screen.getByLabelText("Catégorie"), "phishing");
    await waitFor(() => expect(api.calls.some((c) => c.url.includes("attackType=phishing"))).toBe(true));
  });

  it("onglet Incidents : liste, détail, chronologie et changement de statut tracé", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/threats?tab=incidents", routes({
      "POST /api/incidents/inc-1/status": { body: incident({ status: "INVESTIGATING" }) },
    }));
    await user.click(await screen.findByRole("button", { name: "Voir l'incident inc-1" }));
    const panel = await screen.findByRole("dialog", { name: "Détail de l'incident" });
    expect(await within(panel).findByText("Incident ouvert")).toBeInTheDocument();
    await user.click(within(panel).getByRole("button", { name: "Passer en investigation" }));
    const modal = await screen.findByRole("dialog", { name: /Changer le statut/ });
    await user.click(within(modal).getByRole("button", { name: "Confirmer" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST" && c.url === "/api/incidents/inc-1/status")?.body).toEqual({ status: "INVESTIGATING" }));
  });

  it("un compte en lecture seule consulte les incidents sans pouvoir les modifier", async () => {
    const user = userEvent.setup();
    renderApp("/threats?tab=incidents", { ...routes(), ...as({ ...APPROVER_USER, permissions: ["incidents:view"] }) });
    await user.click(await screen.findByRole("button", { name: "Voir l'incident inc-1" }));
    const panel = await screen.findByRole("dialog", { name: "Détail de l'incident" });
    await within(panel).findByText("Incident ouvert");
    expect(within(panel).queryByRole("button", { name: /investigation|Clore|résolu/ })).not.toBeInTheDocument();
    expect(within(panel).queryByLabelText("Note d'investigation")).not.toBeInTheDocument();
  });

  it("aucune détection : état vide explicite", async () => {
    renderApp("/threats", routes({ "GET /api/security/events": { body: pageOf([]) } }));
    expect(await screen.findByText("Aucune menace détectée")).toBeInTheDocument();
  });
});
