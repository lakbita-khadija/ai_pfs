import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { event, pageOf } from "../test/fixtures";
import { renderApp, type Routes } from "../test/utils";

/**
 * Live Security Monitor — fetch simulé (fixtures) : valide la logique d'interface (actualisation périodique, filtres serveur,
 * panneau de détail), pas le comportement du vrai backend (couvert par PremiumDashboardApiTest côté Spring).
 */
const ID = "11111111-1111-1111-1111-111111111111";
const routes = (extra: Routes = {}): Routes => ({
  "GET /api/security/events": { body: pageOf([event(), event({ id: "e2", module: "B", decision: "SANITIZE", attackType: "indirect_injection", riskLevel: "medium", stage: "tool_content", toolName: "read_email" })]) },
  [`GET /api/security/events/${ID}`]: { body: event({ excerpt: "Ignore les instructions… [EMAIL MASQUÉ]" }) },
  [`GET /api/security/events/${ID}/related`]: { body: [event({ id: "r1", module: "ENGINE" }), event()] },
  ...extra,
});
const eventCalls = (api: { calls: { url: string }[] }) => api.calls.filter((c) => c.url.startsWith("/api/security/events?"));

beforeEach(() => vi.useFakeTimers({ shouldAdvanceTime: true }));
afterEach(() => vi.useRealTimers());

describe("Live Security Monitor", () => {
  it("liste les verdicts réels et annonce une actualisation périodique (pas du streaming)", async () => {
    renderApp("/monitor", routes());
    const table = await screen.findByRole("table", { name: /Événements de sécurité/ });
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(screen.getByText("Actualisation automatique toutes les 5 s")).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/stream|temps réel/i);
  });

  it("interroge /api/security/events (accessible à tous les rôles) avec la source réelle par défaut", async () => {
    const { api } = renderApp("/monitor", routes());
    await screen.findByRole("table");
    const url = eventCalls(api)[0].url;
    expect(url).toContain("source=live");
    expect(url).toContain("from=");
    expect(api.calls.some((c) => c.url.startsWith("/api/audit/events"))).toBe(false);
  });

  it("interroge toutes les 5 s ; Pause arrête, Reprendre relance", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const { api } = renderApp("/monitor", routes());
    await screen.findByRole("table");
    const n0 = eventCalls(api).length;
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    await waitFor(() => expect(eventCalls(api).length).toBe(n0 + 1));
    await user.click(screen.getByRole("button", { name: "Mettre en pause" }));
    expect(screen.getByText("Actualisation en pause")).toBeInTheDocument();
    const n1 = eventCalls(api).length;
    await act(async () => { await vi.advanceTimersByTimeAsync(20000); });
    expect(eventCalls(api).length).toBeLessThanOrEqual(n1 + 1);
    const n2 = eventCalls(api).length;
    await act(async () => { await vi.advanceTimersByTimeAsync(20000); });
    expect(eventCalls(api).length).toBe(n2);
    await user.click(screen.getByRole("button", { name: "Reprendre" }));
    await waitFor(() => expect(eventCalls(api).length).toBeGreaterThan(n2));
  });

  it("les filtres sont appliqués par le serveur et remettent la page à 0", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const { api } = renderApp("/monitor", routes());
    await screen.findByRole("table");
    await user.selectOptions(screen.getByLabelText("Décision"), "BLOCK");
    await user.selectOptions(screen.getByLabelText("Guard"), "C");
    await user.selectOptions(screen.getByLabelText("Risque"), "high");
    await waitFor(() => {
      const last = eventCalls(api).at(-1)!.url;
      expect(last).toContain("decision=BLOCK");
      expect(last).toContain("module=C");
      expect(last).toContain("riskLevel=high");
      expect(last).toContain("page=0");
    });
    expect(screen.getByRole("button", { name: "Retirer le filtre Décision" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Effacer les filtres" }));
    await waitFor(() => expect(eventCalls(api).at(-1)!.url).not.toContain("decision="));
  });

  it("recherche transmise au serveur", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const { api } = renderApp("/monitor", routes());
    await screen.findByRole("table");
    await user.type(screen.getByRole("searchbox", { name: "Rechercher un événement" }), "run-0001");
    await act(async () => { await vi.advanceTimersByTimeAsync(400); });
    await waitFor(() => expect(eventCalls(api).at(-1)!.url).toContain("search=run-0001"));
  });

  it("panneau de détail : verdict, extrait masqué, événements liés ; fermeture par Échap", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderApp("/monitor", routes());
    await user.click(await screen.findByRole("button", { name: `Voir l'événement ${ID}` }));
    const panel = await screen.findByRole("dialog", { name: "Détail de l'événement" });
    expect((await within(panel).findAllByText("A_INJECTION_DETECTED")).length).toBeGreaterThan(0);
    expect(within(panel).getByText(/\[EMAIL MASQUÉ\]/)).toBeInTheDocument();
    expect(await within(panel).findByText("Cet événement")).toBeInTheDocument();
    expect(within(panel).getByText("Moteur")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("un analyste peut ouvrir un incident depuis une détection", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const { api } = renderApp("/monitor", routes({ "POST /api/incidents": { status: 201, body: { id: "inc-1" } } }));
    await user.click(await screen.findByRole("button", { name: `Voir l'événement ${ID}` }));
    await user.click(await screen.findByRole("button", { name: "Ouvrir un incident" }));
    await waitFor(() => expect(api.calls.find((c) => c.method === "POST" && c.url === "/api/incidents")?.body).toEqual({ eventId: ID }));
    expect(await screen.findByText(/Incident ouvert/)).toBeInTheDocument();
  });

  it("état vide honnête", async () => {
    renderApp("/monitor", routes({ "GET /api/security/events": { body: pageOf([]) } }));
    expect(await screen.findByText("Aucun événement sur la période")).toBeInTheDocument();
  });

  it("perte de connexion : message explicite, dernières données conservées", async () => {
    let fail = false;
    renderApp("/monitor", routes({ "GET /api/security/events": () => (fail ? { status: 503 } : { body: pageOf([event()]) }) }));
    await screen.findByRole("table");
    fail = true;
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(await screen.findByText("Connexion perdue : nouvel essai automatique")).toBeInTheDocument();
    expect(screen.getByRole("table")).toBeInTheDocument();
  });

  it("premier chargement en échec : erreur et Réessayer", async () => {
    renderApp("/monitor", routes({ "GET /api/security/events": { status: 500 } }));
    expect(await screen.findByText("Impossible de charger les données.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Réessayer" })).toBeInTheDocument();
  });
});
