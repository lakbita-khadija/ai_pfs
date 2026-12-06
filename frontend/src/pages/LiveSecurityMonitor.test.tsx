import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { ANALYST } from "../test/utils";

/**
 * Tests du Live Security Monitor — FIXTURES : `fetch` est simulé, aucun vrai backend n'est contacté.
 * Ils valident la logique d'interface (polling, déduplication, filtres…) sur des réponses qui reproduisent le contrat
 * de GET /api/audit/events ; ils ne prouvent pas le comportement du vrai backend.
 */
type Reply = { status?: number; body?: unknown } | Promise<{ status?: number; body?: unknown }>;
type Row = ReturnType<typeof mk>;

const mk = (n: number, ageSec: number, o: Partial<{ action: string; module: string; decision: string; result: string; actor: string }> = {}) => ({
  id: `e${n}`, timestamp: new Date(Date.now() - ageSec * 1000).toISOString(), actor: o.actor ?? "Non renseigne", action: o.action ?? "none",
  module: o.module ?? "A", decision: o.decision ?? "ALLOW", result: o.result ?? "low", reference: `ref-e${n}`,
});
const base = (): Row[] => [
  mk(1, 10), mk(2, 40, { module: "C", action: "tool_abuse", decision: "BLOCK", result: "high" }), mk(3, 90, { module: "B", action: "indirect_injection", decision: "SANITIZE", result: "medium" }),
  mk(4, 200, { action: "direct_injection", decision: "CONFIRM", result: "medium" }), mk(5, 700, { module: "D" }), mk(6, 2000, { action: "direct_injection", decision: "BLOCK", result: "high" }),
];
const page = (items: Row[], total = items.length) => ({ body: { items, page: 0, size: 100, total } });

interface Ctx { calls: { page: number }[]; inflight: { now: number; max: number }; overview: { value: Reply } }

function renderMonitor(handler: (call: number, page: number) => Reply | Promise<Reply>, path = "/monitor") {
  const ctx: Ctx = { calls: [], inflight: { now: 0, max: 0 }, overview: { value: { body: { totalRequests: null, attacksDetected: 0, blockedActions: 0, sanitizedActions: 0, pendingConfirmations: 2, asr: null, attacksOverTime: [], decisions: {}, byCategory: {}, bySeverity: {}, recent: [] } } } };
  const json = (r: { status?: number; body?: unknown }) => new Response(r.body === undefined ? null : JSON.stringify(r.body), { status: r.status ?? 200, headers: { "Content-Type": "application/json" } });
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = String(input);
    if (url.endsWith("/api/auth/me")) return json({ body: ANALYST });
    if (url.startsWith("/api/audit/events")) {
      const p = Number(new URL(url, "http://x").searchParams.get("page") ?? 0);
      ctx.calls.push({ page: p });
      ctx.inflight.now += 1; ctx.inflight.max = Math.max(ctx.inflight.max, ctx.inflight.now);
      try { return json(await handler(ctx.calls.length, p)); } finally { ctx.inflight.now -= 1; }
    }
    if (url.startsWith("/api/dashboard/overview")) return json(await ctx.overview.value);
    return new Response("not found", { status: 404 });
  });
  const utils = render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
  return { ctx, ...utils };
}

const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
const dataRows = () => within(screen.getByRole("table", { name: "Événements de sécurité" })).getAllByRole("row").slice(1);
const status = () => screen.getAllByRole("status", { name: /État de la connexion/ });
const refs = () => dataRows().map((r) => /ref-e\d+/.exec(r.textContent ?? "")?.[0]);

beforeEach(() => vi.useFakeTimers({ shouldAdvanceTime: true }));
afterEach(() => vi.useRealTimers());

describe("Live Security Monitor — affichage (fixtures)", () => {
  it("affiche l'en-tête, le polling réel, la connexion, la table triée et les KPI calculés", async () => {
    renderMonitor(() => page(base().reverse()));
    expect(await screen.findByRole("heading", { level: 1, name: "Live Security Monitor" })).toBeInTheDocument();
    expect(screen.getByText("Flux des décisions de sécurité en quasi temps réel")).toBeInTheDocument();
    expect(screen.getByText(/Polling contrôlé · 5 s/)).toBeInTheDocument();
    await screen.findByRole("status", { name: "État de la connexion : Connected" });
    expect(refs()).toEqual(["ref-e1", "ref-e2", "ref-e3", "ref-e4", "ref-e5", "ref-e6"]); // tri chronologique décroissant même si l'API répond à l'envers
    expect(screen.getByRole("article", { name: "Événements par minute" })).toHaveTextContent("0.8"); // 4 événements sur 5 min
    expect(screen.getByRole("article", { name: "Bloqués sur 15 minutes" })).toHaveTextContent("1");
    expect(screen.getByRole("article", { name: "Confirmations en attente" })).toHaveTextContent("2");
    expect(screen.getByRole("article", { name: "Confirmations en attente" })).toHaveTextContent(/CONFIRM refusés ne sont pas comptés \(1 sur 15 min\)/);
    expect(screen.getByRole("article", { name: "Latence moyenne des guards" })).toHaveTextContent(/—[\s\S]*Indisponible/);
  });

  it("n'affiche pas la colonne Agent tant que le backend ne renseigne pas l'acteur", async () => {
    renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    expect(screen.queryByRole("columnheader", { name: "Agent" })).not.toBeInTheDocument();
    expect(screen.getByPlaceholderText(/corrélation, ID/)).toBeInTheDocument();
  });

  it("affiche la colonne Agent et la recherche par agent quand l'acteur est fourni", async () => {
    renderMonitor(() => page([mk(1, 10, { actor: "Mail Assistant" })]));
    expect(await screen.findByRole("columnheader", { name: "Agent" })).toBeInTheDocument();
    expect(screen.getByText("Mail Assistant")).toBeInTheDocument();
    expect(screen.getByPlaceholderText(/agent/)).toBeInTheDocument();
  });

  it("montre un squelette pendant le premier chargement, puis un état vide honnête", async () => {
    let release: (r: { body: unknown }) => void = () => undefined;
    let requested = false;
    renderMonitor(() => new Promise((r) => { requested = true; release = r; }));
    const table = await screen.findByRole("table", { name: "Événements de sécurité" });
    await vi.waitFor(() => expect(requested).toBe(true)); // la requête est partie : on peut la libérer
    expect(table).toHaveAttribute("aria-busy", "true");
    expect(document.querySelectorAll(".mon-skel").length).toBeGreaterThan(0);
    await act(async () => release(page([])));
    expect(await screen.findByText("Aucun événement de sécurité enregistré.")).toBeInTheDocument();
  });

  it("signale un compteur d'approbations indisponible sans l'inventer", async () => {
    const { ctx } = renderMonitor(() => page(base()));
    ctx.overview.value = { status: 500 };
    await screen.findByRole("table", { name: "Événements de sécurité" });
    expect(await screen.findByText(/Indisponible : décompte non lu/)).toBeInTheDocument();
    expect(screen.getByRole("article", { name: "Confirmations en attente" })).toHaveTextContent("—");
  });

  it("la route /monitor affiche le moniteur de securite", async () => {
    renderMonitor(() => page(base()), "/monitor");
    expect(await screen.findByRole("heading", { level: 1, name: "Live Security Monitor" })).toBeInTheDocument();
  });
});

describe("filtres (fixtures)", () => {
  it("filtre réellement par décision, guard, catégorie, risque, période et recherche, puis réinitialise", async () => {
    const user = userEvent.setup();
    renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    await user.selectOptions(screen.getByRole("combobox", { name: "Décision" }), "BLOCK");
    expect(refs()).toEqual(["ref-e2", "ref-e6"]);
    expect(screen.getByText("2 / 6 événements chargés")).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Guard" }), "C");
    expect(refs()).toEqual(["ref-e2"]);
    await user.click(screen.getByRole("button", { name: /Réinitialiser/ }));
    expect(dataRows()).toHaveLength(6);
    await user.selectOptions(screen.getByRole("combobox", { name: "Catégorie" }), "direct_injection");
    expect(refs()).toEqual(["ref-e4", "ref-e6"]);
    await user.selectOptions(screen.getByRole("combobox", { name: "Niveau de risque" }), "high");
    expect(refs()).toEqual(["ref-e6"]);
    await user.click(screen.getByRole("button", { name: /Réinitialiser/ }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Période" }), "15m"); // e5 a 700 s (≈ 11,7 min), e6 a 2000 s
    expect(refs()).toEqual(["ref-e1", "ref-e2", "ref-e3", "ref-e4", "ref-e5"]);
    await user.click(screen.getByRole("button", { name: /Réinitialiser/ }));
    await user.type(screen.getByRole("searchbox", { name: "Rechercher" }), "REF-E3");
    expect(refs()).toEqual(["ref-e3"]);
  });

  it("conserve les filtres pendant les actualisations et affiche un vide filtré avec réinitialisation", async () => {
    const user = userEvent.setup();
    renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    await user.selectOptions(screen.getByRole("combobox", { name: "Décision" }), "BLOCK");
    await advance(5000); await advance(5000);
    expect(refs()).toEqual(["ref-e2", "ref-e6"]);
    await user.type(screen.getByRole("searchbox", { name: "Rechercher" }), "inexistant");
    expect(await screen.findByText("Aucun événement ne correspond aux filtres.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Réinitialiser les filtres" }));
    expect(dataRows()).toHaveLength(6);
  });
});

describe("sélection et inspecteur (fixtures)", () => {
  it("affiche uniquement les informations réelles, signale le reste comme non exposé et désactive les actions absentes", async () => {
    const user = userEvent.setup();
    renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    const panel = screen.getByRole("complementary", { name: "Détails de l'événement" });
    expect(within(panel).getByText("Aucun événement sélectionné")).toBeInTheDocument();
    await user.click(within(dataRows()[1]).getAllByRole("button")[0]);
    expect(dataRows()[1]).toHaveClass("is-selected");
    expect(within(panel).getByText("BLOCK")).toBeInTheDocument();
    expect(within(panel).getByText(/Guard C · Tool & Action Guard/)).toBeInTheDocument();
    expect(within(panel).getByText("tool_abuse")).toBeInTheDocument();
    expect(within(panel).getAllByText("ref-e2").length).toBeGreaterThan(0);
    expect(within(panel).getByText("Non renseigné")).toBeInTheDocument();
    expect(within(panel).getByText(/Non exposé par l'API d'audit/)).toBeInTheDocument();
    expect(within(panel).getByText(/Score de risque · Règle déclenchée · Justification de la décision/)).toBeInTheDocument();
    expect(panel.textContent).not.toMatch(/0[.,]\d\d\b.*score|rule_|Appel de delete_file/i); // aucune valeur inventée
    expect(within(panel).getByRole("button", { name: "Copy Correlation ID" })).toBeEnabled();
    expect(within(panel).getByRole("link", { name: /Ouvrir le journal d'audit/ })).toHaveAttribute("href", "/audit");
    expect(within(panel).getByRole("button", { name: /Ouvrir la trace d'exécution/ })).toBeDisabled();
    expect(within(panel).getByRole("button", { name: /Créer un incident/ })).toBeDisabled();
    await user.click(within(panel).getByRole("button", { name: "Fermer les détails" }));
    expect(within(panel).getByText("Aucun événement sélectionné")).toBeInTheDocument();
  });

  it("le panneau (tiroir sur écrans étroits) s'ouvre à la sélection et se ferme avec Échap", async () => {
    const user = userEvent.setup();
    renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    const panel = screen.getByRole("complementary", { name: "Détails de l'événement" });
    expect(panel).not.toHaveClass("is-open");
    await user.click(within(dataRows()[0]).getAllByRole("button")[0]);
    expect(panel).toHaveClass("is-open");
    expect(within(panel).getByRole("button", { name: "Fermer les détails" })).toHaveFocus();
    await user.keyboard("{Escape}");
    expect(panel).not.toHaveClass("is-open");
  });

  it("copie le Correlation ID dans le presse-papiers", async () => {
    const user = userEvent.setup();
    renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
    await user.click(within(dataRows()[1]).getByRole("button", { name: /Copier l'identifiant de corrélation/ }));
    expect(writeText).toHaveBeenCalledWith("ref-e2");
  });

  it("un événement sélectionné mais masqué par les filtres reste affiché dans l'inspecteur", async () => {
    const user = userEvent.setup();
    renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    await user.click(within(dataRows()[0]).getAllByRole("button")[0]);
    await user.selectOptions(screen.getByRole("combobox", { name: "Décision" }), "BLOCK");
    const panel = screen.getByRole("complementary", { name: "Détails de l'événement" });
    expect(within(panel).getByText(/masqué par les filtres actuels/)).toBeInTheDocument();
  });
});

describe("flux quasi temps réel (fixtures)", () => {
  it("insère directement les nouveaux événements quand l'utilisateur ne consulte rien", async () => {
    let calls = 0;
    renderMonitor(() => { calls += 1; return page(calls === 1 ? base() : [mk(9, 1), ...base()]); });
    await screen.findByRole("table", { name: "Événements de sécurité" });
    expect(dataRows()).toHaveLength(6);
    await advance(5000);
    expect(refs()[0]).toBe("ref-e9");
    expect(screen.queryByText(/nouvel/)).not.toBeInTheDocument();
  });

  it("ne déplace pas les lignes pendant une consultation : bannière, puis « Afficher » ; la sélection est conservée", async () => {
    const user = userEvent.setup();
    let calls = 0;
    renderMonitor(() => { calls += 1; return page(calls === 1 ? base() : [mk(9, 1), ...base()]); });
    await screen.findByRole("table", { name: "Événements de sécurité" });
    await user.click(within(dataRows()[2]).getAllByRole("button")[0]); // sélection de ref-e3
    await advance(5000);
    expect(await screen.findByText("1 nouvel événement")).toBeInTheDocument();
    expect(refs()).toEqual(["ref-e1", "ref-e2", "ref-e3", "ref-e4", "ref-e5", "ref-e6"]); // rien n'a bougé
    expect(dataRows()[2]).toHaveClass("is-selected");
    await user.click(screen.getByRole("button", { name: "Afficher" }));
    expect(refs()[0]).toBe("ref-e9");
    expect(refs()).toHaveLength(7);
    expect(screen.queryByText(/nouvel/)).not.toBeInTheDocument();
    expect(dataRows().find((r) => r.textContent?.includes("ref-e3"))).toHaveClass("is-selected");
  });

  it("dédoublonne les événements déjà connus", async () => {
    renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    await advance(5000); await advance(5000); await advance(5000);
    expect(dataRows()).toHaveLength(6);
    expect(screen.queryByText(/nouvel/)).not.toBeInTheDocument();
  });

  it("n'envoie jamais deux requêtes en parallèle, même quand une réponse tarde", async () => {
    const { ctx } = renderMonitor(() => new Promise(() => undefined));
    await advance(60_000);
    expect(ctx.calls).toHaveLength(1);
    expect(ctx.inflight.max).toBe(1);
  });

  it("interroge toutes les 5 secondes", async () => {
    const { ctx } = renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    const before = ctx.calls.length;
    await advance(5000); await advance(5000);
    expect(ctx.calls.length - before).toBe(2);
    expect(ctx.calls.every((c) => c.page === 0)).toBe(true);
  });

  it("Pause arrête les requêtes ; Resume reprend immédiatement ; un seul état de connexion à la fois", async () => {
    const user = userEvent.setup();
    const { ctx } = renderMonitor(() => page(base()));
    await screen.findByRole("status", { name: "État de la connexion : Connected" });
    await user.click(screen.getByRole("button", { name: "Pause" }));
    expect(status()).toHaveLength(1);
    expect(screen.getByRole("status", { name: "État de la connexion : Paused" })).toBeInTheDocument();
    const paused = ctx.calls.length;
    await advance(30_000);
    expect(ctx.calls.length).toBe(paused);
    await user.click(screen.getByRole("button", { name: "Resume" }));
    await screen.findByRole("status", { name: "État de la connexion : Connected" });
    expect(ctx.calls.length).toBeGreaterThan(paused);
    expect(status()).toHaveLength(1);
  });

  it("reconnexion progressive : Reconnecting (1/5…4/5), Disconnected à 5 échecs, retour à Connected ; données conservées", async () => {
    let calls = 0;
    renderMonitor(() => {
      calls += 1;
      if (calls >= 2 && calls <= 6) throw new TypeError("Failed to fetch");
      return page(base());
    });
    await screen.findByRole("status", { name: "État de la connexion : Connected" });
    await advance(5000); // appel 2 : échec 1
    expect(await screen.findByRole("status", { name: "État de la connexion : Reconnecting (1/5)" })).toBeInTheDocument();
    expect(dataRows()).toHaveLength(6); // les événements déjà chargés restent visibles
    await advance(2000); expect(screen.getByRole("status", { name: "État de la connexion : Reconnecting (2/5)" })).toBeInTheDocument();
    await advance(4000); expect(screen.getByRole("status", { name: "État de la connexion : Reconnecting (3/5)" })).toBeInTheDocument();
    await advance(8000); expect(screen.getByRole("status", { name: "État de la connexion : Reconnecting (4/5)" })).toBeInTheDocument();
    await advance(16_000); expect(screen.getByRole("status", { name: "État de la connexion : Disconnected" })).toBeInTheDocument();
    expect(status()).toHaveLength(1);
    await advance(30_000);
    expect(screen.getByRole("status", { name: "État de la connexion : Connected" })).toBeInTheDocument();
  });

  it("premier chargement en échec : message d'erreur, bouton Réessayer qui relance une requête", async () => {
    const user = userEvent.setup();
    let calls = 0;
    const { ctx } = renderMonitor(() => { calls += 1; return calls <= 1 ? { status: 500 } : page(base()); });
    expect(await screen.findByRole("alert")).toHaveTextContent(/Impossible de joindre le service d'audit/);
    expect(dataRows()).toHaveLength(0);
    const before = ctx.calls.length;
    await user.click(screen.getByRole("button", { name: "Réessayer" }));
    await screen.findByRole("status", { name: "État de la connexion : Connected" });
    expect(ctx.calls.length).toBeGreaterThan(before);
    expect(dataRows()).toHaveLength(6);
  });

  it.each([[403, /réservé aux rôles ANALYST et ADMIN/], [401, /Session expirée/]])("%i : message explicite et aucune relance automatique", async (code, message) => {
    const { ctx } = renderMonitor(() => ({ status: code }));
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    await advance(120_000);
    expect(ctx.calls).toHaveLength(1);
    expect(screen.getByRole("status", { name: "État de la connexion : Disconnected" })).toBeInTheDocument();
  });

  it("nettoie le polling au démontage", async () => {
    const { ctx, unmount } = renderMonitor(() => page(base()));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    unmount();
    const n = ctx.calls.length;
    await advance(120_000);
    expect(ctx.calls.length).toBe(n);
  });

  it("chargement progressif : les événements plus anciens s'ajoutent sans doublon", async () => {
    const user = userEvent.setup();
    const all = base();
    const { ctx } = renderMonitor((_, p) => (p === 0 ? page(all.slice(0, 3), 6) : page(all.slice(2), 6)));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    expect(dataRows()).toHaveLength(3);
    await user.click(screen.getByRole("button", { name: "Charger les événements plus anciens" }));
    await advance(0);
    expect(refs()).toEqual(["ref-e1", "ref-e2", "ref-e3", "ref-e4", "ref-e5", "ref-e6"]); // ref-e3 reçu deux fois, affiché une fois
    expect(ctx.calls.some((c) => c.page === 1)).toBe(true);
    expect(screen.queryByRole("button", { name: "Charger les événements plus anciens" })).not.toBeInTheDocument();
  });

  it("marque un KPI comme minimum (≥) quand la fenêtre dépasse les événements chargés", async () => {
    renderMonitor(() => page([mk(1, 10), mk(2, 30, { decision: "BLOCK" })], 500));
    await screen.findByRole("table", { name: "Événements de sécurité" });
    expect(screen.getByRole("article", { name: "Bloqués sur 15 minutes" })).toHaveTextContent("≥ 1");
  });
});
