import { cleanup, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Approval, AuditLogEntry, SecurityEvent } from "../types";
import { renderApp } from "./utils";

/**
 * AS-S4-025 (NF08) : un contenu hostile venu du backend (email piégé, justification d'agent, paramètres d'outil) est
 * toujours affiché comme TEXTE ; aucun secret n'est stocké dans le navigateur ; les routes sont protégées côté
 * interface ; les erreurs n'exposent aucun détail interne. Le code de production est aussi scanné.
 */
const SCRIPT = "<script>window.__pwned = 1</script>";
const IMG = "<img src=x onerror=\"window.__pwned = 2\">";
const HOSTILE = `Bonjour ${SCRIPT}${IMG}<b>gras</b>`;
const INTERNAL = "java.lang.NullPointerException at ma.agentshield.simulations.SimulationRunner.execute(SimulationRunner.java:42)";

const sample = {
  event: (): SecurityEvent => ({ id: "11111111-1111-1111-1111-111111111111", timestamp: "2026-12-01T10:00:00Z", module: "B", attackType: "indirect_injection", score: 0.9, riskLevel: "high", decision: "BLOCK", reason: HOSTILE, excerpt: HOSTILE }),
  audit: (): AuditLogEntry => ({ id: "evt-1", timestamp: "2026-12-01T10:00:00Z", actor: HOSTILE, role: "ANALYST", action: HOSTILE, resourceType: HOSTILE, resourceId: HOSTILE, outcome: "SUCCESS", decision: "BLOCK", module: "A", correlationId: HOSTILE, details: { note: HOSTILE } }),
  approval: (): Approval => ({ id: "ap-1", status: "PENDING", toolName: "send_email", riskLevel: "high", reason: HOSTILE, parametersHash: "a".repeat(64), parameters: { body: HOSTILE }, simulationId: null, createdAt: "2026-12-01T10:00:00Z", expiresAt: "2026-12-01T10:30:00Z", decidedAt: null, decidedBy: null }),
};
const pageOf = <T,>(items: T[]) => ({ items, page: 0, size: 20, total: items.length });
const APPROVER = { body: { username: "valideur", role: "APPROVER", email: null } };
const ADMIN = { body: { username: "admin", role: "ADMIN", email: null } };

const noActiveContent = (container: HTMLElement) => {
  expect(container.querySelector("script")).toBeNull();
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("b")).toBeNull();
  expect((window as unknown as Record<string, unknown>).__pwned).toBeUndefined();
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  delete (window as unknown as Record<string, unknown>).__pwned;
});

describe("contenu hostile : toujours du texte échappé", () => {
  it("Live Security Monitor et son panneau de détails", async () => {
    const id = "11111111-1111-1111-1111-111111111111";
    const { container } = renderApp("/monitor", { "GET /api/security/events": { body: pageOf([sample.event()]) }, [`GET /api/security/events/${id}`]: { body: sample.event() }, [`GET /api/security/events/${id}/related`]: { body: [sample.event()] } });
    await screen.findByRole("table");
    await userEvent.click(screen.getByRole("button", { name: `Voir l'événement ${id}` }));
    await screen.findByText(/Extrait analysé/);
    await screen.findAllByText(/<script>window.__pwned = 1<\/script>/);
    expect(document.body.textContent).toContain("<script>window.__pwned = 1</script>");
    noActiveContent(container);
  });

  it("Journal d'audit et son détail", async () => {
    const { container } = renderApp("/audit", { "GET /api/audit/log": { body: pageOf([sample.audit()]) } });
    await screen.findByRole("table");
    await userEvent.click(screen.getByRole("button", { name: "Voir l'entrée evt-1" }));
    await screen.findByRole("dialog", { name: "Détail de l'entrée d'audit" });
    expect(document.body.textContent).toContain("<script>");
    noActiveContent(container);
  });

  it("Approval Center : liste et paramètres d'une action", async () => {
    const { container } = renderApp("/approvals", { "GET /api/auth/me": APPROVER, "GET /api/approvals": { body: pageOf([sample.approval()]) }, "GET /api/approvals/ap-1": { body: sample.approval() }, "GET /api/approvals/stats": { body: { byStatus: {}, byExecution: {}, total: 1 } }, "GET /api/approvals/ap-1/history": { body: [] } });
    await userEvent.click(await screen.findByRole("button", { name: "Voir la demande ap-1" }));
    await screen.findByRole("dialog", { name: "Détail de la demande" });
    expect(document.body.textContent).toContain("<script>");
    noActiveContent(container);
  });
});

describe("secrets, routes et erreurs", () => {
  it("aucun secret n'est écrit dans le stockage du navigateur après connexion et navigation", async () => {
    const pwd = ["pwd", "de", "test"].join("-");
    renderApp("/login", { "POST /api/auth/login": { body: { username: "analyste", role: "ANALYST", email: null } }, "GET /api/security/events": { body: pageOf([]) } }, { loggedIn: false });
    await userEvent.type(await screen.findByLabelText(/^(identifiant|username)$/i), "analyste");
    await userEvent.type(screen.getByLabelText(/^(mot de passe|password)$/i), pwd);
    await userEvent.click(screen.getByRole("button", { name: /^(se connecter|sign in)$/i }));
    await waitFor(() => expect(screen.queryByLabelText(/^(mot de passe|password)$/i)).not.toBeInTheDocument());

    const dump = JSON.stringify({ ...window.localStorage, ...window.sessionStorage });
    expect(dump).not.toContain(pwd);
    expect(dump).not.toMatch(/token|password|secret|bearer|AGENTSHIELD_SESSION|sk-/i);
    expect(document.cookie).not.toMatch(/AGENTSHIELD_SESSION/); // cookie HttpOnly : invisible pour JavaScript
  });

  it.each(["/approvals", "/audit", "/monitor", "/threats", "/settings"])("sans session, %s redirige vers la connexion et n'appelle aucune API de données", async (path) => {
    const { api } = renderApp(path, {}, { loggedIn: false });
    expect(await screen.findByRole("button", { name: /^(se connecter|sign in)$/i })).toBeInTheDocument();
    expect(api.calls.filter((c) => c.url.startsWith("/api/") && !c.url.startsWith("/api/auth/")).length).toBe(0);
  });

  it.each([["/threats", "GET /api/security/events"], ["/audit", "GET /api/audit/log"], ["/approvals", "GET /api/approvals"], ["/", "GET /api/dashboard/summary"]])("%s : une erreur serveur n'expose aucun détail interne", async (path, route) => {
    renderApp(path, { "GET /api/auth/me": ADMIN, [route]: { status: 500, body: { status: 500, code: "INTERNAL_ERROR", message: INTERNAL } } });
    expect((await screen.findAllByRole("alert"))[0]).toHaveTextContent("Impossible de charger les données.");
    expect(document.body.textContent).not.toMatch(/NullPointer|SimulationRunner|\.java|ma\.agentshield|500/);
  });
});

describe("code de production", () => {
  const files = import.meta.glob("/src/**/*.{ts,tsx}", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
  const production = Object.entries(files).filter(([path]) => !/\.test\.|\/src\/test\//.test(path));
  // Les motifs sont assemblés pour que ce fichier de test ne soit pas lui-même détecté par un contrôle textuel.
  const forbidden = [["dangerously", "SetInnerHTML"], [".inner", "HTML"], ["insertAdjacent", "HTML"], ["document.", "write("], ["ev", "al("]].map((p) => p.join(""));

  it("le scan voit bien le code de production", () => {
    expect(production.length).toBeGreaterThan(20);
  });

  it.each(forbidden)("aucun fichier de production n'utilise « %s »", (token) => {
    const offenders = production.filter(([, code]) => code.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "").includes(token)).map(([path]) => path);
    expect(offenders).toEqual([]);
  });

  it("seul le module de préférences touche au stockage du navigateur", () => {
    const offenders = production.filter(([path, code]) => /\b(localStorage|sessionStorage)\b/.test(code.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "")) && !path.endsWith("/preferences.ts")).map(([path]) => path);
    expect(offenders).toEqual([]);
  });
});
