import { describe, expect, it } from "vitest";
import { AWAITING_APPROVAL, decisionReason, groupConversations, guardCForTools, lastDecisionOf, mergeRuns, securityNotices, visibleRuns, worstEvent } from "./model";
import type { GuardEvent, RunResult } from "./types";

const ev = (module: string, stage: string, decision: string, extra: Partial<GuardEvent> = {}): GuardEvent => ({ module, stage, decision, degraded: false, ...extra });
const result = (over: Partial<RunResult>): RunResult => ({ correlationId: "c", finalDecision: "ALLOW", totalMs: 1, halted: "", response: "", events: [], tools: [], ...over });

describe("modèle du Workspace", () => {
  it("regroupe Aujourd'hui / Hier / Précédentes et classe sans date en Précédentes", () => {
    const now = new Date(2026, 10, 29, 15, 0);
    const g = groupConversations([
      { id: "1", title: "a", createdAt: new Date(2026, 10, 29, 9).toISOString() },
      { id: "2", title: "b", createdAt: new Date(2026, 10, 28, 23).toISOString() },
      { id: "3", title: "c", createdAt: new Date(2026, 10, 1).toISOString() },
      { id: "4", title: "d" },
      { id: "5", title: "e", createdAt: "pas une date" },
    ], now);
    expect(g.map((x) => [x.label, x.items.map((i) => i.id)])).toEqual([["Aujourd'hui", ["1"]], ["Hier", ["2"]], ["Précédentes", ["3", "4", "5"]]]);
  });

  it("choisit le verdict le plus restrictif", () => {
    expect(worstEvent([ev("C", "tool_call", "ALLOW"), ev("C", "tool_call", "CONFIRM"), ev("C", "tool_call", "SANITIZE")])?.decision).toBe("CONFIRM");
    expect(worstEvent([])).toBeUndefined();
  });

  it("n'associe un verdict du Guard C à un outil que si l'ordre est certain", () => {
    const c1 = ev("C", "tool_call", "ALLOW", { latencyMs: 3 });
    const t = { tool: "read_file", status: "executed", executed: true, simulated: false };
    expect(guardCForTools(result({ events: [c1], tools: [t] }))[0]).toBe(c1);
    expect(guardCForTools(result({ events: [c1, c1], tools: [t] }))).toEqual([undefined]);
  });

  it("n'affiche aucun événement pour un run entièrement autorisé", () => {
    expect(securityNotices(result({ events: [ev("A", "input", "ALLOW"), ev("D", "final_response", "ALLOW")] }))).toEqual([]);
  });

  it("décrit un nettoyage Guard B sans prétendre connaître le passage", () => {
    const [n] = securityNotices(result({ finalDecision: "SANITIZE", events: [ev("B", "tool_content", "SANITIZE", { attackType: "indirect_injection" })] }));
    expect(n.guard).toBe("Guard B");
    expect(n.detail).toMatch(/nettoyé/);
    expect(n.detail).not.toMatch(/email #|passage isolé/i);
  });

  it("un CONFIRM reflète le refus réel, sans attente d'approbation", () => {
    const notices = securityNotices(result({ finalDecision: "CONFIRM", halted: "awaiting_confirmation", events: [ev("C", "tool_call", "CONFIRM")] }));
    const status = notices.find((n) => n.key === "confirm-status");
    expect(status?.detail).toMatch(/n'a pas été exécutée/);
    expect(status?.detail).toMatch(/aucune approbation n'est en attente/);
  });

  it("une entrée interrompue par le Guard A est décrite comme un refus, sans approbation fictive", () => {
    const [n] = securityNotices(result({ finalDecision: "CONFIRM", halted: "input_blocked", events: [ev("A", "input", "CONFIRM", { attackType: "direct_injection" })] }));
    expect(n.detail).toMatch(/interrompue avant tout appel/);
    expect(n.detail).toMatch(/traitée comme un refus/);
    expect(securityNotices(result({ finalDecision: "CONFIRM", halted: "input_blocked", events: [ev("A", "input", "CONFIRM")] })).some((x) => x.key === "confirm-status")).toBe(false);
  });

  it("retient la dernière décision connue", () => {
    const run = (d: string | null) => ({ id: d ?? "x", status: "COMPLETED", message: "", result: d ? result({ finalDecision: d }) : null });
    expect(lastDecisionOf([run("ALLOW"), run("BLOCK"), run(null)])).toBe("BLOCK");
    expect(lastDecisionOf([])).toBeNull();
  });

  it("une action suspendue avec demande d'approbation renvoie vers l'Approval Center", () => {
    const r = result({ finalDecision: "CONFIRM", halted: "awaiting_confirmation", pendingAction: { approvalId: "a1", tool: "send_email", riskLevel: "medium" } });
    const notice = securityNotices(r).find((n) => n.key === "confirm-status");
    expect(notice?.title).toBe("Validation humaine requise : send_email");
    expect(notice?.detail).toBe(AWAITING_APPROVAL);
    expect(decisionReason(r)).toBe(AWAITING_APPROVAL);
    expect(securityNotices(result({ finalDecision: "CONFIRM", halted: "awaiting_confirmation" })).find((n) => n.key === "confirm-status")?.title).toBe("Action refusée : confirmation requise");
  });

  it("dédoublonne le tour optimiste avec la ligne RUNNING du backend (même requestId)", () => {
    const pending = { id: "req-1", status: "RUNNING", message: "x", result: null, pending: true };
    expect(visibleRuns([], pending)).toHaveLength(1);
    expect(visibleRuns([{ id: "req-1", status: "RUNNING", message: "x", result: null }], pending)).toHaveLength(1);
    expect(visibleRuns([{ id: "autre", status: "COMPLETED", message: "y", result: null }], pending)).toHaveLength(2);
    expect(visibleRuns([{ id: "req-1", status: "RUNNING", message: "[Message not retained]", result: null }], pending)[0].message).toBe("x");
  });

  it("un relevé tardif ne fait pas repasser un tour terminé à RUNNING", () => {
    const result = { correlationId: "c", finalDecision: "ALLOW", totalMs: 1, halted: "", response: "ok", events: [], tools: [] };
    const done = { id: "r", status: "COMPLETED", message: "x", result };
    const merged = mergeRuns([done], [{ id: "r", status: "RUNNING", message: "x", result: null }]);
    expect(merged).toEqual([done]);
    expect(mergeRuns([done], [])).toEqual([done]);
    expect(mergeRuns([], [{ id: "r", status: "RUNNING", message: "x", result: null }])[0].status).toBe("RUNNING");
  });
});

