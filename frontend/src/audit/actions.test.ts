import { describe, expect, it } from "vitest";
import { auditEntry } from "../test/fixtures";
import { OUTCOME, actionMeta, actorName, explain } from "./actions";

describe("Journal d'audit : lecture des événements", () => {
  it("le refus d'une demande n'est pas confondu avec l'enregistrement réussi de ce refus", () => {
    const refusal = auditEntry({ action: "APPROVAL_REJECTED", outcome: "SUCCESS" });
    expect(actionMeta(refusal.action)).toMatchObject({ tone: "block" });
    expect(OUTCOME.SUCCESS.tone).toBe("allow");
    expect(explain(refusal)).toMatch(/refusée : l'action n'a pas été exécutée.*ce refus a été correctement enregistré/);
  });
  it("une approbation n'est pas une exécution", () => expect(explain(auditEntry())).toMatch(/exécution est une étape distincte/));
  it("un événement inconnu garde son code d'origine", () => expect(actionMeta("NEW_EVENT").label).toBe("NEW_EVENT"));
  it("acteur système en français", () => expect([actorName("system"), actorName("valideur")]).toEqual(["Système", "valideur"]));
});
