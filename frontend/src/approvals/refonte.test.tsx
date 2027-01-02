import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ApprovalTracker, trackSteps } from "../components/workspace/ApprovalTracker";
import { conversationTime } from "../components/workspace/ConversationSidebar";
import { ActionPreview } from "../components/approvals/ActionPreview";
import { approval } from "../test/fixtures";
import type { GuardAlert } from "../types";
import { eventTime, otherParams } from "./actionView";
import { guardPath } from "./guardPath";

const v = (module: string, decision: string, over: Partial<GuardAlert> = {}): GuardAlert => ({ module, decision, stage: "tool_call", attackType: "none", riskLevel: "low", reasonCode: null, ...over });
const state = (id: string, ds: GuardAlert[] | null) => guardPath(ds).find((s) => s.id === id)!;

describe("Parcours des Guards : jamais de contrôle supposé réussi", () => {
  it("sans aucune décision, tout est non évalué", () => {
    for (const d of [null, []]) expect(guardPath(d).map((s) => s.state)).toEqual(Array(5).fill("NOT_EVALUATED"));
  });
  it("distingue une action non demandée d'une cible différente de celle nommée", () => {
    expect(state("C", [v("C", "CONFIRM", { reasonCode: "C_INCOHERENT_ACTION" })]).text).toBe("L'action ne correspond pas à la demande initiale.");
    expect(state("C", [v("C", "CONFIRM", { reasonCode: "C_WRONG_TARGET" })]).text).toBe("L'action vise une autre cible que celle nommée dans la demande.");
  });
  it("un Guard sans verdict n'est pas validé ; B est non applicable seulement si d'autres contrôles existent", () => {
    const ds = [v("A", "ALLOW"), v("ENGINE", "CONFIRM")];
    expect(state("A", ds).state).toBe("ALLOW");
    expect(state("B", ds).state).toBe("NOT_APPLICABLE");
    expect(state("C", ds)).toMatchObject({ state: "NOT_EVALUATED", executed: false });
  });
  it("retient le verdict le plus sévère d'un Guard, sans perdre les autres", () => {
    const s = state("C", [v("C", "BLOCK"), v("C", "ALLOW")]);
    expect(s.state).toBe("BLOCK");
    expect(s.verdicts).toHaveLength(2);
  });
  it("une décision inconnue n'est jamais assimilée à une autorisation", () => {
    expect(state("A", [v("A", "WEIRD")]).state).toBe("NOT_EVALUATED");
  });
  it("suit l'ordre réel d'enregistrement", () => {
    expect(guardPath([v("D", "ALLOW"), v("C", "CONFIRM")]).filter((s) => s.executed).map((s) => s.id)).toEqual(["D", "C"]);
  });
});

describe("Suivi d'une demande dans la conversation", () => {
  const states = (over: object) => trackSteps(approval(over)).map((s) => s.state);
  it("en attente : l'exécution n'est pas commencée", () => expect(states({ status: "PENDING" })).toEqual(["done", "done", "current", "waiting"]));
  it("refusée ou expirée : aucune exécution", () => {
    expect(states({ status: "REJECTED" })).toEqual(["done", "done", "failed", "cancelled"]);
    expect(states({ status: "EXPIRED" })).toEqual(["done", "done", "cancelled", "cancelled"]);
  });
  it("approuvée n'est pas exécutée : chaque issue est distincte", () => {
    const last = (executionStatus?: string) => trackSteps(approval({ status: "APPROVED", executionStatus } as object))[3];
    expect(last("EXECUTED").state).toBe("done");
    expect(last("FAILED")).toMatchObject({ state: "failed", label: "Échec de l'exécution" });
    expect(last("BLOCKED").state).toBe("failed");
    expect(last("NOT_STARTED").state).toBe("waiting");
    expect(last(undefined)).toMatchObject({ state: "waiting", detail: "Non confirmée" });
  });
  it("l'étape en cours est annoncée aux lecteurs d'écran", () => {
    render(<ApprovalTracker approval={approval({ status: "PENDING" })} />);
    expect(screen.getByText("Approbation indépendante en attente").closest("li")).toHaveAttribute("aria-current", "step");
  });
});

describe("Aperçu de l'action : rien n'est omis", () => {
  it("les paramètres absents de l'aperçu sont listés à part", () => {
    expect(otherParams("send_email", { to: "a@b.c", subject: "x", email_id: "m1" })).toEqual([["email_id", "m1"]]);
    expect(otherParams("upload_attachment_to_drive", { name: "a.pdf", sha256: "ff" })).toEqual([["sha256", "ff"]]);
  });
  it("les destinataires en copie cachée sont visibles", () => {
    render(<ActionPreview toolName="send_email" parameters={{ to: "a@b.c", bcc: ["cache@b.c"], subject: "x", body: "y" }} />);
    expect(screen.getByText("cache@b.c")).toBeInTheDocument();
  });
  it("réunion : l'heure est celle transmise, dans son décalage, sans conversion du navigateur", () => {
    expect(eventTime("2026-12-16T10:00:00+01:00", "2026-12-16T11:30:00+01:00")).toMatchObject({ day: "16", hours: "10:00 à 11:30", duration: "1 h 30 min", offset: "UTC+01:00" });
    expect(eventTime("demain", null)).toBeNull();
  });
});

it("heure d'une conversation : absente si le backend ne la fournit pas", () => {
  expect(conversationTime(null)).toBeNull();
  expect(conversationTime("illisible")).toBeNull();
  expect(conversationTime(new Date(2026, 11, 16, 9, 5).toISOString(), new Date(2026, 11, 16, 12))).toBe("09:05");
});
