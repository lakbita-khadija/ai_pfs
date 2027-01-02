import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../../auth/AuthContext";
import { approval } from "../../test/fixtures";
import { ANALYST, APPROVER_USER, mockApi, type Routes } from "../../test/utils";
import type { SessionUser } from "../../types";
import { AutoReplyCard, liveStatus } from "./AutoReplyCard";
import type { AutoReply } from "./types";

const ATTACHMENT = { file_id: "1AbCdEfGhIjKlMnOpQrStUvWxYz012345", name: "Rapport_T3.pdf", mime_type: "application/pdf", size_bytes: 250_000 };
const BODY = "Bonjour Mme Benali,\n\nVous trouverez ci-joint le rapport demandé.\n\nCordialement";
const card = (over: Partial<AutoReply> = {}): AutoReply => ({
  messageId: "18c1a2b3c4d5e6f7", threadId: "18c1a2b3c4d5e6f7", from: "client@exemple.test", subject: "Rapport trimestriel",
  receivedAt: "2026-12-13T08:40:00Z", category: "document_request", outcome: "draft", status: "PENDING_APPROVAL",
  to: "client@exemple.test", replySubject: "Re: Rapport trimestriel", body: BODY, attachments: [ATTACHMENT], riskLevel: "high",
  justification: "Réponse à un expéditeur externe avec une pièce jointe Drive vérifiée.", approvalId: "ap-1", version: 1, ...over,
});
const replyApproval = (over = {}) => approval({ toolName: "reply_email", expiresAt: "2999-01-01T00:00:00Z",
  parameters: { email_id: "18c1a2b3c4d5e6f7", to: "client@exemple.test", body: BODY, attachments: [ATTACHMENT], auto: true }, ...over });

function renderCard(c: AutoReply, routes: Routes, user: SessionUser = APPROVER_USER, onEdit?: (b: string, r: string[]) => Promise<AutoReply>) {
  const api = mockApi({ "GET /api/auth/me": { body: user }, ...routes });
  render(<MemoryRouter><AuthProvider><AutoReplyCard card={c} onEdit={onEdit} /></AuthProvider></MemoryRouter>);
  return api;
}

describe("Statut réel d'une réponse automatique", () => {
  it("« Envoyé » uniquement quand Gmail a confirmé l'exécution", () => {
    const c = card();
    expect(liveStatus(c, replyApproval())).toBe("PENDING_APPROVAL");
    expect(liveStatus(c, replyApproval({ status: "APPROVED", executionStatus: "NOT_STARTED" }))).toBe("EXECUTING");
    expect(liveStatus(c, replyApproval({ status: "APPROVED", executionStatus: "EXECUTING" }))).toBe("EXECUTING");
    expect(liveStatus(c, replyApproval({ status: "APPROVED", executionStatus: "FAILED" }))).toBe("FAILED");
    expect(liveStatus(c, replyApproval({ status: "APPROVED", executionStatus: "BLOCKED" }))).toBe("BLOCKED");
    expect(liveStatus(c, replyApproval({ status: "APPROVED", executionStatus: "EXECUTED" }))).toBe("SENT");
    expect(liveStatus(c, replyApproval({ expiresAt: "2000-01-01T00:00:00Z" }))).toBe("EXPIRED");
    expect(liveStatus(c, replyApproval({ status: "REJECTED" }))).toBe("REJECTED");
    expect(liveStatus(card({ approvalId: undefined, status: "DRAFT" }), null)).toBe("DRAFT");
  });
});

describe("Carte de réponse automatique dans le Workspace", () => {
  it("affiche destinataire réel, objet, contenu exact, pièce jointe et niveau de risque", async () => {
    renderCard(card(), { "GET /api/approvals/ap-1": { body: replyApproval() } });
    const region = await screen.findByRole("region", { name: "Réponse automatique proposée" });
    expect(await within(region).findByText("En attente d'approbation")).toBeInTheDocument();
    expect(within(region).getAllByText("client@exemple.test").length).toBeGreaterThan(0);
    expect(within(region).getByText("Re: Rapport trimestriel")).toBeInTheDocument();
    expect(within(region).getByText(/Rapport_T3\.pdf/)).toBeInTheDocument();
    expect(within(region).getByText(/Vous trouverez ci-joint le rapport demandé/)).toBeInTheDocument();
    await waitFor(() => expect(within(region).getByRole("button", { name: /Approuver et envoyer/ })).toBeEnabled());
    expect(within(region).getByRole("button", { name: /Refuser/ })).toBeEnabled();
    expect(within(region).queryByText("Envoyé")).toBeNull();
  });

  it("approuver utilise la demande unique de l'Approval Center avec l'empreinte exacte, puis affiche le résultat Gmail", async () => {
    const user = userEvent.setup();
    let sent = false;
    const api = renderCard(card(), {
      "GET /api/approvals/ap-1": () => ({ body: sent
        ? replyApproval({ status: "APPROVED", executionStatus: "EXECUTED", executionDetail: "Reponse envoyee par Gmail dans le fil d'origine (message 18c9)." })
        : replyApproval() }),
      "POST /api/approvals/ap-1/approve": () => { sent = true; return { body: replyApproval({ status: "APPROVED", executionStatus: "EXECUTED" }) }; },
    });
    await user.click(await screen.findByRole("button", { name: /Approuver et envoyer/ }));
    expect(api.calls.some((c) => c.method === "POST")).toBe(false); // confirmation explicite avant tout envoi
    await user.click(screen.getByRole("button", { name: "Confirmer l'approbation" }));
    await waitFor(() => expect(api.calls.find((c) => c.url === "/api/approvals/ap-1/approve")?.body).toEqual({ parametersHash: "a".repeat(64) }));
    expect(await screen.findByText("Envoyé")).toBeInTheDocument();
    expect(screen.getByText(/message 18c9/)).toBeInTheDocument();
    expect(api.calls.filter((c) => c.url === "/api/approvals/ap-1/approve")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: /Approuver et envoyer/ })).toBeNull();
  });

  it("le propriétaire, même administrateur, n'a pas de bouton d'approbation", async () => {
    renderCard(card(), { "GET /api/approvals/ap-1": { body: replyApproval({ ownRequest: true, approvalBlock: "OWN_REQUEST" }) } });
    expect(await screen.findByRole("button", { name: "Retirer ma demande" })).toBeEnabled();
    expect(screen.getByText(/En attente d'une approbation indépendante/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Approuver et envoyer/ })).toBeNull();
  });

  it("échec Gmail : jamais présenté comme envoyé", async () => {
    renderCard(card(), { "GET /api/approvals/ap-1": { body: replyApproval({ status: "APPROVED", executionStatus: "FAILED", executionDetail: "Gmail n'a pas confirmé l'envoi" }) } });
    expect(await screen.findByText("Échec")).toBeInTheDocument();
    expect(screen.queryByText("Envoyé")).toBeNull();
  });

  it("refuser demande une confirmation puis passe par l'API d'approbation existante", async () => {
    const user = userEvent.setup();
    const api = renderCard(card(), { "GET /api/approvals/ap-1": { body: replyApproval() }, "POST /api/approvals/ap-1/reject": { body: replyApproval({ status: "REJECTED" }) } });
    await user.click(await screen.findByRole("button", { name: /^Refuser/ }));
    expect(api.calls.some((c) => c.url === "/api/approvals/ap-1/reject")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Confirmer le refus" }));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST" && c.url === "/api/approvals/ap-1/reject")).toBe(true));
  });

  it("modifier envoie le nouveau contenu et les pièces jointes retirées pour une nouvelle analyse", async () => {
    const user = userEvent.setup();
    const onEdit = vi.fn(async () => card({ status: "PENDING_APPROVAL", approvalId: "ap-2", version: 2 }));
    renderCard(card(), { "GET /api/approvals/ap-1": { body: replyApproval() } }, APPROVER_USER, onEdit);
    await user.click(await screen.findByRole("button", { name: /Modifier/ }));
    const editor = screen.getByRole("textbox", { name: "Contenu de la réponse" });
    await user.clear(editor);
    await user.type(editor, "Bonjour, le rapport suivra demain.");
    await user.click(screen.getByRole("button", { name: /Retirer/ }));
    await user.click(screen.getByRole("button", { name: /Enregistrer/ }));
    await waitFor(() => expect(onEdit).toHaveBeenCalledWith("Bonjour, le rapport suivra demain.", [ATTACHMENT.file_id]));
  });

  it("un analyste voit la carte mais ne peut ni approuver ni refuser", async () => {
    renderCard(card(), { "GET /api/workspace/approvals/ap-1": { body: replyApproval() } }, ANALYST);
    expect(await screen.findByText(/Seul un autre compte approbateur/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Approuver et envoyer/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Refuser/ })).toBeNull();
  });

  it("e-mail suspect : aucune réponse rédigée, aucun bouton d'envoi", async () => {
    renderCard(card({ outcome: "suspicious", status: "SUSPICIOUS", category: "suspicious", approvalId: undefined, body: undefined, attachments: [],
      reason: "Le message contient des instructions destinées à l'agent (injection indirecte)." }), {});
    const region = await screen.findByRole("region", { name: "E-mail suspect détecté" });
    expect(within(region).getByText(/injection indirecte/)).toBeInTheDocument();
    expect(within(region).queryByRole("button")).toBeNull();
  });
});
