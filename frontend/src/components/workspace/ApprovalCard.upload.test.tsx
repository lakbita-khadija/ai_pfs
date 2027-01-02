import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { driveLink, uploadSummary } from "../../approvals/approvalsStore";
import { AuthProvider } from "../../auth/AuthContext";
import { approval } from "../../test/fixtures";
import { APPROVER_USER, mockApi, type Routes } from "../../test/utils";
import { ApprovalCard } from "./ApprovalCard";

const SHA = "3f".repeat(32);
const PARAMS = { attachment_id: "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed", name: "Note_SOC.pdf", mime_type: "application/pdf", size_bytes: 248_000,
  sha256: SHA, folder_id: "fld-test", folder_name: "AgentShield-Test" };
const upload = (over = {}) => approval({ toolName: "upload_attachment_to_drive", riskLevel: "medium", parameters: PARAMS,
  reason: "Importation du fichier original, sans modification, dans le dossier Drive autorisé (écriture externe).", ...over });

function renderCard(routes: Routes) {
  const api = mockApi({ "GET /api/auth/me": { body: APPROVER_USER }, ...routes });
  render(<MemoryRouter><AuthProvider><ApprovalCard action={{ approvalId: "ap-1", tool: "upload_attachment_to_drive", riskLevel: "medium" }} /></AuthProvider></MemoryRouter>);
  return api;
}

describe("Carte d'approbation : importer un document", () => {
  it("résumé lisible : action, nom, format, taille, dossier, empreinte abrégée", () => {
    expect(Object.fromEntries(uploadSummary(PARAMS))).toEqual({
      Action: "Importer un document", "Nom du fichier": "Note_SOC.pdf", Format: "PDF", Taille: "242,2 Ko",
      "Dossier de destination": "Google Drive · AgentShield-Test", "Empreinte SHA-256": `${SHA.slice(0, 12)}…`,
    });
  });

  it("seuls les liens Google Drive sont reconnus", () => {
    expect(driveLink("Document importe dans Google Drive : Note.pdf. https://drive.google.com/file/d/abc/view")).toBe("https://drive.google.com/file/d/abc/view");
    expect(driveLink("https://evil.example/drive.google.com/x")).toBeNull();
  });

  it("affiche la carte et approuve avec l'empreinte exacte", async () => {
    const user = userEvent.setup();
    const api = renderCard({ "GET /api/approvals/ap-1": { body: upload() },
      "POST /api/approvals/ap-1/approve": { body: upload({ status: "APPROVED", executionStatus: "EXECUTED" }) } });
    const card = await screen.findByRole("region", { name: "Action à approuver : Importer un document" });
    expect(await within(card).findByText("Note_SOC.pdf")).toBeInTheDocument();
    expect(within(card).getByText("PDF")).toBeInTheDocument();
    expect(within(card).getByText("Google Drive · AgentShield-Test")).toBeInTheDocument();
    expect(within(card).getByText(/fichier original \(et non un résumé\)/)).toBeInTheDocument();
    expect(within(card).getByRole("button", { name: "Refuser" })).toBeInTheDocument();
    await user.click(within(card).getByRole("button", { name: "Approuver l'importation" }));
    await user.click(within(card).getByRole("button", { name: "Confirmer l'approbation" }));
    await waitFor(() => expect(api.calls.find((c) => c.url === "/api/approvals/ap-1/approve")?.body).toEqual({ parametersHash: "a".repeat(64) }));
  });

  it("le demandeur confirme lui-même : le premier clic n'envoie rien, annuler non plus", async () => {
    const user = userEvent.setup();
    const api = renderCard({ "GET /api/approvals/ap-1": { body: upload({ requestedBy: APPROVER_USER.username }) },
      "POST /api/approvals/ap-1/approve": { body: upload({ status: "APPROVED", executionStatus: "EXECUTED" }) } });
    await user.click(await screen.findByRole("button", { name: "Approuver l'importation" }));
    await user.click(screen.getByRole("button", { name: "Annuler" }));
    expect(api.calls.some((c) => c.method === "POST")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Approuver l'importation" }));
    await user.click(screen.getByRole("button", { name: "Confirmer l'approbation" }));
    await waitFor(() => expect(api.calls.filter((c) => c.url === "/api/approvals/ap-1/approve")).toHaveLength(1));
  });

  it("après exécution réelle : lien Drive affiché ; un échec n'est jamais présenté comme un succès", async () => {
    renderCard({ "GET /api/approvals/ap-1": { body: upload({ status: "APPROVED", executionStatus: "EXECUTED",
      executionDetail: "Document importe dans Google Drive : Note_SOC.pdf (SHA-256 verifie). https://drive.google.com/file/d/drv-1/view" }) } });
    const link = await screen.findByRole("link", { name: /Ouvrir dans Google Drive/ });
    expect(link).toHaveAttribute("href", "https://drive.google.com/file/d/drv-1/view");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("échec : aucun lien, message d'échec", async () => {
    renderCard({ "GET /api/approvals/ap-1": { body: upload({ status: "APPROVED", executionStatus: "FAILED",
      executionDetail: "Piece jointe expiree ou retiree de la conversation : aucun fichier n'a ete importe." }) } });
    expect(await screen.findByText(/Échec technique/)).toBeInTheDocument();
    expect(screen.getByText(/aucun fichier n'a ete importe/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Google Drive/ })).toBeNull();
  });
});
