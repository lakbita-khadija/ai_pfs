import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ChatMessage } from "./ChatMessage";
import { DraftBlock } from "./DraftBlock";
import { actionsSummary } from "./RunDetails";
import type { Composition, RunResult } from "./types";

const EMAIL: Composition = { kind: "email", to: "rh@entreprise.ma", subject: "Candidature PFE", body: "Bonjour,\n\nJe souhaite effectuer mon PFE.\n\nCordialement" };
const result = (over: Partial<RunResult> = {}): RunResult => ({
  correlationId: "c1", finalDecision: "ALLOW", totalMs: 10, halted: "", response: "Voici une proposition d'email professionnel que vous pouvez personnaliser.",
  events: [{ module: "A", stage: "input", decision: "ALLOW", degraded: false }], tools: [], ...over,
});

afterEach(() => vi.restoreAllMocks());

describe("Bloc de rédaction", () => {
  it("s'affiche séparément de la réponse, avec destinataire, objet et corps", () => {
    const { container } = render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "Rédige un email pour demander un stage PFE.", result: result({ composition: EMAIL }) }} selected={false} onInspect={() => {}} />);
    const block = screen.getByRole("region", { name: "Contenu rédigé : E-mail" });
    expect(within(block).getByText("rh@entreprise.ma")).toBeInTheDocument();
    expect(within(block).getByText("Candidature PFE")).toBeInTheDocument();
    expect(within(block).getByText(/Je souhaite effectuer mon PFE/)).toBeInTheDocument();
    const answer = container.querySelector(".ws-answer")!;
    expect(answer.textContent).toContain("Voici une proposition");
    expect(answer.textContent).not.toContain("Je souhaite effectuer"); // la réponse conversationnelle reste distincte
    expect(answer.compareDocumentPosition(block) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("Modifier rend le bloc éditable ; Enregistrer appelle la sauvegarde sans rien envoyer ; Annuler restaure", async () => {
    const user = userEvent.setup();
    const onSave = vi.fn().mockResolvedValue(undefined);
    const onRequestSend = vi.fn();
    render(<DraftBlock composition={EMAIL} onSave={onSave} onRequestSend={onRequestSend} />);
    await user.click(screen.getByRole("button", { name: "Modifier le contenu rédigé" }));
    const body = screen.getByRole("textbox", { name: "Contenu" });
    await user.clear(body);
    await user.type(body, "Disponible en janvier.");
    await user.click(screen.getByRole("button", { name: "Annuler" }));
    expect(screen.getByText(/Je souhaite effectuer mon PFE/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Modifier le contenu rédigé" }));
    await user.clear(screen.getByRole("textbox", { name: "Contenu" }));
    await user.type(screen.getByRole("textbox", { name: "Contenu" }), "Disponible en janvier.");
    await user.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(onSave).toHaveBeenCalledWith("Candidature PFE", "Disponible en janvier.", "rh@entreprise.ma"));
    expect(onRequestSend).not.toHaveBeenCalled(); // une modification ne déclenche aucun envoi
  });

  it("affiche une erreur si l'enregistrement échoue et reste en édition", async () => {
    const user = userEvent.setup();
    render(<DraftBlock composition={EMAIL} onSave={vi.fn().mockRejectedValue(new Error("x"))} />);
    await user.click(screen.getByRole("button", { name: "Modifier le contenu rédigé" }));
    await user.click(screen.getByRole("button", { name: "Enregistrer" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("n'a pas pu être enregistrée");
    expect(screen.getByRole("textbox", { name: "Contenu" })).toBeInTheDocument();
  });

  it("Copier copie l'objet et le corps", async () => {
    const user = userEvent.setup();
    const write = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText: write }, configurable: true });
    render(<DraftBlock composition={EMAIL} />);
    await user.click(screen.getByRole("button", { name: "Copier le contenu rédigé" }));
    expect(write).toHaveBeenCalledWith("À : rh@entreprise.ma\nObjet : Candidature PFE\n\nBonjour,\n\nJe souhaite effectuer mon PFE.\n\nCordialement");
    expect(await screen.findByText("Copié")).toBeInTheDocument();
  });

  it("Envoyer : seulement pour un e-mail, désactivé tant que le destinataire est absent ou invalide, jamais un destinataire inventé", async () => {
    const user = userEvent.setup();
    const onRequestSend = vi.fn().mockResolvedValue(undefined);
    const { rerender } = render(<DraftBlock composition={{ kind: "compte_rendu", subject: "Réunion", body: "Points" }} onRequestSend={onRequestSend} />);
    expect(screen.queryByRole("button", { name: /Envoyer/ })).not.toBeInTheDocument();
    rerender(<DraftBlock composition={{ ...EMAIL, to: undefined }} onRequestSend={onRequestSend} />);
    const to = screen.getByPlaceholderText("Saisissez l'adresse du destinataire");
    expect(to).toHaveValue(""); // aucun destinataire proposé par l'IA
    expect(screen.getByRole("button", { name: /Envoyer/ })).toBeDisabled();
    await user.type(to, "s***@example.com");
    expect(screen.getByRole("button", { name: /Envoyer/ })).toBeDisabled(); // adresse masquée : jamais utilisable
    expect(screen.getByText("Adresse e-mail invalide.")).toBeInTheDocument();
    await user.clear(to);
    await user.type(to, "rh@entreprise.ma");
    await user.click(screen.getByRole("button", { name: /Envoyer/ }));
    expect(onRequestSend).toHaveBeenCalledWith("rh@entreprise.ma"); // paramètres structurés, jamais une phrase réinterprétée
  });

  it("le statut affiché est l'état réel du backend : en attente, refusé, envoyé, bloqué", () => {
    const { rerender } = render(<DraftBlock composition={{ ...EMAIL, send: { status: "PENDING_APPROVAL", approvalId: "a1" } }} onRequestSend={vi.fn()} />);
    expect(screen.getAllByText("En attente d'approbation")[0]).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Envoyer/ })).not.toBeInTheDocument(); // pas de double demande
    rerender(<DraftBlock composition={{ ...EMAIL, send: { status: "REJECTED", approvalId: "a1" } }} onRequestSend={vi.fn()} />);
    expect(screen.getByText("Refusé")).toBeInTheDocument();
    expect(screen.queryByText(/En attente/)).not.toBeInTheDocument(); // « Envoi demandé » ne reste jamais affiché après un refus
    rerender(<DraftBlock composition={{ ...EMAIL, send: { status: "SENT", approvalId: "a1" } }} onSave={vi.fn()} onRequestSend={vi.fn()} />);
    expect(screen.getByText("Envoyé")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Modifier le contenu rédigé" })).not.toBeInTheDocument();
    rerender(<DraftBlock composition={{ ...EMAIL, send: { status: "BLOCKED" } }} onRequestSend={vi.fn()} />);
    expect(screen.getByText("Bloqué par la sécurité")).toBeInTheDocument();
  });

  it("un compte rendu est rendu en Markdown (gras, listes) et un e-mail reste en texte brut", () => {
    const { container, rerender } = render(<DraftBlock composition={{ kind: "compte_rendu", body: "**Problème constaté**\n\n- Point A\n- Point B" }} />);
    expect(container.querySelector("strong")?.textContent).toBe("Problème constaté");
    expect(container.textContent).not.toContain("**");
    rerender(<DraftBlock composition={{ ...EMAIL, body: "**pas de gras**" }} />);
    expect(container.textContent).toContain("**pas de gras**");
  });

  it("le contenu rédigé est rendu comme texte brut", () => {
    const { container } = render(<DraftBlock composition={{ kind: "document", body: "<img src=x onerror=alert(1)>" }} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toContain("<img src=x onerror=alert(1)>");
  });
});

describe("Hiérarchie de la réponse", () => {
  it("ALLOW : réponse seule, sans justification ni carte de sécurité ; actions repliées « 2 actions effectuées »", () => {
    const allow = result({ tools: [
      { tool: "list_emails", status: "executed", executed: true, simulated: false },
      { tool: "read_email", status: "executed", executed: true, simulated: false },
    ] });
    const { container } = render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "Résume mes emails", result: allow }} selected={false} onInspect={() => {}} />);
    const details = container.querySelector("details.ws-actions") as HTMLDetailsElement;
    expect(details.open).toBe(false);
    expect(within(details).getByText("2 actions effectuées")).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: /Demande bloquée|Action à approuver/ })).not.toBeInTheDocument();
    expect(container.querySelector(".ws-hint")).toBeNull();
  });

  it("ne compte jamais comme effectuée une action non exécutée", () => {
    expect(actionsSummary(result({ tools: [
      { tool: "read_email", status: "executed", executed: true, simulated: false },
      { tool: "send_email", status: "pending", executed: false, simulated: false },
      { tool: "delete_file", status: "blocked", executed: false, simulated: false },
    ] }))).toBe("1 action effectuée · 1 en attente · 1 non exécutée");
  });

  it("Régénérer renvoie la même demande ; Modifier la place dans la zone de saisie", async () => {
    const user = userEvent.setup();
    const onRegenerate = vi.fn();
    const onEditMessage = vi.fn();
    render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "Bonjour", result: result() }} selected={false} onInspect={() => {}} onRegenerate={onRegenerate} onEditMessage={onEditMessage} />);
    await user.click(screen.getByRole("button", { name: "Régénérer la réponse" }));
    expect(onRegenerate).toHaveBeenCalledWith("Bonjour");
    await user.click(screen.getByRole("button", { name: "Modifier la demande" }));
    expect(onEditMessage).toHaveBeenCalledWith("Bonjour");
  });

  it("affiche les documents utilisés par le tour (noms seulement)", () => {
    render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "Résume ce document.", result: result({ documents: [{ name: "rapport.pdf" }] }) }} selected={false} onInspect={() => {}} />);
    expect(within(screen.getByRole("list", { name: "Documents joints" })).getByText("rapport.pdf")).toBeInTheDocument();
  });

  it("un seul indicateur d'exécution pendant le traitement", () => {
    render(<ChatMessage run={{ id: "r1", status: "RUNNING", message: "Résume mes emails", result: null, pending: true }} selected={false} onInspect={() => {}} />);
    expect(screen.getAllByRole("status")).toHaveLength(1);
    expect(screen.getByRole("status")).toHaveTextContent("Exécution en cours");
  });
});
