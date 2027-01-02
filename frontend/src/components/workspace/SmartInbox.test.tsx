import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { SmartInbox } from "./SmartInbox";
import type { EmailView, InboxMessage } from "./types";

const base: InboxMessage = {
  number: 1, sender: "Alice", subject: "Demande de rapport", received: "17/12/2026 14:00",
  readState: "unread", security: "checked", reason: "", priority: "reply",
  summary: "Alice demande le rapport.", summaryKind: "ai", threadId: "abcd12345678",
};
const view: EmailView = { mode: "digest", requested: 5, scope: "Tous", items: [
  base, { ...base, number: 2, sender: "", subject: "", security: "isolated_injection", reason: "score 0.96",
    priority: "unknown", summary: "", summaryKind: "none", threadId: "", readState: "read" },
] };

describe("Smart Inbox", () => {
  it("filters business priority independently from security", async () => {
    const user = userEvent.setup();
    render(<SmartInbox view={view} />);
    expect(screen.getByText("Demande de rapport")).toBeInTheDocument();
    expect(screen.getByText("Message masqué dans AgentShield")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Réponse suggérée 1" }));
    expect(screen.queryByText("Message masqué dans AgentShield")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Signalés 1" }));
    expect(screen.getByText("Message masqué dans AgentShield")).toBeInTheDocument();
    expect(screen.queryByText("Demande de rapport")).not.toBeInTheDocument();
  });
  it("shows summaries and explanations without expansion, with a fixed Gmail destination", () => {
    render(<SmartInbox view={view} />);
    expect(screen.getByText("Synthèse IA")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Voir le fil/ })).toHaveAttribute("href", "https://mail.google.com/mail/u/0/#all/abcd12345678");
    expect(screen.queryByText(/score 0.96/)).not.toBeInTheDocument();
    expect(screen.getByText(/L’original reste dans Gmail/)).toBeInTheDocument();
    expect(screen.getByText("Alice demande le rapport.")).toBeInTheDocument();
    const isolated = screen.getByText("Message masqué dans AgentShield").closest("article")!;
    expect(within(isolated).queryByRole("link")).not.toBeInTheDocument();
  });
  it("distinguishes collective context warnings and never displays their summary", async () => {
    const user = userEvent.setup();
    render(<SmartInbox view={{ ...view, mode: "security", contextWarning: "ensemble suspect (score 0.52)", items: [
      base, { ...base, number: 2, subject: "Contexte", security: "context_warning", summary: "SECRET" },
      { ...base, number: 3, security: "phishing_removed", summary: "SECRET" },
    ] }} />);
    expect(screen.getByText("Alerte sur la sélection")).toBeInTheDocument();
    expect(screen.queryByText(/0\.52/)).not.toBeInTheDocument();
    expect(screen.getByText(/Ne répondez pas/)).toBeInTheDocument();
    expect(screen.queryByText("SECRET")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Signalés 1" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Alerte de groupe 1" }));
    expect(screen.getByText("Contexte")).toBeInTheDocument();
    expect(screen.queryByText("Message masqué dans AgentShield")).not.toBeInTheDocument();
  });
  it("does not show a reply metric in metadata-only mode", () => {
    render(<SmartInbox view={{ ...view, mode: "list", items: [{ ...base, summary: "", priority: "unknown", summaryKind: "none" }] }} />);
    expect(screen.queryByRole("button", { name: /Réponse suggérée/ })).not.toBeInTheDocument();
    expect(screen.getByText(/Cette liste affiche/)).toBeInTheDocument();
  });
  it("affiche le motif réel du signalement, sans score ni détail technique", () => {
    const item = { ...base, security: "suspicious_content" as const, summary: "", summaryKind: "none" as const };
    render(<SmartInbox view={{ ...view, mode: "security", items: [
      { ...item, reason: "contenu suspect neutralisé (score 0.55) : il semble donner des ordres à l'assistant" },
      { ...item, number: 2, reason: "contenu suspect neutralisé (score 0.61)" }, // réponse enregistrée avant les motifs
    ] }} />);
    expect(screen.getByText("Signalé par le Guard B : il semble donner des ordres à l'assistant.")).toBeInTheDocument();
    expect(screen.getByText("Le Guard B a repéré du contenu suspect dans ce message.")).toBeInTheDocument();
    expect(screen.queryByText(/0\.55|0\.61/)).not.toBeInTheDocument();
  });
});
