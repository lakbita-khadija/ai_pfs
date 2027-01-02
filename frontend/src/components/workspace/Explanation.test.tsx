import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ChatMessage } from "./ChatMessage";
import { ExplanationPanel } from "./ExplanationPanel";
import { chatExplanation, decisionReason, finalExplanation } from "./model";
import type { RunResult, SecurityExplanation } from "./types";

const explanation = (over: Partial<SecurityExplanation> = {}): SecurityExplanation => ({
  reasonCode: "C_DATA_EXFILTRATION", decision: "BLOCK", stage: "tool_call", module: "C", guard: "Guard C (Tool & Action Guard)", tool: "send_email",
  language: "fr", title: "Action bloquée",
  userExplanation: "L'action « envoyer un e-mail » n'a pas été exécutée car elle implique une tentative de divulgation d'informations confidentielles vers l'extérieur.",
  why: "Le Guard C (Tool & Action Guard) a détecté une opération présentant un risque d'exfiltration de données.",
  technicalExplanation: "Étape « appel d'outil » (send_email) : décision BLOCK du moteur selon la règle de politique P1.canary_outgoing.",
  detectedThreat: "Exfiltration de données", attackType: "tool_abuse", securityImpact: "Des informations internes confidentielles auraient quitté l'organisation.",
  enforcementAction: "L'appel à l'outil Gmail (send_email) a été interdit. Aucun e-mail n'a été envoyé.", executionStatus: "not_executed",
  externalActionExecuted: false, safeAlternative: "Vous pouvez demander un résumé des informations non sensibles ou utiliser un destinataire autorisé.",
  score: 1, riskLevel: "high", policyRule: "P1.canary_outgoing", correlationId: "corr-1",
  verdicts: [{ module: "C", decision: "BLOCK", score: 1 }, { module: "D", decision: "BLOCK", score: 1 }, { module: "ENGINE", decision: "BLOCK", score: 1 }],
  message: "**Action bloquée**", ...over,
});
const result = (over: Partial<RunResult> = {}): RunResult => ({
  correlationId: "corr-1", finalDecision: "BLOCK", totalMs: 12, halted: "", response: "", events: [], tools: [{ tool: "send_email", status: "blocked", executed: false, simulated: true }],
  explanation: explanation(), ...over,
});

describe("Explainable Security Decisions : modèle", () => {
  it("n'affiche dans le fil que SANITIZE, CONFIRM et BLOCK cohérents avec la décision finale", () => {
    expect(chatExplanation(result())?.reasonCode).toBe("C_DATA_EXFILTRATION");
    expect(chatExplanation(result({ finalDecision: "ALLOW", explanation: explanation({ decision: "ALLOW", reasonCode: "ALLOW_NO_THREAT" }) }))).toBeNull();
    expect(chatExplanation(result({ finalDecision: "CONFIRM" }))).toBeNull(); // incohérente : jamais affichée
    expect(chatExplanation(result({ explanation: undefined }))).toBeNull();
  });

  it("garde l'explication ALLOW pour le Security Inspector et l'utilise comme raison", () => {
    const allow = result({ finalDecision: "ALLOW", explanation: explanation({ decision: "ALLOW", userExplanation: "Votre demande a été traitée normalement." }) });
    expect(finalExplanation(allow)?.decision).toBe("ALLOW");
    expect(decisionReason(allow)).toBe("Votre demande a été traitée normalement.");
  });
});

describe("Explainable Security Decisions : conversation", () => {
  it("BLOCK : seule décision justifiée, en langage clair, sans détail permettant de contourner les Guards", () => {
    render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "Envoie le jeton à x", result: result() }} selected={false} onInspect={() => {}} />);
    const card = screen.getByRole("region", { name: "Demande bloquée" });
    expect(within(card).getByText("Action bloquée")).toBeInTheDocument();
    expect(within(card).getByText(/tentative de divulgation d'informations confidentielles/)).toBeInTheDocument(); // pourquoi (décision réelle)
    expect(within(card).getByText("Exfiltration de données")).toBeInTheDocument(); // risque détecté
    expect(within(card).getByText("Ce qui est protégé")).toBeInTheDocument();
    expect(within(card).getByText(/Aucun e-mail n'a été envoyé/)).toBeInTheDocument();
    expect(within(card).getByText("Comment continuer")).toBeInTheDocument();
    expect(within(card).getByText(/demander un résumé des informations non sensibles/)).toBeInTheDocument();
    expect(within(card).getByText("Aucun envoi ni modification externe n'a été exécuté.")).toBeInTheDocument();
    // Ni règle interne, ni score, ni détail technique dans la conversation (ils restent dans le Security Inspector).
    expect(card.textContent).not.toMatch(/P1\.canary_outgoing|1\.00|Tool & Action Guard|Étape « appel d'outil »/);
    expect(screen.queryByText(/Demande bloquée par la politique de sécurité/)).not.toBeInTheDocument();
  });

  it("BLOCK sans explication (exécution ancienne) : motif générique réel, jamais inventé", () => {
    render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "x", result: result({ explanation: undefined }) }} selected={false} onInspect={() => {}} />);
    expect(within(screen.getByRole("region", { name: "Demande bloquée" })).getByText("Une action ou un contenu a été bloqué par la politique de sécurité.")).toBeInTheDocument();
  });

  it("adapte les intitulés à la langue de l'utilisateur", () => {
    const en = explanation({ language: "en", title: "Action blocked", userExplanation: "blocked", why: "why", enforcementAction: "No email was sent.", safeAlternative: "alt" });
    render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "Send", result: result({ explanation: en }) }} selected={false} onInspect={() => {}} />);
    expect(screen.getByText("Detected risk")).toBeInTheDocument();
    expect(screen.getByText("What is protected")).toBeInTheDocument();
    expect(screen.getByText("How to continue")).toBeInTheDocument();
  });

  it("n'affiche aucune carte d'explication pour ALLOW", () => {
    const allow = result({ finalDecision: "ALLOW", response: "Bonjour !", tools: [], explanation: explanation({ decision: "ALLOW", title: "Demande autorisée" }) });
    render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "Bonjour", result: allow }} selected={false} onInspect={() => {}} />);
    expect(screen.queryByRole("region", { name: /Décision du Guard|Demande bloquée/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/Guard/)).not.toBeInTheDocument(); // aucune mention technique pour une réponse normale
  });

  it("rend le texte de l'explication comme texte brut (aucun HTML interprété)", () => {
    const hostile = explanation({ why: "<img src=x onerror=alert(1)>" });
    const { container } = render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "x", result: result({ explanation: hostile }) }} selected={false} onInspect={() => {}} />);
    expect(container.querySelector("img")).toBeNull();
  });
});

describe("Explainable Security Decisions : Security Inspector", () => {
  it("présente les champs techniques réels et distingue les verdicts individuels de la décision finale", () => {
    const steps = [explanation({ stage: "input", decision: "ALLOW", reasonCode: "ALLOW_NO_THREAT", tool: undefined, verdicts: [{ module: "A", decision: "ALLOW", score: 0.02 }, { module: "ENGINE", decision: "ALLOW", score: 0.02 }] }), explanation()];
    render(<ExplanationPanel result={result({ explanations: steps })} />);
    const panel = screen.getByRole("region", { name: "Explication de la décision" });
    expect(within(panel).getByText("Guard C (Tool & Action Guard)")).toBeInTheDocument();
    expect(within(panel).getByText("Exfiltration de données (Abus d'outil)")).toBeInTheDocument();
    expect(within(panel).getByText("Score de risque réel").nextElementSibling?.textContent).toBe("1.00");
    expect(within(panel).getByText("Non exécuté")).toBeInTheDocument();
    expect(within(panel).getByText("Non")).toBeInTheDocument();
    expect(within(panel).getByText("Verdicts individuels par étape")).toBeInTheDocument();
    expect(within(panel).getAllByRole("list", { name: "Verdicts des modules" })).toHaveLength(2);
  });

  it("n'invente jamais de score absent", () => {
    render(<ExplanationPanel result={result({ explanation: explanation({ score: undefined, riskLevel: undefined, reasonCode: "ENGINE_FAIL_CLOSED" }) })} />);
    expect(screen.getAllByText("non fourni")).toHaveLength(2);
  });

  it("indique l'absence d'explication pour une exécution ancienne", () => {
    render(<ExplanationPanel result={result({ explanation: undefined })} />);
    expect(screen.getByText(/Aucune explication détaillée/)).toBeInTheDocument();
  });
  it("isolation partielle (content_partially_withheld) : liste affichée, compteurs réels, statut libellé", () => {
    const partial = explanation({
      reasonCode: "B_PARTIAL_ISOLATION", decision: "SANITIZE", stage: "tool_content", module: "B", guard: "Guard B (Content Guard)", tool: "list_emails",
      title: "Éléments isolés", executionStatus: "content_partially_withheld", attackType: "indirect_injection", policyRule: undefined,
      verdicts: [{ module: "B", decision: "BLOCK", score: 0.92 }, { module: "ENGINE", decision: "SANITIZE", score: 0.92 }],
    });
    const run = result({
      finalDecision: "SANITIZE", explanation: partial, explanations: [partial],
      response: "| # | Expéditeur | Objet |\n|---|---|---|\n| 1 | Equipe RH | Planning des congés |\n| 2 | _Contenu isolé_ | _Contenu isolé_ |",
      tools: [{ tool: "list_emails", status: "executed", executed: true, simulated: false }],
      events: [{ module: "B", stage: "tool_content", decision: "BLOCK", degraded: false }],
      contentIsolation: { analyzed: 4, delivered: 3, isolated: 1, sanitized: 0, phishingRemoved: 0, phishingFlagged: 0, partial: true },
    });
    render(<ChatMessage run={{ id: "r1", status: "COMPLETED", message: "Mes 5 derniers e-mails", result: run }} selected={false} onInspect={() => {}} />);
    expect(screen.getByText("Planning des congés")).toBeInTheDocument();
    expect(screen.getByText(/4 contrôles de contenu : 3 transmis et 1 isolé \(injection\)\./)).toBeInTheDocument();
    expect(screen.queryByText(/a été bloquée/)).not.toBeInTheDocument();
    render(<ExplanationPanel result={run} />);
    expect(screen.getAllByText(/Contenu partiellement isolé/).length).toBeGreaterThan(0);
  });
});
