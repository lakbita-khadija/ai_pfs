/**
 * Types de l'API /api/workspace (contrat réel du backend : WorkspaceController).
 * Tout ce que l'API n'expose pas (règle déclenchée, motif détaillé, paramètres d'outil, latence d'outil,
 * fournisseur du modèle) est ABSENT de ces types : l'interface ne l'invente jamais.
 */
export type Decision = "ALLOW" | "SANITIZE" | "CONFIRM" | "BLOCK";
export type GuardModule = "A" | "B" | "C" | "D" | "ENGINE";
export type EventStage = "input" | "tool_call" | "tool_content" | "final_response" | "unknown";
export type ToolStatus = "executed" | "blocked" | "refused" | "pending" | "error" | "skipped";
export type RunStatus = "RUNNING" | "COMPLETED" | "FAILED" | "REVIEW_REQUIRED" | string;

export interface Conversation {
  id: string;
  title: string;
  createdAt?: string | number | null;
  /** Champ optionnel : non fourni par le backend actuel, utilisé s'il apparaît. */
  lastDecision?: Decision | null;
}

export interface GuardEvent {
  module: GuardModule | string;
  stage: EventStage | string;
  decision: Decision | string;
  score?: number;
  riskLevel?: "low" | "medium" | "high" | string;
  attackType?: string;
  latencyMs?: number;
  degraded: boolean;
}

export interface ToolAttempt {
  tool: string;
  status: ToolStatus | string;
  executed: boolean;
  simulated: boolean;
}

export interface RunResult {
  correlationId: string;
  finalDecision: Decision | string;
  totalMs: number;
  halted: string;
  response: string;
  events: GuardEvent[];
  tools: ToolAttempt[];
  /** Action suspendue en attente de validation humaine (Approval Center) ; absente si rien n'attend. */
  pendingAction?: PendingAction | null;
}

export interface PendingAction {
  approvalId: string;
  tool: string;
  riskLevel?: "low" | "medium" | "high" | string;
}

export interface Run {
  id: string;
  status: RunStatus;
  message: string;
  result: RunResult | null;
  /** Vrai pour le tour affiché de façon optimiste, avant la réponse du serveur. */
  pending?: boolean;
}
