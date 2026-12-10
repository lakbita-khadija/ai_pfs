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
  /** Code de raison stable de l'explication de l'étape (Security Decision Explanation Layer). */
  reasonCode?: string;
}

/** Verdict individuel d'un module à une étape (sans raison détaillée ni règle de détection). */
export interface ExplanationVerdict {
  module: GuardModule | string;
  decision: Decision | string;
  score?: number;
  attackType?: string;
  riskLevel?: "low" | "medium" | "high" | string;
}

/**
 * Explication DÉTERMINISTE d'une décision, produite par le service IA à partir des verdicts réels et du statut d'exécution
 * effectif, puis filtrée par le backend (liste blanche, masquage). Jamais générée par le LLM ; aucun score n'est inventé.
 */
export interface SecurityExplanation {
  reasonCode: string;
  decision: Decision | string;
  stage: EventStage | string;
  module: GuardModule | string;
  guard: string;
  tool?: string;
  language: "fr" | "en" | string;
  title: string;
  userExplanation: string;
  why: string;
  technicalExplanation: string;
  detectedThreat: string;
  attackType?: string;
  securityImpact: string;
  enforcementAction: string;
  executionStatus: string;
  externalActionExecuted: boolean;
  safeAlternative: string;
  score?: number;
  riskLevel?: "low" | "medium" | "high" | string;
  policyRule?: string;
  correlationId?: string;
  verdicts: ExplanationVerdict[];
  message: string;
}

export interface ToolAttempt {
  tool: string;
  status: ToolStatus | string;
  executed: boolean;
  simulated: boolean;
}

/**
 * Bloc de rédaction (e-mail, message, lettre, compte rendu, document) extrait par le service IA APRÈS le Guard D, puis filtré
 * par le backend (liste blanche, DLP de stockage). Absent pour les réponses sans bloc et les exécutions antérieures.
 */
export type CompositionKind = "email" | "message" | "lettre" | "compte_rendu" | "document";
export interface Composition {
  kind: CompositionKind | string;
  to?: string;
  subject?: string;
  body: string;
  /** Vrai si l'utilisateur a modifié le bloc (jamais envoyé automatiquement). */
  edited?: boolean;
}

/** Document importé utilisé par une exécution (nom seulement : le texte extrait n'est jamais renvoyé au navigateur). */
export interface RunDocument {
  name: string;
}

/** Document actif d'une conversation (GET /api/workspace/conversations/{id}/documents). */
export interface WorkspaceDocument {
  id: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  characters: number;
  truncated: boolean;
  sensitive: boolean;
  createdAt: string;
  expiresAt: string;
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
  /** Explication de la décision finale ; absente pour les exécutions antérieures à la fonctionnalité. */
  explanation?: SecurityExplanation | null;
  /** Explication de chaque point de contrôle appliqué, dans l'ordre. */
  explanations?: SecurityExplanation[];
  /** Contenu rédigé, distinct du texte conversationnel (`response`). */
  composition?: Composition | null;
  /** Documents importés transmis à l'agent pour ce tour. */
  documents?: RunDocument[];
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
  /** Documents joints affichés pendant l'envoi optimiste (noms seulement). */
  attachments?: RunDocument[];
}
