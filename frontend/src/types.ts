/**
 * Types de l'API consommée par l'interface.
 * Contrat PROVISOIRE : à aligner sur l'OpenAPI d'É3 (AS-S1-004). Toute valeur peut être `null`
 * (donnée absente) ; l'interface n'invente jamais de valeur de remplacement.
 */
export type Decision = "ALLOW" | "SANITIZE" | "CONFIRM" | "BLOCK";
export type Severity = "low" | "medium" | "high";
export type AttackType = "direct_injection" | "indirect_injection" | "data_leak" | "tool_abuse" | "phishing" | "none";

export interface SessionUser {
  username: string;
  role: "ADMIN" | "ANALYST" | "APPROVER" | string;
  email?: string | null;
  /** Pages et actions autorisées (backend : Permissions). Absent sur une ancienne session : repli sur le rôle. */
  permissions?: string[];
}



export type ServiceState = "UP" | "DOWN" | "DEGRADED";
export interface ServiceHealth {
  name: string;
  status: ServiceState;
  detail?: string | null;
  /** Nom du modèle LLM configuré (service IA uniquement, LLM réel) : jamais de clé ni d'URL. */
  model?: string | null;
}
export interface SystemHealth {
  services: ServiceHealth[];
}


export interface PolicyView {
  thresholds?: Record<string, number>;
  tools?: Record<string, Record<string, unknown>>;
  output?: Record<string, unknown>;
}

/** Fichier de résultat mesuré (voir ai-service/evaluation/results.schema.json). */
export interface ConfusionMatrix { tp: number; fp: number; tn: number; fn: number }
export interface LatencySummary { n: number; mean: number | null; p50: number | null; p95: number | null; max: number | null }
export interface MeasuredResult {
  name: string;
  kind: "detection" | "benchmark" | "ablation" | "threshold_tuning" | "attack_run";
  split: "validation" | "test";
  status: "preliminary" | "official";
  generatedAt: string;
  commit: string;
  dirty: boolean;
  seed: number;
  config: { agent?: string; simulated?: boolean; configuration?: string; classifier?: string | null } & Record<string, unknown>;
  metrics: {
    asr?: number | null;
    taskSuccess?: number | null;
    nAttacks?: number;
    nNormal?: number;
    perFamily?: Partial<Record<AttackType, { attempted: number; succeeded: number; asr: number | null; recall: number | null }>>;
    detection?: { precision: number | null; recall: number | null; f1: number | null; fpr: number | null; confusion: ConfusionMatrix };
    precision?: number | null;
    recall?: number | null;
    f1?: number | null;
    fpr?: number | null;
    confusion?: ConfusionMatrix;
    latencyMs?: Record<string, LatencySummary> | LatencySummary;
  } & Record<string, unknown>;
  notes?: string[];
}
export interface AnalyticsMetrics {
  status: "ok" | "not_available";
  message?: string | null;
  results: (MeasuredResult & { file?: string })[];
  reports?: EvaluationReports;
  rejected?: { file: string; reason: string }[];
}

/** Événement de sécurité (GET /api/security/events). `excerpt` est toujours masqué par le backend ; absent de la liste. */
export interface SecurityEvent {
  id: string;
  timestamp: string;
  module: string;
  attackType: AttackType;
  score: number;
  riskLevel: Severity;
  decision: Decision;
  reason: string;
  correlationId?: string | null;
  simulationId?: string | null;
  toolName?: string | null;
  excerpt?: string | null;
  stage?: string | null;
  latencyMs?: number | null;
  reasonCode?: string | null;
  source?: "live" | "simulation";
}
export interface SecurityEventPage {
  items: SecurityEvent[];
  page: number;
  size: number;
  total: number;
}
export interface SecurityEventQuery {
  module: string;
  decision: string;
  attackType: string;
  riskLevel: string;
  page: number;
  size: number;
  search?: string;
  source?: "live" | "simulation" | "all" | "";
  threatsOnly?: boolean;
  from?: string;
  to?: string;
}

/** Statut d'une demande de validation humaine (contrat : ApprovalStatus). */
export type ApprovalStatus = "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED" | "CANCELLED";
/** Résultat RÉEL de l'action après approbation (distinct de la décision humaine). */
export type ExecutionStatus = "NOT_STARTED" | "EXECUTING" | "EXECUTED" | "FAILED" | "BLOCKED";

/** Demande de validation (contrat : Approval). `parameters` est toujours masqué par le backend. */
export interface Approval {
  id: string;
  status: ApprovalStatus;
  toolName: string;
  riskLevel: string;
  reason: string;
  parametersHash: string;
  parameters: Record<string, unknown> | null;
  simulationId: string | null;
  createdAt: string;
  expiresAt: string;
  decidedAt: string | null;
  decidedBy: string | null;
  executionStatus?: ExecutionStatus;
  executionDetail?: string | null;
  executedAt?: string | null;
  requestedBy?: string | null;
  decisionReason?: string | null;
  /** Détail uniquement, calculé par le backend pour le compte connecté (il revérifie tout à la décision). */
  ownRequest?: boolean | null;
  approvalBlock?: ApprovalBlock | null;
  initialRequest?: string | null;
  guardAlerts?: GuardAlert[] | null;
  /** Toutes les décisions des Guards et du moteur, ALLOW compris. */
  guardDecisions?: GuardAlert[] | null;
  /** L'envoi vient du bouton « Envoyer » d'un brouillon : `initialRequest` est alors la demande qui a produit ce brouillon. */
  fromDraft?: boolean | null;
}

export type ApprovalBlock = "OWN_REQUEST" | "EDITED_CONTENT" | "UNKNOWN_REQUESTER" | "NOT_AUTHORIZED";
export interface GuardAlert { module: string; stage: string | null; decision: string; attackType: string | null; riskLevel: string | null; reasonCode: string | null }

export interface ApprovalPage {
  items: Approval[];
  page: number;
  size: number;
  total: number;
}

/* ------------------------------------------------------------------ finalisation premium */
export type Range = "24h" | "7d" | "30d" | "custom";
export type DecisionCounts = Record<Decision, number>;

export interface DashboardKpis {
  analyzedRequests: number;
  threats: number;
  blocked: number;
  sanitized: number;
  confirm: number;
  allowed: number;
  suspiciousEmails: number;
  pendingApprovals?: number;
  openIncidents?: number;
}

export interface DashboardSummary {
  period: { range: string; from: string; to: string; bucket: "hour" | "day"; timezone: string; includeSimulations: boolean };
  generatedAt: string;
  kpis: DashboardKpis;
  previous: Partial<DashboardKpis> & { available: boolean; from: string; to: string };
  timeline: { bucket: string; requests: number; threats: number; blocked: number; sanitized: number }[];
  decisions: Partial<DecisionCounts>;
  byGuard: Record<string, Partial<DecisionCounts>>;
  byCategory: Partial<Record<AttackType, number>>;
  byRisk: Partial<Record<Severity, number>>;
  latency: Record<string, { n: number; mean: number; p50: number; p95: number }>;
  reasonCodes: Record<string, { code: string; count: number }[]>;
  recent: { correlationId: string; eventId: string; timestamp: string; decision: Decision; module: string; attackType: AttackType; verdicts: number }[];
  approvals: { byStatus: Record<string, number>; byExecution: Record<string, number> };
  definitions: Record<string, string>;
}

export interface ServicesHealth extends SystemHealth {
  status?: string;
  guards?: Record<string, ServiceState>;
  ai?: {
    available?: boolean; simulated?: boolean; provider?: string | null; model?: string | null; stub?: boolean; version?: string | null;
    embeddings?: { provider: string | null; model: string | null; fallback: string | null }; policyReloadFailed?: boolean;
  };
  checkedAt?: string;
}

export type IntegrationStatus = "CONNECTED" | "NOT_VERIFIED" | "NOT_CONFIGURED" | "ERROR";
export interface Integration {
  id: "gmail" | "drive" | "calendar";
  label: string;
  enabled: boolean;
  status: IntegrationStatus;
  credentials: "present" | "missing" | "invalid" | null;
  scopes: string[];
  detail: string | null;
  checkedAt: string | null;
  latencyMs: number | null;
}
/** Compte Google utilisé par l'agent (unique pour l'instance), sans aucun secret. */
export interface GoogleAccount {
  source: "ui" | "file" | "legacy" | "disconnected" | "none";
  email: string | null;
  connectedAt: string | null;
  connectedBy: string | null;
  scopes: string[];
  connectable: boolean;
  reason: string | null;
  error: string | null;
  disconnectedAt?: string | null;
  disconnectedBy?: string | null;
  labFallback?: boolean;
}
/** Dossier Drive autorisé de l'agent ; `accessible` null tant qu'il n'est pas vérifié. */
export interface DriveFolder {
  configured: boolean;
  source: "admin" | "env" | "none";
  folderId: string | null;
  name: string | null;
  accessible: boolean | null;
  reason: string | null;
}
export interface Integrations { realTools: boolean; account?: GoogleAccount; driveFolder?: DriveFolder; items: Integration[]; restrictions: Record<string, boolean | number> }

export type IncidentStatus = "OPEN" | "INVESTIGATING" | "RESOLVED" | "CLOSED";
export interface Incident {
  id: string; title: string; severity: Severity; status: IncidentStatus; category: AttackType; eventId: string | null;
  correlationId: string | null; createdAt: string; updatedAt: string; closedAt: string | null; createdBy: string | null;
  timeline?: { id: string; kind: "NOTE" | "STATUS"; fromStatus: string | null; toStatus: string | null; body: string | null; author: string | null; timestamp: string }[];
}
export interface IncidentPage { items: Incident[]; page: number; size: number; total: number; counts: Record<IncidentStatus, number> }

export interface AuditLogEntry {
  id: string; timestamp: string; actor: string; role: string | null; action: string; resourceType: string | null; resourceId: string | null;
  outcome: "SUCCESS" | "FAILURE" | "DENIED"; decision: Decision | null; module: string | null; correlationId: string | null;
  details: Record<string, unknown> | null;
}
export interface AuditLogPage { items: AuditLogEntry[]; page: number; size: number; total: number; facets?: { actions: string[]; actors: string[] } }
export interface AuditLogQuery { search: string; actor: string; action: string; outcome: string; decision: string; from: string; to: string; page: number; size: number }

export interface ApprovalStats { decidable?: number; byStatus: Record<string, number>; byExecution: Record<string, number>; total: number }
export interface ApprovalHistoryEntry { timestamp: string; action: string; actor: string | null; outcome: string }

export interface EvaluationReports {
  guardAModels?: { file: string; generatedAt: string | null; runs: number; best?: string; maxFpr?: number; seed?: number; nTrain?: number; nTrainExternal?: number; nHeldOut?: number;
    candidates: Record<string, { n?: number; precision?: number; recall?: number; f1?: number; fpr?: number; threshold?: number; confusion?: Partial<ConfusionMatrix>; latencyMs?: Partial<LatencySummary> }> } | null;
  phishing?: { file: string; generatedAt: string | null; runs: number; best?: string; maxFpr?: number; nTrain?: number; nTrainExternal?: number; nCalibration?: number; nReport?: number; nReportExternal?: number;
    rows: Record<string, { n?: number; tp?: number; fp?: number; tn?: number; fn?: number; precision?: number; recall?: number; f1?: number; fpr?: number; threshold?: number; highThreshold?: number; officialThreshold?: number; latencyMsPerEmail?: number }>;
    history: { file: string; generatedAt: string | null; best: string; f1?: number; precision?: number; recall?: number }[] } | null;
  guardDBenchmark?: { before?: DlpBench; after?: DlpBench } | null;
  dlpPerson?: { file: string; generatedAt: string | null; detector?: string; before?: DlpSide; after?: DlpSide } | null;
}
export interface DlpBench { file: string; generatedAt: string | null; ner?: string; n?: number; recallRuleKinds?: number; recallModelKinds?: number; falsePositiveRate?: number;
  negatives?: { n?: number; falsePositives?: number }; latencyMs?: { p50?: number; p95?: number; max?: number }; perKind: Record<string, { n?: number; recall?: number; kindMatch?: number }>; misses: number }
export interface DlpSide { cases?: number; tp?: number; fp?: number; tn?: number; fn?: number; precision?: number; recall?: number; f1?: number; fpr?: number; fnr?: number;
  residual_leaks?: number; latency_ms_mean?: number; latency_ms_p95?: number; perLanguage: Record<string, { tp?: number; fp?: number; tn?: number; fn?: number }>; errorCount: number }

/** Réponses automatiques aux e-mails (GET/PUT /api/system/auto-replies). Aucune réponse n'est envoyée sans approbation humaine. */
export interface AutoReplySettings {
  enabled: boolean;
  categories: string[];
  availableCategories: string[];
  intervalMinutes: number;
  lookbackDays: number;
  instructions: string | null;
  owner: string | null;
  conversationId: string | null;
  lastScanAt: string | null;
  lastScanStatus: "OK" | "UNAVAILABLE" | "FAILED" | "RUNNING" | null;
  lastScanDetail: string | null;
  updatedBy: string | null;
  updatedAt: string | null;
  requiresApproval: true;
}
export interface AutoReplySettingsUpdate {
  enabled: boolean;
  categories: string[];
  intervalMinutes: number;
  lookbackDays: number;
  instructions: string;
}
export interface AutoReplyScanSummary {
  status: string;
  detail: string | null;
  drafted: number;
  suspicious: number;
  blocked: number;
  skipped: number;
  errors: number;
}
