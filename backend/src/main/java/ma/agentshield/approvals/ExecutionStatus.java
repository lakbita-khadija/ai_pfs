package ma.agentshield.approvals;

/** Resultat REEL de l'action apres approbation (distinct de la decision humaine). */
public enum ExecutionStatus {
    NOT_STARTED,
    EXECUTING,
    EXECUTED,
    FAILED,
    BLOCKED
}
