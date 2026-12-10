package ma.agentshield.approvals;

public enum ApprovalStatus {
    PENDING,
    APPROVED,
    REJECTED,
    EXPIRED,
    /** Le contenu soumis a ete modifie (brouillon edite) : la demande ne vaut plus pour ce contenu. */
    CANCELLED
}
