package ma.agentshield.approvals;

import java.time.Instant;
import java.util.Map;

/**
 * Demande de validation telle qu'exposee au frontend (contrat : Approval). {@code parameters} est TOUJOURS masque ;
 * {@code status} est le statut effectif (une demande en attente dont le delai est depasse est vue comme EXPIRED).
 */
public record ApprovalView(String id, ApprovalStatus status, String toolName, String riskLevel, String reason,
        String parametersHash, Map<String, Object> parameters, String simulationId, Instant createdAt,
        Instant expiresAt, Instant decidedAt, String decidedBy, ExecutionStatus executionStatus, String executionDetail,
        Instant executedAt, String requestedBy) {
}
