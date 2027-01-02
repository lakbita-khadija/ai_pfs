package ma.agentshield.approvals;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Demande de validation telle qu'exposee au frontend (contrat : Approval). {@code parameters} est TOUJOURS masque ;
 * {@code status} est le statut effectif (une demande en attente dont le delai est depasse est vue comme EXPIRED).
 */
public record ApprovalView(String id, ApprovalStatus status, String toolName, String riskLevel, String reason,
        String parametersHash, Map<String, Object> parameters, String simulationId, Instant createdAt,
        Instant expiresAt, Instant decidedAt, String decidedBy, ExecutionStatus executionStatus, String executionDetail,
        Instant executedAt, String requestedBy, String decisionReason, Boolean ownRequest, ApprovalPolicy.Block approvalBlock,
        String initialRequest, List<ApprovalContext.Alert> guardAlerts,
        List<ApprovalContext.Alert> guardDecisions, Boolean fromDraft) {

    /** Detail pour un compte donne. Informatif : le backend reverifie tout a la decision. */
    ApprovalView detail(boolean own, ApprovalPolicy.Block block, ApprovalContext.View context) {
        return new ApprovalView(id, status, toolName, riskLevel, reason, parametersHash, parameters, simulationId, createdAt, expiresAt,
                decidedAt, decidedBy, executionStatus, executionDetail, executedAt, requestedBy, decisionReason, own, block,
                context.initialRequest(), context.decisions().stream().filter(d -> !"ALLOW".equals(d.decision())).toList(),
                context.decisions(), context.fromDraft());
    }
}
