package ma.agentshield.approvals;

import java.time.Instant;
import ma.agentshield.auditlog.AuditLogService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/** AS-S3-014 : passe en EXPIRED les demandes en attente dont {@code expires_at} est depasse, et libere leur simulation. */
@Service
public class ApprovalExpiryService {

    private static final Logger log = LoggerFactory.getLogger(ApprovalExpiryService.class);

    private final ApprovalRepository approvals;
    private final ApprovalSimulations simulations;
    private final AuditLogService audit;

    ApprovalExpiryService(ApprovalRepository approvals, ApprovalSimulations simulations, AuditLogService audit) {
        this.approvals = approvals;
        this.simulations = simulations;
        this.audit = audit;
    }

    /** @return nombre de demandes expirees par cet appel. {@code now} est injecte : les tests simulent l'horloge. */
    public int expireDue(Instant now) {
        int expired = 0;
        for (Approval a : approvals.findByStatusAndExpiresAtLessThanEqual(ApprovalStatus.PENDING, now)) {
            if (approvals.expire(a.getId(), now, ApprovalStatus.PENDING, ApprovalStatus.EXPIRED) == 1) {
                expired++;
                audit.record(AuditLogService.Entry.of(AuditLogService.SYSTEM, "APPROVAL_EXPIRED", "SUCCESS").resource("approval", a.getId())
                        .details(java.util.Map.of("tool", a.getToolName())));
                simulations.complete(a.getSimulationId(), now);
            }
        }
        if (expired > 0) {
            log.info("Approbations expirees : {}", expired);
        }
        return expired;
    }
}
