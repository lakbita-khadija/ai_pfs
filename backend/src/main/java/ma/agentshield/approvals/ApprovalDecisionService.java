package ma.agentshield.approvals;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import ma.agentshield.auditlog.AuditLogService;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.events.SecretMasker;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.integration.AiServiceException;
import ma.agentshield.integration.CorrelationIds;
import ma.agentshield.integration.ResumeRefusedException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Decision humaine sur une action CONFIRM (AS-S3-013, F08). Une action n'est reprise que si : la demande existe, elle
 * est encore en attente et non expiree, l'empreinte lue par l'approbateur est celle enregistree, les parametres
 * conserves correspondent encore a cette empreinte, et UNE SEULE decision a reussi (prise en charge atomique).
 * Aucun appel de reprise n'est fait pour un refus. Jamais de parametres ni de secret dans les journaux.
 */
@Service
public class ApprovalDecisionService {

    private static final Logger log = LoggerFactory.getLogger(ApprovalDecisionService.class);

    private final ApprovalRepository approvals;
    private final ApprovalService approvalService;
    private final ApprovalReadService reads;
    private final UserAccountRepository users;
    private final ApprovalSimulations simulations;
    private final AiServiceClient ai;
    private final SecretMasker masker;
    private final ObjectMapper mapper;
    private final Clock clock;
    private AuditLogService audit;

    /** Journal d'audit des decisions (facultatif pour les tests unitaires qui construisent le service a la main). */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setAudit(AuditLogService audit) {
        this.audit = audit;
    }

    private void trace(String username, String action, String outcome, UUID id, String detailKey, Object detail) {
        if (audit != null) {
            audit.record(AuditLogService.Entry.of(username, action, outcome).resource("approval", id)
                    .details(detailKey == null ? null : Map.of(detailKey, detail)));
        }
    }

    public ApprovalDecisionService(ApprovalRepository approvals, ApprovalService approvalService,
            ApprovalReadService reads, UserAccountRepository users, ApprovalSimulations simulations,
            AiServiceClient ai, SecretMasker masker, ObjectMapper mapper, Clock clock) {
        this.approvals = approvals;
        this.approvalService = approvalService;
        this.reads = reads;
        this.users = users;
        this.simulations = simulations;
        this.ai = ai;
        this.masker = masker;
        this.mapper = mapper;
        this.clock = clock;
    }

    public ApprovalView approve(UUID id, String parametersHash, String comment, String username) {
        return decide(id, true, parametersHash, comment, username);
    }

    public ApprovalView reject(UUID id, String parametersHash, String comment, String username) {
        return decide(id, false, parametersHash, comment, username);
    }

    @org.springframework.transaction.annotation.Transactional
    public ApprovalView revise(UUID id, String hash, String subject, String body, String username) {
        users.findByUsername(username).orElseThrow(() -> new AccessDeniedException("Compte inconnu"));
        Approval a = approvals.findById(id).orElseThrow(ApprovalController::notFound);
        Instant now = clock.instant();
        if (ApprovalReadService.effectiveStatus(a, now) != ApprovalStatus.PENDING || !a.getParametersHash().equals(hash)
                || !"send_email".equals(a.getToolName()) || a.getSimulationId() != null) {
            throw conflict("Demande non modifiable ou version obsolete.");
        }
        Map<String, Object> previous = verifiedArguments(a);
        Map<String, Object> next = new java.util.HashMap<>(previous);
        next.put("subject", subject);
        next.put("body", body);
        String json = approvalService.canonicalJson(next);
        if (!json.equals(masker.mask(json))) throw conflict("Contenu non conservable sans masquage.");
        String nextHash = approvalService.fingerprint(next);
        if (nextHash.equals(hash)) return reads.find(id).orElseThrow(ApprovalController::notFound);
        // CAS obtains the database row lock before contacting Python. Failure rolls back the DB update.
        if (approvals.reviseVersion(id, json, nextHash, hash, now, ApprovalStatus.PENDING) != 1)
            throw conflict("Version obsolete.");
        String correlation = CorrelationIds.newId();
        try {
            ai.reviseApproval(id.toString(), a.getToolName(), previous, next, correlation);
        } catch (AiServiceException e) {
            throw conflict("Revision non confirmee. Ne pas approuver; recreer la demande si necessaire.");
        }
        log.info("Approbation revisee id={} par={} correlationId={}", id, username, correlation);
        trace(username, "APPROVAL_REVISED", "SUCCESS", id, "tool", a.getToolName());
        return reads.find(id).orElseThrow(ApprovalController::notFound);
    }

    private ApprovalView decide(UUID id, boolean approve, String parametersHash, String comment, String username) {
        UUID approver = users.findByUsername(username).map(u -> u.getId())
                .orElseThrow(() -> new AccessDeniedException("Compte inconnu"));
        Approval approval = approvals.findById(id).orElseThrow(ApprovalController::notFound);
        Instant now = clock.instant();

        ApprovalStatus effective = ApprovalReadService.effectiveStatus(approval, now);
        if (effective == ApprovalStatus.EXPIRED) {
            throw conflict("Demande expiree.");
        }
        if (effective != ApprovalStatus.PENDING) {
            throw conflict("Demande deja traitee.");
        }
        if (!MessageDigest.isEqual(approval.getParametersHash().getBytes(StandardCharsets.UTF_8),
                parametersHash.getBytes(StandardCharsets.UTF_8))) {
            throw conflict("Empreinte des parametres differente.");
        }
        Map<String, Object> arguments = null;
        if (approve) {
            arguments = verifiedArguments(approval);
        }

        String safeComment = comment == null ? null : masker.mask(comment);
        ApprovalStatus target = approve ? ApprovalStatus.APPROVED : ApprovalStatus.REJECTED;
        if (approvals.claimVersion(id, target, approver, now, safeComment, ApprovalStatus.PENDING, parametersHash) == 0) {
            throw conflict("Demande deja traitee ou expiree.");
        }

        if (approve) {
            String correlationId = CorrelationIds.newId();
            // Une seule execution : seul l'appel qui fait passer NOT_STARTED -> EXECUTING reprend l'action.
            if (approvals.markExecuting(id, ApprovalStatus.APPROVED, ExecutionStatus.NOT_STARTED, ExecutionStatus.EXECUTING) != 1) {
                throw conflict("Execution deja en cours ou terminee.");
            }
            try {
                var result = ai.resumeApproval(id.toString(), approval.getToolName(), arguments, correlationId);
                ExecutionStatus outcome = executionOf(result);
                approvals.recordExecution(id, outcome, executionDetail(outcome, result), clock.instant(), ExecutionStatus.EXECUTING);
                trace(username, "APPROVAL_APPROVED", "SUCCESS", id, "tool", approval.getToolName());
                // Resultat REEL de l'outil, distinct de la decision humaine : jamais de succes avant la confirmation de l'outil.
                trace(AuditLogService.SYSTEM, "ACTION_" + outcome.name(), outcome == ExecutionStatus.EXECUTED ? "SUCCESS" : "FAILURE", id,
                        "tool", approval.getToolName());
                log.info("Approbation reprise id={} par={} correlationId={} verdict={} execution={}", id, username, correlationId,
                        result.verdict() == null ? "?" : result.verdict().path("decision").asText("?"), outcome);
            } catch (AiServiceException e) {
                approvals.resetExecution(id, ExecutionStatus.EXECUTING, ExecutionStatus.NOT_STARTED);
                approvals.release(id, approver, ApprovalStatus.PENDING, ApprovalStatus.APPROVED);
                trace(username, "APPROVAL_APPROVED", "FAILURE", id, "reason", "Service IA indisponible : demande remise en attente");
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, AiServiceException.GENERIC_MESSAGE);
            } catch (ResumeRefusedException e) {
                // Action inconnue du service IA (redemarrage, expiration, deja reprise) ou parametres differents : rien n'a ete
                // execute. La demande n'est PAS remise en attente (une nouvelle approbation ne pourrait pas aboutir) : echec visible.
                approvals.recordExecution(id, ExecutionStatus.FAILED,
                        "Action introuvable ou parametres differents cote service IA : rien n'a ete execute. Recreez la demande.",
                        clock.instant(), ExecutionStatus.EXECUTING);
                trace(username, "APPROVAL_APPROVED", "SUCCESS", id, "tool", approval.getToolName());
                trace(AuditLogService.SYSTEM, "ACTION_FAILED", "FAILURE", id, "reason", "Reprise refusee par le service IA");
                throw conflict("Le service IA refuse la reprise : action expiree, deja reprise ou parametres differents. Rien n'a ete execute.");
            }
        } else {
            log.info("Approbation refusee id={} par={}", id, username);
            trace(username, "APPROVAL_REJECTED", "SUCCESS", id, "tool", approval.getToolName());
        }
        simulations.complete(approval.getSimulationId(), now);
        return reads.find(id).orElseThrow(ApprovalController::notFound);
    }

    /** Statut REEL de l'outil (contrat interne : executed | error | blocked | refused | pending). Inconnu : echec. */
    static ExecutionStatus executionOf(ma.agentshield.integration.ResumeResponse result) {
        Object status = result.result() == null ? null : result.result().get("status");
        Object executed = result.result() == null ? null : result.result().get("executed");
        if ("executed".equals(status) && Boolean.TRUE.equals(executed)) return ExecutionStatus.EXECUTED;
        if ("blocked".equals(status) || "refused".equals(status)) return ExecutionStatus.BLOCKED;
        return ExecutionStatus.FAILED;
    }

    private String executionDetail(ExecutionStatus outcome, ma.agentshield.integration.ResumeResponse result) {
        return switch (outcome) {
            case EXECUTED -> Boolean.TRUE.equals(result.result().get("simulated")) ? "Action executee (outil simule)." : "Action executee.";
            case BLOCKED -> "Action refusee par la politique de securite au moment de l'execution.";
            default -> "Echec technique de l'outil : aucune action confirmee.";
        };
    }

    /** Parametres a renvoyer au service : la copie stockee doit redonner EXACTEMENT l'empreinte enregistree. */
    private Map<String, Object> verifiedArguments(Approval approval) {
        Map<String, Object> stored;
        try {
            stored = approval.getParametersJson() == null ? Map.of()
                    : mapper.readValue(approval.getParametersJson(), new TypeReference<Map<String, Object>>() { });
        } catch (Exception e) {
            throw conflict("Parametres non verifiables.");
        }
        if (!approvalService.fingerprint(stored).equals(approval.getParametersHash())) {
            // Copie masquee ou alteree : on ne reprend JAMAIS une action dont on ne peut pas prouver les parametres.
            throw conflict("Parametres non verifiables.");
        }
        return stored;
    }

    private static ResponseStatusException conflict(String message) {
        return new ResponseStatusException(HttpStatus.CONFLICT, message);
    }
}
