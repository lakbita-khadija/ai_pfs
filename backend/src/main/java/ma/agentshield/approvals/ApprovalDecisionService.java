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
import ma.agentshield.auth.UserAccount;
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
 * Separation des taches ({@link ApprovalPolicy}) : ni le demandeur ni un auteur du contenu n'approuve, meme ADMIN (il peut retirer sa demande).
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
    private final ApprovalPolicy policy;
    private AuditLogService audit;
    private ma.agentshield.notifications.NotificationService notifications;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setNotifications(ma.agentshield.notifications.NotificationService notifications) {
        this.notifications = notifications;
    }

    /**
     * Notifie le demandeur (et, pour une action Workspace sans demandeur, les administrateurs) du resultat REEL : approuvee, executee
     * (confirmation de l'outil), refusee ou en echec. Jamais « executee » sans confirmation du connecteur.
     */
    private void notifyOutcome(Approval a, String state, String detail) {
        if (notifications == null || a.getSimulationId() != null || (a.getRequestedBy() == null && a.getConversationId() == null)) {
            return;
        }
        String label = ToolLabels.label(a.getToolName());
        var n = switch (state) {
            case "approved" -> ma.agentshield.notifications.NotificationService.Notice.of("approval_approved", "info", "Action approuvee : " + label,
                    "approval:" + a.getId() + ":approved");
            case "executed" -> ma.agentshield.notifications.NotificationService.Notice.of(
                    UPLOAD_TOOL.equals(a.getToolName()) || "save_attachment_to_drive".equals(a.getToolName()) ? "document_success" : "action_executed",
                    "success", "Action executee : " + label, "approval:" + a.getId() + ":executed");
            case "rejected" -> ma.agentshield.notifications.NotificationService.Notice.of("approval_rejected", "info", "Action refusee : " + label,
                    "approval:" + a.getId() + ":rejected");
            default -> ma.agentshield.notifications.NotificationService.Notice.of("action_failed", "critical", "Action non executee : " + label,
                    "approval:" + a.getId() + ":failed");
        };
        if (detail != null && !detail.isBlank()) {
            n = n.body(detail);
        }
        n = n.link("approval", a.getId());
        if (a.getRequestedBy() != null) {
            notifications.notifyUsers(java.util.List.of(a.getRequestedBy()), n);
        } else {
            notifications.notifyRoles(java.util.List.of("ADMIN"), n);
        }
    }

    /** Journal d'audit des decisions (facultatif pour les tests unitaires qui construisent le service a la main). */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setAudit(AuditLogService audit) {
        this.audit = audit;
    }

    /** Documents joints du Workspace (octets d'origine) : facultatif pour les tests unitaires construits a la main. */
    private ma.agentshield.workspace.WorkspaceDocumentStore documents;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setDocuments(ma.agentshield.workspace.WorkspaceDocumentStore documents) {
        this.documents = documents;
    }

    static final String UPLOAD_TOOL = "upload_attachment_to_drive";
    static final String ATTACHMENT_MISSING = "Piece jointe expiree ou retiree de la conversation : aucun fichier n'a ete importe. "
            + "Joignez de nouveau le document puis renouvelez la demande.";

    /**
     * Octets ORIGINAUX de la piece jointe a importer : document du DEMANDEUR, dans la conversation de la demande, encore actif, et
     * dont le SHA-256 est exactement celui approuve. Sinon {@code null} (rien n'est importe).
     */
    byte[] attachmentFor(Approval approval, Map<String, Object> arguments) {
        if (documents == null || arguments == null) {
            return null;
        }
        UUID id;
        try {
            id = UUID.fromString(String.valueOf(arguments.get("attachment_id")));
        } catch (IllegalArgumentException e) {
            return null;
        }
        var doc = documents.findForApproval(approval.getRequestedBy(), approval.getConversationId(), id).orElse(null);
        if (doc == null || !doc.hasContent()) {
            return null;
        }
        Object expected = arguments.get("sha256");
        if (!(expected instanceof String sha) || !MessageDigest.isEqual(sha.getBytes(StandardCharsets.UTF_8),
                doc.sha256().getBytes(StandardCharsets.UTF_8))) {
            return null;
        }
        return doc.content();
    }

    private void trace(String username, String action, String outcome, UUID id, String detailKey, Object detail) {
        if (audit != null) {
            audit.record(AuditLogService.Entry.of(username, action, outcome).resource("approval", id)
                    .details(detailKey == null ? null : Map.of(detailKey, detail)));
        }
    }

    /** Decision acceptee : l'acteur est l'approbateur, {@code requester} le demandeur ; les deux identites restent distinctes. */
    private void traceDecision(String username, String action, Approval approval) {
        if (audit != null) {
            audit.record(AuditLogService.Entry.of(username, action, "SUCCESS").resource("approval", approval.getId())
                    .details(Map.of("tool", approval.getToolName(), "requester", requester(approval))));
        }
    }

    /** Tentative refusee (auto-approbation, rejeu, expiration, compte non habilite) : toujours tracee, sans aucun parametre. */
    private void denied(String action, String username, Approval approval, String reason) {
        if (audit != null) {
            audit.record(AuditLogService.Entry.of(username, action, "DENIED").resource("approval", approval.getId())
                    .details(Map.of("tool", approval.getToolName(), "requester", requester(approval), "reason", reason)));
        }
    }

    private String requester(Approval approval) {
        return approval.getRequestedBy() == null ? "inconnu"
                : users.findById(approval.getRequestedBy()).map(UserAccount::getUsername).orElse("inconnu");
    }

    private void requireDecider(UserAccount account, Approval approval) {
        if (!ApprovalPolicy.mayDecide(account)) {
            denied("APPROVAL_UNAUTHORIZED", account.getUsername(), approval, ApprovalPolicy.Block.NOT_AUTHORIZED.name());
            throw new AccessDeniedException("Compte non habilite");
        }
    }

    public ApprovalDecisionService(ApprovalRepository approvals, ApprovalService approvalService,
            ApprovalReadService reads, UserAccountRepository users, ApprovalSimulations simulations,
            AiServiceClient ai, SecretMasker masker, ObjectMapper mapper, Clock clock, ApprovalPolicy policy) {
        this.approvals = approvals;
        this.approvalService = approvalService;
        this.reads = reads;
        this.users = users;
        this.simulations = simulations;
        this.ai = ai;
        this.masker = masker;
        this.mapper = mapper;
        this.clock = clock;
        this.policy = policy;
    }

    public ApprovalView approve(UUID id, String parametersHash, String comment, String username) {
        return decide(id, true, parametersHash, comment, username);
    }

    public ApprovalView reject(UUID id, String parametersHash, String comment, String username) {
        return decide(id, false, parametersHash, comment, username);
    }

    @org.springframework.transaction.annotation.Transactional
    public ApprovalView revise(UUID id, String hash, String subject, String body, String username) {
        UserAccount author = users.findByUsername(username).orElseThrow(() -> new AccessDeniedException("Compte inconnu"));
        Approval a = approvals.findById(id).orElseThrow(ApprovalController::notFound);
        requireDecider(author, a);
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
        policy.recordRevision(id, author.getId(), hash, nextHash); // annulee avec la revision si le service IA la refuse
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
        UserAccount account = users.findByUsername(username).orElseThrow(() -> new AccessDeniedException("Compte inconnu"));
        UUID approver = account.getId();
        Approval approval = approvals.findById(id).orElseThrow(ApprovalController::notFound);
        requireDecider(account, approval);
        Instant now = clock.instant();

        ApprovalStatus effective = ApprovalReadService.effectiveStatus(approval, now);
        if (effective == ApprovalStatus.EXPIRED) {
            denied("APPROVAL_DECISION_DENIED", username, approval, "EXPIRED");
            throw conflict("Demande expiree.");
        }
        if (effective != ApprovalStatus.PENDING) {
            denied("APPROVAL_REPLAY_DENIED", username, approval, effective.name());
            throw conflict("Demande deja traitee.");
        }
        if (!MessageDigest.isEqual(approval.getParametersHash().getBytes(StandardCharsets.UTF_8),
                parametersHash.getBytes(StandardCharsets.UTF_8))) {
            denied("APPROVAL_DECISION_DENIED", username, approval, "PARAMETERS_CHANGED");
            throw conflict("Empreinte des parametres differente.");
        }
        Map<String, Object> arguments = null;
        if (approve) {
            ApprovalPolicy.Block block = policy.blockFor(approval, account).orElse(null);
            if (block != null) {
                // Demandeur inconnu : refus d'habilitation, pas une tentative d'auto-approbation.
                denied(block == ApprovalPolicy.Block.OWN_REQUEST || block == ApprovalPolicy.Block.EDITED_CONTENT
                        ? "APPROVAL_SELF_DENIED" : "APPROVAL_UNAUTHORIZED", username, approval, block.name());
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, block.message());
            }
            arguments = verifiedArguments(approval);
        }

        String safeComment = comment == null ? null : masker.mask(comment);
        ApprovalStatus target = approve ? ApprovalStatus.APPROVED : ApprovalStatus.REJECTED;
        if (approvals.claimVersion(id, target, approver, now, safeComment, ApprovalStatus.PENDING, parametersHash) == 0) {
            denied("APPROVAL_REPLAY_DENIED", username, approval, "CONCURRENT_DECISION");
            throw conflict("Demande deja traitee ou expiree.");
        }

        if (approve) {
            String correlationId = CorrelationIds.newId();
            // Une seule execution : seul l'appel qui fait passer NOT_STARTED -> EXECUTING reprend l'action.
            if (approvals.markExecuting(id, ApprovalStatus.APPROVED, ExecutionStatus.NOT_STARTED, ExecutionStatus.EXECUTING) != 1) {
                throw conflict("Execution deja en cours ou terminee.");
            }
            byte[] attachment = null;
            if (UPLOAD_TOOL.equals(approval.getToolName())) {
                attachment = attachmentFor(approval, arguments);
                if (attachment == null) {
                    // Jamais d'appel au service sans le fichier original : echec visible, rien n'est importe.
                    approvals.recordExecution(id, ExecutionStatus.FAILED, ATTACHMENT_MISSING, clock.instant(), ExecutionStatus.EXECUTING);
                    notifyOutcome(approval, "failed", ATTACHMENT_MISSING);
                    traceDecision(username, "APPROVAL_APPROVED", approval);
                    trace(AuditLogService.SYSTEM, "ACTION_FAILED", "FAILURE", id, "reason", "Piece jointe indisponible");
                    simulations.complete(approval.getSimulationId(), now);
                    return reads.find(id).orElseThrow(ApprovalController::notFound);
                }
            }
            try {
                var result = attachment == null
                        ? ai.resumeApproval(id.toString(), approval.getToolName(), arguments, correlationId)
                        : ai.resumeApproval(id.toString(), approval.getToolName(), arguments, correlationId, attachment);
                ExecutionStatus outcome = executionOf(result);
                String detail = executionDetail(outcome, result);
                approvals.recordExecution(id, outcome, detail, clock.instant(), ExecutionStatus.EXECUTING);
                notifyOutcome(approval, "approved", null);
                notifyOutcome(approval, outcome == ExecutionStatus.EXECUTED ? "executed" : "failed", detail);
                traceDecision(username, "APPROVAL_APPROVED", approval);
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
                notifyOutcome(approval, "failed", "Action introuvable ou parametres differents cote service IA : rien n'a ete execute.");
                traceDecision(username, "APPROVAL_APPROVED", approval);
                trace(AuditLogService.SYSTEM, "ACTION_FAILED", "FAILURE", id, "reason", "Reprise refusee par le service IA");
                throw conflict("Le service IA refuse la reprise : action expiree, deja reprise ou parametres differents. Rien n'a ete execute.");
            }
        } else {
            log.info("Approbation refusee id={} par={}", id, username);
            notifyOutcome(approval, "rejected", safeComment);
            traceDecision(username, "APPROVAL_REJECTED", approval);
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

    static String executionDetail(ExecutionStatus outcome, ma.agentshield.integration.ResumeResponse result) {
        Object code = result.result() == null ? null : result.result().get("reasonCode");
        if (outcome == ExecutionStatus.EXECUTED && UPLOAD_TOOL.equals(result.result().get("tool"))) {
            return uploadDetail(result);
        }
        if (outcome == ExecutionStatus.BLOCKED && "ENGINE_CONTENT_FORBIDDEN".equals(code)) {
            return "Document refuse : il contient un secret critique (mot de passe, cle API ou jeton). Aucun fichier n'a ete importe.";
        }
        if (outcome == ExecutionStatus.FAILED && UPLOAD_TOOL.equals(result.result() == null ? null : result.result().get("tool"))) {
            return "Importation non confirmee par Google Drive (fichier modifie, dossier change, document refuse ou erreur de l'API) : "
                    + "aucun fichier n'est considere comme importe.";
        }
        if (outcome == ExecutionStatus.EXECUTED && "reply_email".equals(result.result().get("tool")) && !Boolean.TRUE.equals(result.result().get("simulated"))
                && result.result().get("output") instanceof Map<?, ?> out && out.get("id") instanceof String gmailId && gmailId.matches("[A-Za-z0-9_-]{1,64}")) {
            // Confirmation REELLE de Gmail : identifiant du message envoye dans le fil d'origine.
            return "Reponse envoyee par Gmail dans le fil d'origine (message " + gmailId + ").";
        }
        return switch (outcome) {
            case EXECUTED -> Boolean.TRUE.equals(result.result().get("simulated")) ? "Action executee (outil simule)." : "Action executee.";
            case BLOCKED -> "ENGINE_RECIPIENT_NOT_ALLOWLISTED".equals(code)
                    // Raison EXACTE (code stable du service IA, jamais un texte libre) : le destinataire n'est pas autorise.
                    ? "Destinataire non autorise : l'adresse ne figure pas dans la liste d'envoi autorisee (AGENT_SEND_ALLOWLIST). Rien n'a ete envoye."
                    : "Action refusee par la politique de securite au moment de l'execution.";
            default -> "Echec technique de l'outil : aucune action confirmee.";
        };
    }

    /** Resultat REEL de Drive : nom et lien du fichier cree (lien Google uniquement, borne a la colonne de 300 caracteres). */
    static String uploadDetail(ma.agentshield.integration.ResumeResponse result) {
        Object out = result.result().get("output");
        String name = null, link = null;
        boolean verified = false;
        if (out instanceof Map<?, ?> m) {
            name = m.get("name") instanceof String s ? s.replaceAll("[\\p{Cntrl}]", "") : null;
            link = m.get("webViewLink") instanceof String s && s.matches("https://(drive|docs)\\.google\\.com/[A-Za-z0-9/_?=&.-]{1,160}") ? s : null;
            verified = Boolean.TRUE.equals(m.get("sha256Verified"));
        }
        if (Boolean.TRUE.equals(result.result().get("simulated"))) {
            return "Document importe (outil simule).";
        }
        String text = "Document importe dans Google Drive" + (name == null ? "" : " : " + (name.length() > 80 ? name.substring(0, 80) : name))
                + (verified ? " (SHA-256 verifie)" : "") + "." + (link == null ? "" : " " + link);
        return text.length() > 300 ? text.substring(0, 300) : text;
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
