package ma.agentshield.approvals;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import ma.agentshield.events.SecretMasker;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Cycle des approbations. AS-S2-028 : creation d'une demande EN ATTENTE pour une action CONFIRM, liee a l'empreinte
 * SHA-256 des parametres EXACTS (JSON canonique a cles triees). La decision (approve / reject) vient au Sprint 3 et
 * devra reverifier cette empreinte.
 */
@Service
public class ApprovalService {

    private final ApprovalRepository approvals;
    private final ApprovalProperties properties;
    private final SecretMasker masker;
    private final ObjectMapper canonical;
    private final Clock clock;
    private ma.agentshield.notifications.NotificationService notifications;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setNotifications(ma.agentshield.notifications.NotificationService notifications) {
        this.notifications = notifications;
    }

    public ApprovalService(ApprovalRepository approvals, ApprovalProperties properties, SecretMasker masker,
            ObjectMapper mapper, Clock clock) {
        this.clock = clock;
        this.approvals = approvals;
        this.properties = properties;
        this.masker = masker;
        this.canonical = mapper.copy().configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);
    }

    /**
     * Cree une approbation PENDING. L'empreinte porte sur les parametres exacts ; seule leur copie affichable
     * ({@code parameters_json}) est masquee. Un second appel pour le meme evenement est refuse.
     */
    @Transactional
    public Approval createPending(String toolName, Map<String, Object> parameters, String riskLevel, String reason,
            UUID simulationId, UUID eventId) {
        return createPending(toolName, parameters, riskLevel, reason, simulationId, eventId, null, null, null);
    }

    /**
     * Variante Workspace : la demande est liee a son demandeur, a sa conversation et au tour d'origine. Un tour n'a jamais deux
     * demandes en attente (index unique partiel) : un second appel concurrent echoue avec {@link DuplicateApprovalException}.
     */
    @Transactional
    public Approval createPending(String toolName, Map<String, Object> parameters, String riskLevel, String reason,
            UUID simulationId, UUID eventId, UUID requestedBy, UUID conversationId, UUID runId) {
        if (eventId != null && approvals.existsByEventId(eventId)) {
            throw new DuplicateApprovalException("Une approbation existe deja pour cet evenement.");
        }
        String json = canonicalJson(parameters);
        Approval approval = new Approval(toolName, sha256(json), riskLevel, reason, clock.instant().plus(properties.ttl()));
        approval.setParametersJson(storedParameters(toolName, parameters, json));
        approval.setSimulationId(simulationId);
        approval.setEventId(eventId);
        approval.setRequestedBy(requestedBy);
        approval.setConversationId(conversationId);
        approval.setRunId(runId);
        try {
            Approval saved = approvals.saveAndFlush(approval);
            if (notifications != null && simulationId == null && (requestedBy != null || conversationId != null)) {
                // Action du Workspace ou reponse automatique : approbateurs (RBAC) et demandeur notifies, apres validation.
                notifications.notifyRolesAfterCommit(java.util.List.of("APPROVER", "ADMIN"),
                        ma.agentshield.notifications.NotificationService.Notice.of("approval_required", "warning",
                                "Action a approuver : " + ToolLabels.label(toolName), "approval:" + saved.getId() + ":required")
                                .body("Risque " + riskLevel + ". " + (reason == null ? "" : reason)).link("approval", saved.getId()), requestedBy);
            }
            return saved;
        } catch (DataIntegrityViolationException e) {
            throw new DuplicateApprovalException("Une approbation existe deja pour cet evenement.");
        }
    }

    /** Annule les demandes encore en attente d'un brouillon modifie (l'approbation ne vaut que pour le contenu exact). */
    @Transactional
    public int cancelPendingForRun(UUID runId) {
        return approvals.cancelPendingForRun(runId, clock.instant(), ApprovalStatus.PENDING, ApprovalStatus.CANCELLED);
    }

    /** JSON canonique : cles triees a tous les niveaux, sans espaces. {@code null} equivaut a un objet vide. */
    /** Identifiants techniques de l'importation d'un document : jamais des donnees personnelles, jamais masques. */
    private static final java.util.Set<String> UPLOAD_TECHNICAL_KEYS = java.util.Set.of("attachment_id", "sha256", "folder_id",
            "mime_type", "size_bytes");

    /**
     * Copie conservee des parametres (DLP de stockage). Pour l'importation d'un document, les identifiants techniques (empreinte
     * SHA-256, identifiants) ne sont pas soumis au masquage : une suite de chiffres d'une empreinte hexadecimale ressemble parfois a
     * un numero de carte, et l'empreinte masquee rendrait l'action impossible a verifier. Les autres valeurs restent masquees.
     */
    String storedParameters(String toolName, Map<String, Object> parameters, String json) {
        if (!"upload_attachment_to_drive".equals(toolName) || parameters == null) {
            return masker.mask(json);
        }
        Map<String, Object> copy = new java.util.LinkedHashMap<>();
        parameters.forEach((k, v) -> copy.put(k, !UPLOAD_TECHNICAL_KEYS.contains(k) && v instanceof String s ? masker.mask(s) : v));
        return canonicalJson(copy);
    }

    public String canonicalJson(Map<String, Object> parameters) {
        try {
            return canonical.writeValueAsString(parameters == null ? Map.of() : parameters);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Parametres non serialisables.", e);
        }
    }

    public String fingerprint(Map<String, Object> parameters) {
        return sha256(canonicalJson(parameters));
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
