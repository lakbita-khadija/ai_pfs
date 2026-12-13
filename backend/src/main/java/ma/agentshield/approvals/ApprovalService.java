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
        approval.setParametersJson(masker.mask(json));
        approval.setSimulationId(simulationId);
        approval.setEventId(eventId);
        approval.setRequestedBy(requestedBy);
        approval.setConversationId(conversationId);
        approval.setRunId(runId);
        try {
            return approvals.saveAndFlush(approval);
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
