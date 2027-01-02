package ma.agentshield.approvals;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import ma.agentshield.events.SecretMasker;
import ma.agentshield.integration.ResumeResponse;
import ma.agentshield.workspace.WorkspaceDocumentStore;
import org.junit.jupiter.api.Test;

/**
 * Importation d'un document joint dans Drive (P0) : octets ORIGINAUX du demandeur, empreinte SHA-256 exacte, parametres
 * techniques verifiables, et resultat affiche uniquement a partir de la reponse reelle de Drive. Tests unitaires (sans base).
 */
class AttachmentUploadApprovalTest {

    private final WorkspaceDocumentStore store = new WorkspaceDocumentStore(Clock.systemUTC(), 60);
    private final UUID owner = UUID.randomUUID(), conversation = UUID.randomUUID();
    private final byte[] pdf = "%PDF-1.4 document de test synthetique".getBytes(StandardCharsets.UTF_8);

    private ApprovalDecisionService service() {
        var s = new ApprovalDecisionService(null, null, null, null, null, null, new SecretMasker(), new ObjectMapper(), Clock.systemUTC(), null);
        s.setDocuments(store);
        return s;
    }

    private Approval approval(UUID requestedBy, UUID conv) {
        var a = new Approval(ApprovalDecisionService.UPLOAD_TOOL, "h", "medium", "r", Instant.now().plusSeconds(600));
        a.setRequestedBy(requestedBy);
        a.setConversationId(conv);
        return a;
    }

    private Map<String, Object> args(WorkspaceDocumentStore.Document doc, String sha) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("attachment_id", doc.id().toString());
        m.put("name", doc.name());
        m.put("sha256", sha);
        return m;
    }

    @Test
    void storeKeepsOriginalBytesWithTheirSha256AndADefensiveCopy() {
        var doc = store.add(owner, conversation, "Note.pdf", "application/pdf", pdf.length, 10, false, false, "texte", pdf);
        assertThat(doc.hasContent()).isTrue();
        assertThat(doc.sha256()).hasSize(64).isEqualTo(java.util.HexFormat.of().formatHex(sha(pdf)));
        doc.content()[0] = 'X';
        assertThat(doc.content()).isEqualTo(pdf);
        assertThat(doc.view()).doesNotContainKeys("content", "text");
    }

    @Test
    void approvedUploadGetsTheRequestersExactOriginalBytes() {
        var doc = store.add(owner, conversation, "Note.pdf", "application/pdf", pdf.length, 10, false, false, "texte", pdf);
        assertThat(service().attachmentFor(approval(owner, conversation), args(doc, doc.sha256()))).isEqualTo(pdf);
    }

    @Test
    void anotherUsersOrConversationsDocumentIsNeverUsed() {
        var doc = store.add(owner, conversation, "Note.pdf", "application/pdf", pdf.length, 10, false, false, "texte", pdf);
        assertThat(service().attachmentFor(approval(UUID.randomUUID(), conversation), args(doc, doc.sha256()))).isNull();
        assertThat(service().attachmentFor(approval(owner, UUID.randomUUID()), args(doc, doc.sha256()))).isNull();
    }

    @Test
    void differentFingerprintOrRemovedDocumentGivesNoBytes() {
        var doc = store.add(owner, conversation, "Note.pdf", "application/pdf", pdf.length, 10, false, false, "texte", pdf);
        assertThat(service().attachmentFor(approval(owner, conversation), args(doc, "0".repeat(64)))).isNull();
        store.remove(owner, conversation, doc.id());
        assertThat(service().attachmentFor(approval(owner, conversation), args(doc, doc.sha256()))).isNull();
    }

    @Test
    void textOnlyDocumentCannotBeUploaded() {
        var doc = store.add(owner, conversation, "Note.pdf", "application/pdf", pdf.length, 10, false, false, "texte");
        assertThat(doc.hasContent()).isFalse();
        assertThat(service().attachmentFor(approval(owner, conversation), args(doc, "a".repeat(64)))).isNull();
    }

    @Test
    void technicalUploadParametersAreStoredUnmaskedSoTheFingerprintStaysVerifiable() {
        var approvalService = new ApprovalService(null, null, new SecretMasker(), new ObjectMapper(), Clock.systemUTC());
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("attachment_id", UUID.randomUUID().toString());
        params.put("name", "Note.pdf");
        params.put("sha256", "ab4111111111111111cd" + "e".repeat(44)); // chiffres consecutifs : ressemble a une carte
        params.put("size_bytes", 1234);
        String json = approvalService.canonicalJson(params);
        String stored = approvalService.storedParameters(ApprovalDecisionService.UPLOAD_TOOL, params, json);
        assertThat(stored).isEqualTo(json);
        // Les autres outils gardent le masquage complet.
        assertThat(approvalService.storedParameters("send_email", params, json)).isNotEqualTo(json);
    }

    @Test
    void successDetailComesFromTheRealDriveResponse() {
        var output = Map.<String, Object>of("name", "Note.pdf", "webViewLink", "https://drive.google.com/file/d/abc123/view",
                "sha256Verified", true);
        var result = new ResumeResponse(null, Map.of("tool", "upload_attachment_to_drive", "status", "executed", "executed", true,
                "simulated", false, "output", output));
        assertThat(ApprovalDecisionService.executionOf(result)).isEqualTo(ExecutionStatus.EXECUTED);
        assertThat(ApprovalDecisionService.executionDetail(ExecutionStatus.EXECUTED, result))
                .contains("Note.pdf").contains("SHA-256 verifie").endsWith("https://drive.google.com/file/d/abc123/view");
    }

    @Test
    void untrustedLinkIsNeverShown() {
        var output = Map.<String, Object>of("name", "Note.pdf", "webViewLink", "https://evil.example/phish");
        var result = new ResumeResponse(null, Map.of("tool", "upload_attachment_to_drive", "status", "executed", "executed", true,
                "simulated", false, "output", output));
        assertThat(ApprovalDecisionService.executionDetail(ExecutionStatus.EXECUTED, result)).doesNotContain("evil");
    }

    @Test
    void forbiddenContentAndDriveFailuresAreNeverSuccesses() {
        var blocked = new ResumeResponse(null, Map.of("tool", "upload_attachment_to_drive", "status", "refused", "executed", false,
                "reasonCode", "ENGINE_CONTENT_FORBIDDEN"));
        assertThat(ApprovalDecisionService.executionOf(blocked)).isEqualTo(ExecutionStatus.BLOCKED);
        assertThat(ApprovalDecisionService.executionDetail(ExecutionStatus.BLOCKED, blocked)).contains("secret critique");
        var failed = new ResumeResponse(null, Map.of("tool", "upload_attachment_to_drive", "status", "error", "executed", false));
        assertThat(ApprovalDecisionService.executionOf(failed)).isEqualTo(ExecutionStatus.FAILED);
        assertThat(ApprovalDecisionService.executionDetail(ExecutionStatus.FAILED, failed)).contains("non confirmee");
    }

    private static byte[] sha(byte[] data) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(data);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
