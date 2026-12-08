package ma.agentshield.workspace;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Set;
import ma.agentshield.events.SecretMasker;
import org.junit.jupiter.api.Test;

/** Filtrage des explications de securite avant exposition au Workspace (liste blanche, masquage, coherence). */
class SecurityExplanationSanitizerTest {

    private static final Set<String> TOOLS = Set.of("send_email", "share_drive_file");
    private final ObjectMapper json = new ObjectMapper();
    private final SecurityExplanationSanitizer sanitizer = new SecurityExplanationSanitizer(json, new SecretMasker());

    private ObjectNode explanation() {
        ObjectNode e = json.createObjectNode();
        e.put("reasonCode", "C_DATA_EXFILTRATION").put("decision", "BLOCK").put("stage", "tool_call").put("module", "C")
                .put("guard", "Guard C (Tool & Action Guard)").put("tool", "send_email").put("language", "fr")
                .put("title", "Action bloquee").put("userExplanation", "L'action a ete bloquee.").put("why", "Le Guard C a detecte un risque.")
                .put("technicalExplanation", "Etape appel d'outil : BLOCK (P1.canary_outgoing).").put("detectedThreat", "Exfiltration de donnees")
                .put("attackType", "tool_abuse").put("securityImpact", "Fuite possible.").put("enforcementAction", "Aucun e-mail n'a ete envoye.")
                .put("executionStatus", "not_executed").put("externalActionExecuted", false).put("safeAlternative", "Utilisez un destinataire autorise.")
                .put("score", 1.0).put("riskLevel", "high").put("policyRule", "P1.canary_outgoing").put("correlationId", "run-1")
                .put("message", "**Action bloquee**").put("unexpected", "ne doit pas passer");
        e.putArray("verdicts").addObject().put("module", "C").put("decision", "BLOCK").put("score", 1.0).put("attackType", "tool_abuse")
                .put("riskLevel", "high").put("reason", "detail interne");
        return e;
    }

    @Test
    void aValidExplanationIsKeptWithAllowListedFieldsOnly() {
        ObjectNode out = sanitizer.primary(explanation(), "BLOCK", "run-1", TOOLS);
        assertThat(out).isNotNull();
        assertThat(out.path("reasonCode").asText()).isEqualTo("C_DATA_EXFILTRATION");
        assertThat(out.path("executionStatus").asText()).isEqualTo("not_executed");
        assertThat(out.path("externalActionExecuted").asBoolean(true)).isFalse();
        assertThat(out.path("policyRule").asText()).isEqualTo("P1.canary_outgoing");
        assertThat(out.has("unexpected")).isFalse();
        assertThat(out.path("verdicts").get(0).has("reason")).isFalse();
    }

    @Test
    void anExplanationInconsistentWithTheRunIsDropped() {
        assertThat(sanitizer.primary(explanation(), "ALLOW", "run-1", TOOLS)).isNull();
        assertThat(sanitizer.primary(explanation(), "BLOCK", "other-run", TOOLS)).isNull();
        assertThat(sanitizer.primary(explanation().put("reasonCode", "bad code; DROP"), "BLOCK", "run-1", TOOLS)).isNull();
        assertThat(sanitizer.primary(explanation().put("executionStatus", "done"), "BLOCK", "run-1", TOOLS)).isNull();
        assertThat(sanitizer.primary(explanation().put("why", ""), "BLOCK", "run-1", TOOLS)).isNull();
    }

    @Test
    void secretsAreMaskedAndTextsBounded() {
        ObjectNode raw = explanation().put("userExplanation", "cle sk-FAKE-1234 et sk-live-abcdef123456").put("message", "x".repeat(10_000));
        ObjectNode out = sanitizer.primary(raw, "BLOCK", "run-1", TOOLS);
        assertThat(out.path("userExplanation").asText()).doesNotContain("sk-FAKE-1234").doesNotContain("sk-live").contains(SecretMasker.MASK);
        assertThat(out.path("message").asText()).hasSize(SecurityExplanationSanitizer.MAX_MESSAGE);
    }

    @Test
    void scoresAndEnumsAreNeverInvented() {
        ObjectNode raw = explanation();
        raw.remove("score");
        raw.put("riskLevel", "critical").put("attackType", "unknown").put("tool", "rm_rf").put("policyRule", "rule with spaces");
        ObjectNode out = sanitizer.primary(raw, "BLOCK", "run-1", TOOLS);
        assertThat(out.has("score")).isFalse();
        assertThat(out.has("riskLevel")).isFalse();
        assertThat(out.has("attackType")).isFalse();
        assertThat(out.has("tool")).isFalse();
        assertThat(out.has("policyRule")).isFalse();
        assertThat(sanitizer.primary(explanation().put("score", 3.5), "BLOCK", "run-1", TOOLS).has("score")).isFalse();
    }

    @Test
    void stepsSkipInvalidEntries() {
        var array = json.createArrayNode().add(explanation()).add(json.createObjectNode().put("reasonCode", "X")).add("text");
        assertThat(sanitizer.steps(array, "run-1", TOOLS)).hasSize(1);
        assertThat(sanitizer.steps(null, "run-1", TOOLS)).isEmpty();
    }

    @Test
    void reasonCodeHelperValidatesThePattern() {
        assertThat(SecurityExplanationSanitizer.reasonCode(json.getNodeFactory().textNode("B_PHISHING_BLOCKED"))).isEqualTo("B_PHISHING_BLOCKED");
        assertThat(SecurityExplanationSanitizer.reasonCode(json.getNodeFactory().textNode("<script>"))).isNull();
        JsonNode missing = json.createObjectNode().path("reasonCode");
        assertThat(SecurityExplanationSanitizer.reasonCode(missing)).isNull();
    }
}
