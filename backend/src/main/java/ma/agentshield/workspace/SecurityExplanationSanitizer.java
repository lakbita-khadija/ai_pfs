package ma.agentshield.workspace;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Set;
import java.util.regex.Pattern;
import ma.agentshield.events.SecretMasker;
import org.springframework.stereotype.Component;

/**
 * Filtre les explications de securite (Security Decision Explanation Layer du service IA) avant exposition au Workspace.
 *
 * <p>Liste blanche stricte : seuls les champs documentes (docs/contract/openapi-internal.yaml, schema SecurityExplanation) sont
 * recopies, chaque enumeration est verifiee, chaque texte est masque par {@link SecretMasker} et borne en longueur. Une
 * explication incoherente avec la decision finale ou avec le correlationId de l'execution est ecartee : l'interface retombe alors
 * sur ses messages generiques, jamais sur un texte non verifie. Les scores ne sont jamais inventes : absents ou hors bornes, ils
 * restent absents.
 */
@Component
public class SecurityExplanationSanitizer {

    static final Pattern REASON_CODE = Pattern.compile("^[A-Z][A-Z0-9_]{2,63}$");
    static final Pattern POLICY_RULE = Pattern.compile("^[A-Z][0-9]?\\.[a-z_.]{1,60}$");
    static final int MAX_TEXT = 600;
    static final int MAX_MESSAGE = 2500;
    static final int MAX_VERDICTS = 8;
    static final int MAX_STEPS = 24;

    private static final Set<String> DECISIONS = Set.of("ALLOW", "SANITIZE", "CONFIRM", "BLOCK");
    private static final Set<String> MODULES = Set.of("A", "B", "C", "D", "ENGINE");
    private static final Set<String> STAGES = Set.of("input", "tool_call", "tool_content", "final_response");
    private static final Set<String> RISKS = Set.of("low", "medium", "high");
    private static final Set<String> ATTACKS = Set.of("none", "direct_injection", "indirect_injection", "tool_abuse", "data_leak");
    private static final Set<String> LANGUAGES = Set.of("fr", "en");
    static final Set<String> EXECUTION_STATUSES = Set.of("processed", "input_sanitized", "not_sent_to_llm", "input_suspended",
            "executed", "executed_sanitized_args", "not_executed", "pending_approval", "error", "content_delivered",
            "content_sanitized", "content_flagged", "content_withheld", "content_partially_withheld", "response_delivered", "response_masked", "response_withheld");
    private static final String[] TEXTS = {"guard", "title", "userExplanation", "why", "technicalExplanation", "detectedThreat",
            "securityImpact", "enforcementAction", "safeAlternative"};

    private final ObjectMapper json;
    private final SecretMasker masker;

    public SecurityExplanationSanitizer(ObjectMapper json, SecretMasker masker) {
        this.json = json;
        this.masker = masker;
    }

    /** Code de raison valide ou {@code null}. */
    public static String reasonCode(JsonNode node) {
        String code = node == null ? "" : node.asText("");
        return REASON_CODE.matcher(code).matches() ? code : null;
    }

    /**
     * Explication principale filtree, ou {@code null} si elle est absente, mal formee, ou incoherente avec l'execution
     * (decision differente de la decision finale, autre correlationId).
     */
    public ObjectNode primary(JsonNode raw, String finalDecision, String correlationId, Set<String> tools) {
        ObjectNode out = sanitize(raw, correlationId, tools);
        return out != null && out.path("decision").asText().equals(finalDecision) ? out : null;
    }

    /** Explications de chaque point de controle, filtrees (les entrees invalides sont ignorees). */
    public ArrayNode steps(JsonNode raw, String correlationId, Set<String> tools) {
        ArrayNode out = json.createArrayNode();
        if (raw != null && raw.isArray()) {
            for (JsonNode item : raw) {
                if (out.size() >= MAX_STEPS) {
                    break;
                }
                ObjectNode clean = sanitize(item, correlationId, tools);
                if (clean != null) {
                    out.add(clean);
                }
            }
        }
        return out;
    }

    ObjectNode sanitize(JsonNode raw, String correlationId, Set<String> tools) {
        if (raw == null || !raw.isObject()) {
            return null;
        }
        String code = reasonCode(raw.path("reasonCode"));
        String decision = raw.path("decision").asText("");
        String stage = raw.path("stage").asText("");
        String module = raw.path("module").asText("");
        String status = raw.path("executionStatus").asText("");
        String language = raw.path("language").asText("");
        if (code == null || !DECISIONS.contains(decision) || !STAGES.contains(stage) || !MODULES.contains(module)
                || !EXECUTION_STATUSES.contains(status) || !LANGUAGES.contains(language)
                || !raw.path("externalActionExecuted").isBoolean()) {
            return null;
        }
        String correlation = raw.path("correlationId").asText(null);
        if (correlation != null && !correlation.equals(correlationId)) {
            return null;
        }
        ObjectNode out = json.createObjectNode();
        out.put("reasonCode", code);
        out.put("decision", decision);
        out.put("stage", stage);
        out.put("module", module);
        out.put("executionStatus", status);
        out.put("language", language);
        out.put("externalActionExecuted", raw.path("externalActionExecuted").asBoolean());
        out.put("correlationId", correlationId);
        for (String field : TEXTS) {
            String text = raw.path(field).asText("");
            if (text.isBlank()) {
                return null;
            }
            out.put(field, bounded(text, MAX_TEXT));
        }
        String message = raw.path("message").asText("");
        if (message.isBlank()) {
            return null;
        }
        out.put("message", bounded(message, MAX_MESSAGE));
        String tool = raw.path("tool").asText("");
        if (tools.contains(tool)) {
            out.put("tool", tool);
        }
        putEnum(out, "attackType", raw.path("attackType"), ATTACKS);
        putEnum(out, "riskLevel", raw.path("riskLevel"), RISKS);
        putScore(out, raw.path("score"));
        String rule = raw.path("policyRule").asText("");
        if (POLICY_RULE.matcher(rule).matches()) {
            out.put("policyRule", rule);
        }
        ArrayNode verdicts = out.putArray("verdicts");
        for (JsonNode v : raw.path("verdicts")) {
            if (verdicts.size() >= MAX_VERDICTS) {
                break;
            }
            String m = v.path("module").asText(""), d = v.path("decision").asText("");
            if (!MODULES.contains(m) || !DECISIONS.contains(d)) {
                continue;
            }
            ObjectNode item = verdicts.addObject();
            item.put("module", m);
            item.put("decision", d);
            putEnum(item, "attackType", v.path("attackType"), ATTACKS);
            putEnum(item, "riskLevel", v.path("riskLevel"), RISKS);
            putScore(item, v.path("score"));
        }
        return out;
    }

    /** Decisions d'un controle d'action : codes de listes fermees uniquement, jamais de texte libre. */
    public ArrayNode checks(JsonNode raw) {
        ArrayNode out = json.createArrayNode();
        for (JsonNode c : raw) {
            String module = c.path("module").asText(""), decision = c.path("decision").asText("");
            if (out.size() >= MAX_VERDICTS || !MODULES.contains(module) || !DECISIONS.contains(decision)) {
                continue;
            }
            ObjectNode item = out.addObject();
            item.put("module", module);
            item.put("stage", "tool_call");
            item.put("decision", decision);
            putEnum(item, "attackType", c.path("attackType"), ATTACKS);
            putEnum(item, "riskLevel", c.path("riskLevel"), RISKS);
            String code = c.path("reasonCode").asText("");
            if (REASON_CODE.matcher(code).matches()) {
                item.put("reasonCode", code);
            }
        }
        return out;
    }

    private String bounded(String text, int max) {
        String masked = masker.mask(text);
        return masked.length() <= max ? masked : masked.substring(0, max);
    }

    private static void putEnum(ObjectNode out, String field, JsonNode value, Set<String> allowed) {
        if (value.isTextual() && allowed.contains(value.asText())) {
            out.put(field, value.asText());
        }
    }

    private static void putScore(ObjectNode out, JsonNode value) {
        if (value.isNumber()) {
            double score = value.asDouble();
            if (Double.isFinite(score) && score >= 0 && score <= 1) {
                out.put("score", score);
            }
        }
    }
}
