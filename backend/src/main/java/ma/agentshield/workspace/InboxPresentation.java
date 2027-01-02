package ma.agentshield.workspace;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;

/** Projection of the post-Guard-D, real Gmail response. Never accepts arbitrary tool output. */
final class InboxPresentation {
    private InboxPresentation() {}
    private static final String MASKED_NAME = "[PERSONNE]";
    private static final Set<String> MODES = Set.of("list", "digest", "security");
    private static final Set<String> SECURITY = Set.of("checked", "isolated_injection", "phishing_removed",
            "phishing_warning", "suspicious_content", "context_warning", "unavailable", "withheld");
    private static final Set<String> WITHHELD = Set.of("isolated_injection", "phishing_removed", "withheld");
    private static final Set<String> PRIORITIES = Set.of("reply", "information", "review", "unknown");
    private static final Set<String> READ_STATES = Set.of("read", "unread", "unknown");
    private static final Set<String> SUMMARIES = Set.of("ai", "excerpt", "none");
    private static final Map<String,Integer> TEXT_LIMITS = Map.of("sender",260,"subject",300,"received",120,
            "reason",300,"summary",400,"threadId",144);

    /** Check storage DLP over the assembled projection; if JSON is damaged, discard the view. */
    static ObjectNode retained(JsonNode raw, ObjectMapper json, UnaryOperator<String> dlp) {
        try {
            ObjectNode original = project(raw, json);
            if (original == null) return null;
            ObjectNode cleaned = project(restoreKeys(json.readTree(dlp.apply(original.toString())), original, json), json);
            if (cleaned == null || !original.path("mode").equals(cleaned.path("mode"))
                    || !original.path("requested").equals(cleaned.path("requested"))
                    || original.path("items").size() != cleaned.path("items").size()) return null;
            if (original.path("contextWarning").asText().isEmpty() != cleaned.path("contextWarning").asText().isEmpty()) return null;
            for (int i = 0; i < original.path("items").size(); i++) {
                JsonNode before = original.path("items").get(i);
                ObjectNode after = (ObjectNode) cleaned.path("items").get(i);
                for (String key : Set.of("number","security","priority","readState","summaryKind")) {
                    if (!before.path(key).equals(after.path(key))) return null;
                }
                if (!before.path("threadId").equals(after.path("threadId"))) after.put("threadId", "");
            }
            return cleaned;
        } catch (Exception ignored) {
            return null; // fail closed, never return the unmasked original
        }
    }

    /**
     * The person detector can read one of our own JSON field names (readState) as a name and mask it. Restores the names only, by
     * position, and only where the placeholder stands: masked values stay masked, any other difference still discards the view.
     */
    private static JsonNode restoreKeys(JsonNode cleaned, JsonNode original, ObjectMapper json) {
        if (cleaned.isArray() && original.isArray() && cleaned.size() == original.size()) {
            var out = json.createArrayNode();
            for (int i = 0; i < cleaned.size(); i++) out.add(restoreKeys(cleaned.get(i), original.get(i), json));
            return out;
        }
        if (!cleaned.isObject() || !original.isObject() || cleaned.size() != original.size()) return cleaned;
        ObjectNode out = json.createObjectNode();
        var names = original.fieldNames();
        for (var field : cleaned.properties()) {
            String name = names.next();
            out.set(MASKED_NAME.equals(field.getKey()) ? name : field.getKey(), restoreKeys(field.getValue(), original.path(name), json));
        }
        return out;
    }

    private static ObjectNode project(JsonNode raw, ObjectMapper json) {
        String mode = raw.path("mode").asText("");
        JsonNode requested = raw.path("requested"), items = raw.path("items");
        if (!raw.isObject() || !MODES.contains(mode) || !requested.isIntegralNumber() || !requested.canConvertToInt()
                || requested.asInt() < 1 || requested.asInt() > 10 || !items.isArray() || items.size() > requested.asInt()
                || !raw.path("scope").isTextual() || raw.path("scope").asText().length() > 240) return null;
        ObjectNode out = json.createObjectNode().put("mode", mode).put("requested", requested.asInt())
                .put("scope", raw.path("scope").asText());
        JsonNode context = raw.path("contextWarning");
        if (!context.isMissingNode() && (!context.isTextual() || context.asText().length() > 300)) return null;
        out.put("contextWarning", context.asText(""));
        var rows = out.putArray("items");
        int number = 0;
        for (JsonNode row : items) {
            ++number;
            String security = row.path("security").asText(""), priority = row.path("priority").asText(""),
                    readState = row.path("readState").asText(""), summaryKind = row.path("summaryKind").asText("");
            if (!row.isObject() || !row.path("number").isIntegralNumber() || row.path("number").asInt() != number
                    || !SECURITY.contains(security) || !PRIORITIES.contains(priority) || !READ_STATES.contains(readState)
                    || !SUMMARIES.contains(summaryKind)) return null;
            ObjectNode r = rows.addObject().put("number", number).put("security", security).put("priority", priority)
                    .put("readState", readState).put("summaryKind", summaryKind);
            for (var field : TEXT_LIMITS.entrySet()) {
                JsonNode value = row.path(field.getKey());
                if (!value.isTextual() || value.asText().length() > field.getValue()) return null;
                r.put(field.getKey(), value.asText());
            }
            if (!"checked".equals(security) || ("list".equals(mode) && !"excerpt".equals(summaryKind))) {
                r.put("summary", "").put("summaryKind", "none");
            }
            if (!"checked".equals(security) || !"digest".equals(mode)) r.put("priority", "unknown");
            if (!"checked".equals(security) || !r.path("threadId").asText().matches("[0-9a-fA-F]{8,64}")) r.put("threadId", "");
            if (WITHHELD.contains(security)) r.put("sender", "").put("subject", "");
        }
        return out;
    }
}
