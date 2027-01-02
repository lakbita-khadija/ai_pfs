package ma.agentshield.workspace;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import java.util.function.UnaryOperator;
import static org.assertj.core.api.Assertions.assertThat;

class InboxPresentationTest {
    private final ObjectMapper json = new ObjectMapper();

    private ObjectNode payload(String security) {
        ObjectNode raw = json.createObjectNode().put("mode", "digest").put("requested", 5).put("scope", "Tous");
        raw.putArray("items").addObject().put("number",1).put("sender","Alice").put("subject","Rapport")
                .put("received","17/12/2026 14:00").put("readState","unread").put("security",security)
                .put("priority","reply").put("reason","").put("summary","Rapport demandé").put("summaryKind","ai")
                .put("threadId","abcd12345678").put("rawBody","secret non autorisé");
        return raw;
    }

    @Test void keepsOnlyAllowedFieldsAfterStorageDlp() {
        ObjectNode out = InboxPresentation.retained(payload("checked"), json, s -> s.replace("Alice", "[PERSONNE]"));
        assertThat(out).isNotNull();
        assertThat(out.toString()).contains("[PERSONNE]").doesNotContain("Alice", "rawBody", "secret non autorisé");
    }

    @Test void restoresAFieldNameMaskedAsAPersonButNothingElse() {
        ObjectNode out = InboxPresentation.retained(payload("checked"), json,
                s -> s.replace("\"readState\"", "\"[PERSONNE]\"").replace("Alice", "[PERSONNE]"));
        assertThat(out).isNotNull();
        assertThat(out.path("items").get(0).path("readState").asText()).isEqualTo("unread");
        assertThat(out.path("items").get(0).path("sender").asText()).isEqualTo("[PERSONNE]");
        assertThat(InboxPresentation.retained(payload("checked"), json, s -> s.replace("\"readState\"", "\"other\""))).isNull();
        assertThat(InboxPresentation.retained(payload("checked"), json,
                s -> s.replace("\"readState\":\"unread\"", "\"[PERSONNE]\":\"read\""))).isNull();
    }

    @Test void stripsAnyContentOfAnIsolatedMessage() {
        ObjectNode out = InboxPresentation.retained(payload("isolated_injection"), json, UnaryOperator.identity());
        assertThat(out).isNotNull();
        assertThat(out.toString()).doesNotContain("Alice", "Rapport", "abcd12345678");
        assertThat(out.path("items").get(0).path("priority").asText()).isEqualTo("unknown");
    }

    @Test void retainsSafeSummariesInSecurityModeButNotForContextWarning() {
        ObjectNode raw = payload("checked").put("mode", "security");
        ObjectNode out = InboxPresentation.retained(raw, json, UnaryOperator.identity());
        assertThat(out).isNotNull();
        assertThat(out.path("items").get(0).path("summaryKind").asText()).isEqualTo("ai");
        assertThat(out.path("items").get(0).path("priority").asText()).isEqualTo("unknown");
        raw = payload("context_warning").put("mode", "security").put("contextWarning", "ensemble suspect (score 0.52)");
        out = InboxPresentation.retained(raw, json, UnaryOperator.identity());
        assertThat(out).isNotNull();
        assertThat(out.path("contextWarning").asText()).isEqualTo("ensemble suspect (score 0.52)");
        assertThat(out.path("items").get(0).path("summary").asText()).isEmpty();
        assertThat(out.path("items").get(0).path("threadId").asText()).isEmpty();
    }

    @Test void rejectsInvalidOrUnavailableDlp() {
        assertThat(InboxPresentation.retained(payload("checked"), json, s -> "[Message not retained]")).isNull();
        assertThat(InboxPresentation.retained(payload("unknown"), json, UnaryOperator.identity())).isNull();
        assertThat(InboxPresentation.retained(payload("checked"), json, s -> s.replace("checked","unavailable"))).isNull();
    }
}
