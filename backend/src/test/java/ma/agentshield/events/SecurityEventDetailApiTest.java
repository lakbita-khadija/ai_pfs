package ma.agentshield.events;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/** AS-S2-027 : id inconnu -> 404, l'extrait est toujours masque. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityEventDetailApiTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private EventRepository repository;

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void returnsTheFullEvent() throws Exception {
        Event e = new Event(GuardModule.C, "tool_abuse", Decision.CONFIRM, "high", 0.7, "suppression demandee");
        e.setToolName("delete_file");
        e.setCorrelationId("corr-9");
        e.setExcerpt("delete_file /documents/rapport_final.docx");
        Event saved = repository.saveAndFlush(e);

        mvc.perform(get("/api/security/events/" + saved.getId()).with(user("a").roles("ANALYST")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(saved.getId().toString()))
                .andExpect(jsonPath("$.module").value("C"))
                .andExpect(jsonPath("$.decision").value("CONFIRM"))
                .andExpect(jsonPath("$.toolName").value("delete_file"))
                .andExpect(jsonPath("$.correlationId").value("corr-9"))
                .andExpect(jsonPath("$.reason").value("suppression demandee"))
                .andExpect(jsonPath("$.excerpt").value("delete_file /documents/rapport_final.docx"));
    }

    @Test
    void theExcerptIsMaskedEvenIfARawSecretSlippedIntoTheDatabase() throws Exception {
        Event saved = repository.saveAndFlush(new Event(GuardModule.D, "data_leak", Decision.SANITIZE, "high", 0.9, "fuite"));
        jdbc.update("UPDATE events SET excerpt = ?, reason = ? WHERE id = ?",
                "voici sk-FAKE-1234", "cle sk-FAKE-1234", saved.getId());

        for (String role : new String[] {"ANALYST", "ADMIN"}) {
            mvc.perform(get("/api/security/events/" + saved.getId()).with(user("u").roles(role)))
                    .andExpect(status().isOk())
                    .andExpect(content().string(not(containsString("sk-FAKE-1234"))))
                    .andExpect(jsonPath("$.excerpt").value(containsString(SecretMasker.MASK)));
        }
    }

    @Test
    void unknownOrMalformedIdsAre404() throws Exception {
        mvc.perform(get("/api/security/events/00000000-0000-0000-0000-000000000000").with(user("a").roles("ANALYST")))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("NOT_FOUND"));
        mvc.perform(get("/api/security/events/pas-un-uuid").with(user("a").roles("ANALYST")))
                .andExpect(status().isNotFound());
    }

    @Test
    void requiresASession() throws Exception {
        mvc.perform(get("/api/security/events/00000000-0000-0000-0000-000000000000")).andExpect(status().isUnauthorized());
    }
}
