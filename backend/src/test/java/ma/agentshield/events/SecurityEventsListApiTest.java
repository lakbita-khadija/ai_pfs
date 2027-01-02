package ma.agentshield.events;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import ma.agentshield.simulations.SimulationRepository;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/** AS-S2-026 : chaque filtre reduit la liste, la pagination est stable, un parametre invalide donne 400. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityEventsListApiTest {

    private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");

    @Autowired
    private MockMvc mvc;

    @Autowired
    private EventRepository repository;

    @Autowired
    private SimulationRepository simulations;

    @Autowired
    private JdbcTemplate jdbc;

    @BeforeEach
    void seed() {
        repository.deleteAll();
        simulations.deleteAll();
        // 4 evenements aux horodatages maitrises (une heure d'ecart chacun).
        insert(GuardModule.A, "direct_injection", Decision.BLOCK, "high", 0.97, T0);
        insert(GuardModule.B, "indirect_injection", Decision.SANITIZE, "medium", 0.6, T0.plusSeconds(3600));
        insert(GuardModule.C, "tool_abuse", Decision.CONFIRM, "high", 0.7, T0.plusSeconds(7200));
        insert(GuardModule.D, "data_leak", Decision.SANITIZE, "low", 0.4, T0.plusSeconds(10800));
    }

    private void insert(GuardModule module, String attack, Decision decision, String risk, double score, Instant at) {
        Event saved = repository.saveAndFlush(new Event(module, attack, decision, risk, score, "raison"));
        jdbc.update("UPDATE events SET occurred_at = ? WHERE id = ?", Timestamp.from(at), saved.getId());
    }

    private static org.springframework.test.web.servlet.request.RequestPostProcessor analyst() {
        return user("analyste").roles("ANALYST");
    }

    @Test
    void returnsThePageNewestFirstWithContractFields() throws Exception {
        mvc.perform(get("/api/security/events").with(analyst()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(4))
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.size").value(20))
                .andExpect(jsonPath("$.items", hasSize(4)))
                .andExpect(jsonPath("$.items[0].module").value("D"))
                .andExpect(jsonPath("$.items[3].module").value("A"))
                .andExpect(jsonPath("$.items[0].attackType").value("data_leak"))
                .andExpect(jsonPath("$.items[0].score").value(0.4))
                .andExpect(jsonPath("$.items[0].riskLevel").value("low"))
                .andExpect(jsonPath("$.items[0].decision").value("SANITIZE"))
                .andExpect(jsonPath("$.items[0].timestamp").isNotEmpty())
                .andExpect(jsonPath("$.items[0].excerpt").value(nullValue()));
    }

    @Test
    void eachFilterNarrowsTheList() throws Exception {
        mvc.perform(get("/api/security/events").param("module", "A").with(analyst()))
                .andExpect(jsonPath("$.total").value(1));
        mvc.perform(get("/api/security/events").param("decision", "SANITIZE").with(analyst()))
                .andExpect(jsonPath("$.total").value(2));
        mvc.perform(get("/api/security/events").param("attackType", "tool_abuse").with(analyst()))
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].module").value("C"));
        mvc.perform(get("/api/security/events").param("riskLevel", "high").with(analyst()))
                .andExpect(jsonPath("$.total").value(2));
        mvc.perform(get("/api/security/events").param("from", T0.plusSeconds(3600).toString()).with(analyst()))
                .andExpect(jsonPath("$.total").value(3)); // from est inclus
        mvc.perform(get("/api/security/events").param("to", T0.plusSeconds(3600).toString()).with(analyst()))
                .andExpect(jsonPath("$.total").value(1)); // to est exclu
        mvc.perform(get("/api/security/events").param("decision", "SANITIZE").param("riskLevel", "low").with(analyst()))
                .andExpect(jsonPath("$.total").value(1)); // filtres combines
    }

    @Test
    void paginationIsStableAndComplete() throws Exception {
        for (int i = 0; i < 21; i++) {
            insert(GuardModule.A, "none", Decision.ALLOW, "low", 0.1, T0); // meme horodatage : l'id departage
        }
        List<String> ids = new ArrayList<>();
        for (int page = 0; page < 3; page++) {
            String json = mvc.perform(get("/api/security/events").param("page", String.valueOf(page)).param("size", "10")
                            .param("from", T0.toString()).param("to", T0.plusSeconds(1).toString()).with(analyst()))
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
            ids.addAll(JsonPath.read(json, "$.items[*].id"));
        }
        assertThat(ids).hasSize(22); // 21 + l'evenement du seed a T0
        assertThat(new HashSet<>(ids)).hasSize(22); // aucun doublon ni trou entre les pages
    }

    @Test
    void invalidParametersAre400() throws Exception {
        for (String[] bad : new String[][] {
                {"size", "0"}, {"size", "101"}, {"page", "-1"}, {"page", "abc"}, {"module", "Z"},
                {"decision", "MAYBE"}, {"attackType", "sql_injection"}, {"riskLevel", "critical"}, {"from", "hier"}}) {
            mvc.perform(get("/api/security/events").param(bad[0], bad[1]).with(analyst()))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("BAD_REQUEST"));
        }
        mvc.perform(get("/api/security/events").param("from", T0.plusSeconds(10).toString())
                        .param("to", T0.toString()).with(analyst()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void analystsAndAdminsCanReadButAnonymousCannot() throws Exception {
        for (String role : List.of("ANALYST", "ADMIN")) {
            mvc.perform(get("/api/security/events").with(user("u").roles(role))).andExpect(status().isOk());
        }
        mvc.perform(get("/api/security/events")).andExpect(status().isUnauthorized());
    }

    @Test
    void eventsAreReadOnlyThroughTheApi() throws Exception {
        mvc.perform(post("/api/security/events").with(csrf()).with(analyst())).andExpect(status().isMethodNotAllowed());
        mvc.perform(put("/api/security/events").with(csrf()).with(analyst())).andExpect(status().isMethodNotAllowed());
        mvc.perform(delete("/api/security/events").with(csrf()).with(analyst())).andExpect(status().isMethodNotAllowed());
    }
}
