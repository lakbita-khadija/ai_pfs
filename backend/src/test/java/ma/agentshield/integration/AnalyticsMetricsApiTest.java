package ma.agentshield.integration;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ma.agentshield.support.PostgresTestConfig;
import ma.agentshield.support.StubAiService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** AS-S3-019 : GET /api/analytics/metrics relaie /internal/metrics ; sans resultat, aucun chiffre n'est renvoye. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AnalyticsMetricsApiTest {

    private static final StubAiService AI = new StubAiService();

    @DynamicPropertySource
    static void aiService(DynamicPropertyRegistry registry) {
        registry.add("agentshield.ai-service.base-url", AI::baseUrl);
    }

    @AfterAll
    static void stop() {
        AI.stop();
    }

    @Autowired
    private MockMvc mvc;

    @Test
    void withoutAnyResultTheStatusIsNotAvailableAndNoFigureIsReturned() throws Exception {
        AI.respond("/internal/metrics", 200,
                "{\"status\":\"not_available\",\"available\":false,\"message\":\"Evaluation a venir.\",\"results\":[]}");

        mvc.perform(get("/api/analytics/metrics").with(user("a").roles("ANALYST")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("not_available"))
                .andExpect(jsonPath("$.results", hasSize(0)))
                .andExpect(jsonPath("$.asr").doesNotExist())
                .andExpect(jsonPath("$.f1").doesNotExist());
    }

    @Test
    void withAResultTheValuesAreIdenticalToTheFileContent() throws Exception {
        AI.respond("/internal/metrics", 200, "{\"status\":\"ok\",\"available\":true,\"message\":null,\"results\":["
                + "{\"name\":\"guard_a\",\"kind\":\"detection\",\"split\":\"test\",\"status\":\"official\","
                + "\"generatedAt\":\"2026-12-01T10:00:00Z\",\"metrics\":{\"f1\":0.8731,\"precision\":0.91,\"recall\":0.839}}]}");

        mvc.perform(get("/api/analytics/metrics").with(user("a").roles("ANALYST")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"))
                .andExpect(jsonPath("$.results", hasSize(1)))
                .andExpect(jsonPath("$.results[0].name").value("guard_a"))
                .andExpect(jsonPath("$.results[0].metrics.f1").value(0.8731))
                .andExpect(jsonPath("$.results[0].metrics.precision").value(0.91))
                .andExpect(jsonPath("$.results[0].metrics.recall").value(0.839));
    }

    @Test
    void aCutServiceGives502NotInventedFigures() throws Exception {
        AI.cut();
        mvc.perform(get("/api/analytics/metrics").with(user("a").roles("ANALYST")))
                .andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.message").value("Service IA indisponible."))
                .andExpect(jsonPath("$.results").doesNotExist());
        AI.respond("/internal/metrics", 200, "{\"status\":\"not_available\",\"results\":[]}"); // retablit le stub
    }

    @Test
    void analystsAndAdminsCanReadButASessionIsRequired() throws Exception {
        AI.respond("/internal/metrics", 200, "{\"status\":\"not_available\",\"results\":[]}");
        for (String role : new String[] {"ANALYST", "ADMIN"}) {
            mvc.perform(get("/api/analytics/metrics").with(user("u").roles(role))).andExpect(status().isOk());
        }
        mvc.perform(get("/api/analytics/metrics")).andExpect(status().isUnauthorized());
    }
}
