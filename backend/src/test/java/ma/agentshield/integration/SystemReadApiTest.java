package ma.agentshield.integration;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ma.agentshield.support.PostgresTestConfig;
import ma.agentshield.support.StubAiService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * AS-S3-016 : GET /api/system/services (service coupe -> statut degrade, jamais « operationnel » sans preuve) et
 * GET /api/policy (relais de /internal/policy), contre un service IA simule.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SystemReadApiTest {

    private static final StubAiService AI = new StubAiService();
    private static final String HEALTHY = "{\"status\":\"ok\",\"agent\":{\"available\":true,\"simulated\":false},"
            + "\"stub\":false,\"policy\":{\"reloadFailed\":false},\"degraded\":{\"A\":false,\"B\":false}}";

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

    private static RequestPostProcessor analyst() {
        return user("analyste").roles("ANALYST");
    }

    @BeforeEach
    void healthyByDefault() {
        AI.respond("/internal/health", 200, HEALTHY);
        AI.respond("/internal/policy", 200, "{\"thresholds\":{\"A\":0.5},\"forbidden_tools\":[\"delete_all\"]}");
    }

    @Test
    void everyServiceIsUpOnlyWhenTheProbesSayIt() throws Exception {
        mvc.perform(get("/api/system/services").with(analyst()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.services[?(@.name=='PostgreSQL')].status").value("UP"))
                .andExpect(jsonPath("$.services[?(@.name=='Service IA')].status").value("UP"));
    }

    @Test
    void theModelNameIsShownOnlyForARealLlmAndOnlyWhenItLooksLikeAModelName() throws Exception {
        AI.respond("/internal/health", 200, HEALTHY.replace("\"simulated\":false", "\"simulated\":false,\"model\":\"ministral-3:14b\""));
        mvc.perform(get("/api/system/services").with(analyst()))
                .andExpect(jsonPath("$.services[?(@.name=='Service IA')].model").value("ministral-3:14b"));

        AI.respond("/internal/health", 200, HEALTHY.replace("\"simulated\":false", "\"simulated\":false,\"model\":\"<script>x</script>\""));
        mvc.perform(get("/api/system/services").with(analyst()))
                .andExpect(jsonPath("$.services[?(@.name=='Service IA')].model").isEmpty());

        AI.respond("/internal/health", 200, HEALTHY.replace("\"simulated\":false", "\"simulated\":true,\"model\":\"mock\""));
        mvc.perform(get("/api/system/services").with(analyst()))
                .andExpect(jsonPath("$.services[?(@.name=='Service IA')].model").isEmpty());
    }

    @Test
    void aCutAiServiceMakesThePlatformDegradedAndVisible() throws Exception {
        AI.cut();

        mvc.perform(get("/api/system/services").with(analyst()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("DEGRADED"))
                .andExpect(jsonPath("$.services[?(@.name=='Service IA')].status").value("DOWN"))
                .andExpect(jsonPath("$.services[?(@.name=='PostgreSQL')].status").value("UP"));
    }

    @Test
    void aStubbedOrUnavailableAgentIsNeverReportedAsUp() throws Exception {
        AI.respond("/internal/health", 200, HEALTHY.replace("\"stub\":false", "\"stub\":true"));
        mvc.perform(get("/api/system/services").with(analyst()))
                .andExpect(jsonPath("$.status").value("DEGRADED"))
                .andExpect(jsonPath("$.services[?(@.name=='Service IA')].status").value("DEGRADED"));

        AI.respond("/internal/health", 200, HEALTHY.replace("\"available\":true", "\"available\":false"));
        mvc.perform(get("/api/system/services").with(analyst()))
                .andExpect(jsonPath("$.services[?(@.name=='Service IA')].status").value("DEGRADED"));

        AI.respond("/internal/health", 200, "{\"status\":\"error\"}");
        mvc.perform(get("/api/system/services").with(analyst()))
                .andExpect(jsonPath("$.services[?(@.name=='Service IA')].status").value("DOWN"));
    }

    @Test
    void thePolicyIsRelayedInReadOnlyAndFailsWith502WhenTheServiceIsCut() throws Exception {
        mvc.perform(get("/api/policy").with(analyst()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.thresholds.A").value(0.5))
                .andExpect(jsonPath("$.forbidden_tools[0]").value("delete_all"));

        AI.cut();
        mvc.perform(get("/api/policy").with(analyst()))
                .andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.message").value("Service IA indisponible."));
    }

    @Test
    void thePolicyAndTheServicesRequireASession() throws Exception {
        mvc.perform(get("/api/policy")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/system/services")).andExpect(status().isUnauthorized());
        for (String role : new String[] {"APPROVER", "ADMIN"}) {
            mvc.perform(get("/api/policy").with(user("u").roles(role))).andExpect(status().isOk());
        }
    }
}
