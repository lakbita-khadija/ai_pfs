package ma.agentshield.analytics;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;
import ma.agentshield.approvals.ApprovalRepository;
import ma.agentshield.approvals.ApprovalService;
import ma.agentshield.events.Decision;
import ma.agentshield.events.Event;
import ma.agentshield.events.EventRepository;
import ma.agentshield.events.GuardModule;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** AS-S3-011 : les chiffres de Security Overview correspondent aux lignes de la base ; l'ASR n'est jamais invente. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class OverviewApiTest {

    @Autowired
    private MockMvc mvc;
    @Autowired
    private EventRepository events;
    @Autowired
    private ApprovalRepository approvals;
    @Autowired
    private ApprovalService approvalService;
    @Autowired
    private JdbcTemplate jdbc;
    @MockitoBean
    private AiServiceClient aiClient;

    @BeforeEach
    void clean() {
        approvals.deleteAll();
        events.deleteAll();
    }

    private void seed() {
        events.save(new Event(GuardModule.B, "indirect_injection", Decision.BLOCK, "high", 0.9, "r"));
        events.save(new Event(GuardModule.A, "direct_injection", Decision.BLOCK, "high", 0.95, "r"));
        events.save(new Event(GuardModule.D, "data_leak", Decision.SANITIZE, "medium", 0.8, "r"));
        events.save(new Event(GuardModule.A, "none", Decision.ALLOW, "low", 0.1, "r"));
        events.save(new Event(GuardModule.C, "tool_abuse", Decision.CONFIRM, "high", 0.7, "r"));
        approvalService.createPending("delete_file", Map.of("path", "/a"), "high", "r", null, null);
        var overdue = approvalService.createPending("send_email", Map.of("to", "x"), "high", "r", null, null);
        jdbc.update("update approvals set expires_at = now() - interval '1 minute' where id = ?", overdue.getId());
    }

    @Test
    void theFiguresMatchTheRowsInTheDatabase() throws Exception {
        seed();

        mvc.perform(get("/api/dashboard/overview").with(user("analyste").roles("ANALYST")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attacksDetected").value(4)) // tout sauf attack_type = none
                .andExpect(jsonPath("$.blockedActions").value(2))
                .andExpect(jsonPath("$.sanitizedActions").value(1))
                .andExpect(jsonPath("$.pendingConfirmations").value(1)) // la demande echue n'est plus en attente
                .andExpect(jsonPath("$.decisions.BLOCK").value(2))
                .andExpect(jsonPath("$.decisions.SANITIZE").value(1))
                .andExpect(jsonPath("$.decisions.ALLOW").value(1))
                .andExpect(jsonPath("$.decisions.CONFIRM").value(1))
                .andExpect(jsonPath("$.byCategory.direct_injection").value(1))
                .andExpect(jsonPath("$.byCategory.none").doesNotExist())
                .andExpect(jsonPath("$.bySeverity.high").value(3))
                .andExpect(jsonPath("$.recent", hasSize(5)));
    }

    @Test
    void theAsrIsNullBecauseNoValidatedEvaluationExists() throws Exception {
        seed();
        mvc.perform(get("/api/dashboard/overview").with(user("analyste").roles("ANALYST")))
                .andExpect(jsonPath("$.asr").value(org.hamcrest.Matchers.nullValue()))
                .andExpect(jsonPath("$.totalRequests").value(org.hamcrest.Matchers.nullValue()));
    }

    @Test
    void anEmptyDatabaseGivesZerosNotInventedValues() throws Exception {
        mvc.perform(get("/api/dashboard/overview").with(user("analyste").roles("ANALYST")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attacksDetected").value(0))
                .andExpect(jsonPath("$.blockedActions").value(0))
                .andExpect(jsonPath("$.pendingConfirmations").value(0))
                .andExpect(jsonPath("$.recent", hasSize(0)));
    }

    @Test
    void analystsAndAdminsCanReadButASessionIsRequired() throws Exception {
        for (String role : new String[] {"ANALYST", "ADMIN"}) {
            mvc.perform(get("/api/dashboard/overview").with(user("u").roles(role))).andExpect(status().isOk());
        }
        mvc.perform(get("/api/dashboard/overview")).andExpect(status().isUnauthorized());
    }
}
