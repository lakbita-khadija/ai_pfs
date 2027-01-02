package ma.agentshield.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.UUID;
import ma.agentshield.auditlog.AuditLogService;
import ma.agentshield.auth.Permissions;
import ma.agentshield.auth.Role;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.UserRequestPostProcessor;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** Moindre privilege du role APPROVER : ce que l'interface masque est aussi refuse par l'API. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ApproverLeastPrivilegeTest {

    private static final String ID = UUID.randomUUID().toString();

    @Autowired private MockMvc mvc;
    @Autowired private AuditLogService audit;
    @MockitoBean private AiServiceClient aiClient;

    private static UserRequestPostProcessor approver() {
        return user("lp-approver").roles("APPROVER");
    }

    @Test
    void theApproverHoldsOnlyThePermissionsOfItsMission() {
        assertThat(Permissions.of(Role.APPROVER)).containsExactlyInAnyOrder("overview:view", "approvals:view", "approvals:decide",
                "audit:view", "settings:view");
        assertThat(Permissions.of(Role.ANALYST)).contains("workspace:use", "events:view", "incidents:manage", "analytics:view", "platform:view",
                "audit:view", "integrations:check").doesNotContain("approvals:decide", "audit:export", "integrations:manage");
        assertThat(Permissions.of(Role.ADMIN)).contains("workspace:use", "events:view", "approvals:decide", "audit:export", "integrations:manage",
                "platform:view");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/workspace/conversations", "/api/workspace/approvals", "/api/security/events", "/api/incidents",
            "/api/dashboard/summary", "/api/dashboard/overview", "/api/analytics/metrics", "/api/policy", "/api/system/services",
            "/api/system/integrations", "/api/system/auto-replies", "/api/assistant/suggestions", "/api/audit/events",
            "/api/audit/log/export", "/api/audit/events/export"})
    void directReadsOutsideTheMissionAreRefused(String url) throws Exception {
        mvc.perform(get(url).with(approver())).andExpect(status().isForbidden());
    }

    @Test
    void directWritesOutsideTheMissionAreRefused() throws Exception {
        for (String url : List.of("/api/workspace/conversations", "/api/workspace/conversations/" + ID + "/runs",
                "/api/workspace/conversations/" + ID + "/documents", "/api/simulations/run", "/api/incidents", "/api/system/integrations/check",
                "/api/system/integrations/google/authorize", "/api/system/integrations/google/disconnect", "/api/system/auto-replies/scan",
                "/api/notifications/watch/scan", "/api/approvals/" + ID + "/revise")) {
            int status = mvc.perform(post(url).with(csrf()).with(approver()).contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andReturn().getResponse().getStatus();
            assertThat(status).as(url).isEqualTo(403);
        }
        mvc.perform(put("/api/system/auto-replies").with(csrf()).with(approver()).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden());
        mvc.perform(put("/api/workspace/conversations/" + ID + "/runs/" + ID + "/auto-reply").with(csrf()).with(approver())
                .contentType(MediaType.APPLICATION_JSON).content("{}")).andExpect(status().isForbidden());
    }

    @Test
    void theApproverReadsOnlyTheAuditTrailOfApprovalRequests() throws Exception {
        String actor = "lp-" + UUID.randomUUID();
        audit.record(AuditLogService.Entry.of(actor, "WORKSPACE_RUN", "SUCCESS").resource("conversation", UUID.randomUUID()));
        audit.record(AuditLogService.Entry.of(actor, "INTEGRATIONS_CHECKED", "SUCCESS"));
        audit.record(AuditLogService.Entry.of(actor, "APPROVAL_REQUESTED", "SUCCESS").resource("approval", UUID.randomUUID()));
        mvc.perform(get("/api/audit/log").param("actor", actor).with(approver())).andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items[*].resourceType", contains("approval")))
                .andExpect(jsonPath("$.facets.actions", not(hasItem("WORKSPACE_RUN"))));
        // ni un filtre ni un parametre invente n'elargissent le perimetre
        mvc.perform(get("/api/audit/log").param("actor", actor).param("action", "WORKSPACE_RUN").param("scope", "all").with(approver()))
                .andExpect(jsonPath("$.total").value(0));
        mvc.perform(get("/api/audit/log").param("actor", actor).with(user("a").roles("ANALYST"))).andExpect(jsonPath("$.total").value(3));
    }

    @Test
    void theApproverKeepsItsOwnTools() throws Exception {
        for (String url : List.of("/api/approvals", "/api/approvals/stats", "/api/audit/log", "/api/notifications")) {
            mvc.perform(get(url).with(approver())).andExpect(status().isOk());
        }
        mvc.perform(get("/api/notifications").with(approver())).andExpect(jsonPath("$.watch").doesNotExist());
    }
}
