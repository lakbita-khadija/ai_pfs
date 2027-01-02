package ma.agentshield.premium;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import ma.agentshield.approvals.ApprovalRepository;
import ma.agentshield.auditlog.AuditLogService;
import ma.agentshield.auth.Role;
import ma.agentshield.auth.UserAccount;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.support.PostgresTestConfig;
import ma.agentshield.support.TestCredentials;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * Finalisation premium : agregations du tableau de bord (coherence des KPI, periode precedente, exclusion du banc), journal
 * d'audit en ajout seul, incidents, recherche et evenements associes, compteurs d'approbation, permissions de session.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PremiumDashboardApiTest {

    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate db;
    @Autowired private ApprovalRepository approvals;
    @Autowired private UserAccountRepository users;
    @Autowired private PasswordEncoder encoder;
    @Autowired private AuditLogService audit;
    @Autowired private ObjectMapper json;
    @MockitoBean private AiServiceClient aiClient;

    private static RequestPostProcessor analyst() { return user("analyste").roles("ANALYST"); }
    private static RequestPostProcessor approver() { return user("approb").roles("APPROVER"); }
    private static RequestPostProcessor admin() { return user("admin").roles("ADMIN"); }

    @BeforeEach
    void clean() {
        db.update("DELETE FROM incident_notes");
        db.update("DELETE FROM incidents");
        approvals.deleteAll();
        db.update("DELETE FROM events");
        db.execute("ALTER TABLE audit_log DISABLE TRIGGER trg_audit_log_append_only");
        db.update("DELETE FROM audit_log");
        db.execute("ALTER TABLE audit_log ENABLE TRIGGER trg_audit_log_append_only");
    }

    private UUID event(String corr, String module, String attack, String decision, String risk, Instant at, boolean simulation) {
        UUID id = UUID.randomUUID();
        UUID sim = null;
        if (simulation) {
            sim = UUID.randomUUID();
            db.update("INSERT INTO simulations(id, scenario_id, status) VALUES (?, 'demo', 'COMPLETED')", sim);
        }
        db.update("INSERT INTO events(id, occurred_at, module, attack_type, decision, risk_level, score, reason, correlation_id,"
                + " simulation_id, stage, latency_ms, reason_code) VALUES (?,?,?,?,?,?,0.9,'r',?,?,?,?,?)",
                id, Timestamp.from(at), module, attack, decision, risk, corr, sim, "input", 2.5, module + "_CODE");
        return id;
    }

    @Test
    void kpisAreComputedPerRequestWithTheMostSevereDecisionAndSimulationsAreExcluded() throws Exception {
        Instant now = Instant.now();
        // requete 1 : A ALLOW + ENGINE BLOCK -> une requete bloquee (et une menace)
        event("r1", "A", "direct_injection", "BLOCK", "high", now.minusSeconds(60), false);
        event("r1", "ENGINE", "direct_injection", "BLOCK", "high", now.minusSeconds(59), false);
        // requete 2 : D SANITIZE -> une requete nettoyee
        event("r2", "D", "data_leak", "SANITIZE", "medium", now.minusSeconds(50), false);
        // requete 3 : ALLOW
        event("r3", "A", "none", "ALLOW", "low", now.minusSeconds(40), false);
        // requete 4 : phishing (e-mail suspect)
        event("r4", "B", "phishing", "SANITIZE", "medium", now.minusSeconds(30), false);
        // banc de simulation : exclu par defaut
        event("s1", "A", "direct_injection", "BLOCK", "high", now.minusSeconds(20), true);
        // periode precedente (7 jours avant)
        event("old", "A", "none", "ALLOW", "low", now.minus(9, ChronoUnit.DAYS), false);

        mvc.perform(get("/api/dashboard/summary").param("range", "7d").with(analyst()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.kpis.analyzedRequests").value(4))
                .andExpect(jsonPath("$.kpis.blocked").value(1))
                .andExpect(jsonPath("$.kpis.sanitized").value(2))
                .andExpect(jsonPath("$.kpis.allowed").value(1))
                .andExpect(jsonPath("$.kpis.threats").value(3))
                .andExpect(jsonPath("$.kpis.suspiciousEmails").value(1))
                .andExpect(jsonPath("$.decisions.BLOCK").value(1))
                .andExpect(jsonPath("$.decisions.SANITIZE").value(2))
                .andExpect(jsonPath("$.decisions.ALLOW").value(1))
                .andExpect(jsonPath("$.byCategory.phishing").value(1))
                .andExpect(jsonPath("$.byGuard.A.BLOCK").value(1))
                .andExpect(jsonPath("$.previous.available").value(true))
                .andExpect(jsonPath("$.previous.analyzedRequests").value(1))
                .andExpect(jsonPath("$.recent[0].correlationId").value("r4"))
                .andExpect(jsonPath("$.latency.A.n").value(2))
                .andExpect(jsonPath("$.definitions.analyzedRequests").isNotEmpty());

        mvc.perform(get("/api/dashboard/summary").param("range", "7d").param("includeSimulations", "true").with(analyst()))
                .andExpect(jsonPath("$.kpis.analyzedRequests").value(5))
                .andExpect(jsonPath("$.kpis.blocked").value(2));
    }

    @Test
    void timelineHasOneBucketPerHourOver24HoursAndCountsMatchTheKpis() throws Exception {
        Instant now = Instant.now();
        event("t1", "A", "direct_injection", "BLOCK", "high", now.minus(3, ChronoUnit.HOURS), false);
        event("t2", "A", "none", "ALLOW", "low", now.minusSeconds(10), false);
        String body = mvc.perform(get("/api/dashboard/summary").param("range", "24h").param("tz", "Africa/Casablanca").with(analyst()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.period.bucket").value("hour"))
                .andReturn().getResponse().getContentAsString();
        JsonNode root = json.readTree(body);
        assertThat(root.path("timeline").size()).isBetween(24, 25);
        long requests = 0, threats = 0;
        for (JsonNode b : root.path("timeline")) { requests += b.path("requests").asLong(); threats += b.path("threats").asLong(); }
        assertThat(requests).isEqualTo(root.path("kpis").path("analyzedRequests").asLong()).isEqualTo(2);
        assertThat(threats).isEqualTo(1);
    }

    @Test
    void invalidPeriodsAreRefused() throws Exception {
        mvc.perform(get("/api/dashboard/summary").param("range", "1y").with(analyst())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/dashboard/summary").param("range", "custom").param("from", "2026-01-02T00:00:00Z")
                .param("to", "2026-01-01T00:00:00Z").with(analyst())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/dashboard/summary").param("tz", "Mars/Olympus").with(analyst())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/dashboard/summary").param("range", "custom").param("from", "2026-01-01T00:00:00Z")
                .param("to", "2026-01-08T00:00:00Z").with(analyst())).andExpect(status().isOk())
                .andExpect(jsonPath("$.period.bucket").value("day")).andExpect(jsonPath("$.timeline", hasSize(7)));
    }

    @Test
    void securityEventsCanBeSearchedFilteredBySourceAndLinkedByCorrelation() throws Exception {
        Instant now = Instant.now();
        UUID first = event("corr-abc", "A", "direct_injection", "BLOCK", "high", now.minusSeconds(5), false);
        event("corr-abc", "ENGINE", "direct_injection", "BLOCK", "high", now.minusSeconds(4), false);
        event("autre", "D", "data_leak", "SANITIZE", "medium", now.minusSeconds(3), true);
        mvc.perform(get("/api/security/events").param("search", "CORR-ABC").with(analyst()))
                .andExpect(jsonPath("$.total").value(2));
        mvc.perform(get("/api/security/events").param("source", "simulation").with(analyst()))
                .andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items[0].source").value("simulation"));
        mvc.perform(get("/api/security/events").param("source", "live").param("threatsOnly", "true").with(analyst()))
                .andExpect(jsonPath("$.total").value(2)).andExpect(jsonPath("$.items[0].latencyMs").value(2.5))
                .andExpect(jsonPath("$.items[0].stage").value("input"));
        mvc.perform(get("/api/security/events/" + first + "/related").with(analyst()))
                .andExpect(status().isOk()).andExpect(jsonPath("$", hasSize(2)))
                .andExpect(jsonPath("$[0].excerpt").doesNotExist());
        mvc.perform(get("/api/security/events").param("source", "everything").with(analyst())).andExpect(status().isBadRequest());
    }

    @Test
    void auditLogIsAppendOnlyReadOnlyAndExportIsAdminOnlyAndTraced() throws Exception {
        audit.record(AuditLogService.Entry.of("analyste", "WORKSPACE_RUN", "SUCCESS").resource("conversation", UUID.randomUUID())
                .decision("BLOCK", "ENGINE").correlation("c-1").details(java.util.Map.of("note", "API_KEY=sk-live-1234567890abcdef")));
        mvc.perform(get("/api/audit/log").with(analyst()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].action").value("WORKSPACE_RUN"))
                .andExpect(jsonPath("$.items[0].decision").value("BLOCK"))
                .andExpect(jsonPath("$.items[0].details.note", not(containsString("sk-live-1234567890abcdef"))))
                .andExpect(jsonPath("$.facets.actions", hasItem("WORKSPACE_RUN")));
        mvc.perform(get("/api/audit/log").param("decision", "ALLOW").with(admin())).andExpect(jsonPath("$.total").value(0));
        // l'approbateur ne voit rien hors des demandes d'approbation, meme en filtrant explicitement
        mvc.perform(get("/api/audit/log").with(approver())).andExpect(status().isOk()).andExpect(jsonPath("$.total").value(0));
        mvc.perform(get("/api/audit/log/export").with(analyst())).andExpect(status().isForbidden());
        mvc.perform(get("/api/audit/log/export").with(admin())).andExpect(status().isOk())
                .andExpect(content().string(containsString("WORKSPACE_RUN")));
        assertThat(db.queryForObject("SELECT count(*) FROM audit_log WHERE action = 'AUDIT_EXPORTED'", Long.class)).isEqualTo(1);
        // en base : aucune modification ni suppression possible
        assertThatThrownBy(() -> db.update("UPDATE audit_log SET actor = 'pirate'")).hasMessageContaining("ajout seul");
        assertThatThrownBy(() -> db.update("DELETE FROM audit_log")).hasMessageContaining("ajout seul");
    }

    @Test
    void loginSuccessAndFailureAreTracedWithoutTheTypedValue() throws Exception {
        users.findByUsername("auditeur").ifPresent(users::delete);
        String pwd = TestCredentials.random();
        users.save(new UserAccount("auditeur", encoder.encode(pwd), Role.ANALYST, null));
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"auditeur\",\"password\":\"" + pwd + "\"}")).andExpect(status().isOk())
                .andExpect(jsonPath("$.permissions", hasItem("audit:view")))
                .andExpect(jsonPath("$.permissions", not(hasItem("approvals:decide"))));
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"motdepasse-tape-par-erreur\",\"password\":\"x\"}")).andExpect(status().isUnauthorized());
        assertThat(db.queryForList("SELECT actor || ':' || outcome FROM audit_log WHERE action = 'AUTH_LOGIN' ORDER BY occurred_at", String.class))
                .containsExactly("auditeur:SUCCESS", AuditLogService.UNKNOWN + ":FAILURE");
        users.findByUsername("auditeur").ifPresent(users::delete); // la trace survit a la suppression du compte
        assertThat(db.queryForObject("SELECT count(*) FROM audit_log WHERE actor = 'auditeur'", Long.class)).isEqualTo(1);
    }

    @Test
    void incidentWorkflowIsPersistentTracedAndRestrictedToAnalystsAndAdmins() throws Exception {
        UUID ev = event("inc-1", "B", "indirect_injection", "BLOCK", "high", Instant.now(), false);
        String body = "{\"eventId\":\"" + ev + "\",\"note\":\"Analyse en cours, cle sk-live-1234567890abcdef\"}";
        mvc.perform(post("/api/incidents").with(csrf()).with(approver()).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isForbidden());
        String created = mvc.perform(post("/api/incidents").with(csrf()).with(analyst()).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.status").value("OPEN"))
                .andExpect(jsonPath("$.severity").value("high")).andExpect(jsonPath("$.category").value("indirect_injection"))
                .andExpect(jsonPath("$.correlationId").value("inc-1"))
                .andExpect(jsonPath("$.timeline[0].body", not(containsString("sk-live-1234567890abcdef"))))
                .andReturn().getResponse().getContentAsString();
        String id = json.readTree(created).path("id").asText();
        mvc.perform(post("/api/incidents").with(csrf()).with(analyst()).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isConflict());
        mvc.perform(post("/api/incidents/" + id + "/status").with(csrf()).with(admin()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"status\":\"INVESTIGATING\"}")).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("INVESTIGATING"));
        mvc.perform(post("/api/incidents/" + id + "/status").with(csrf()).with(admin()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"status\":\"INVESTIGATING\"}")).andExpect(status().isConflict());
        mvc.perform(post("/api/incidents/" + id + "/notes").with(csrf()).with(analyst()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"body\":\"<script>alert(1)</script>\"}")).andExpect(status().isOk())
                .andExpect(jsonPath("$.timeline", hasSize(3)));
        mvc.perform(post("/api/incidents/" + id + "/status").with(csrf()).with(analyst()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"status\":\"CLOSED\",\"note\":\"Faux positif confirme\"}")).andExpect(status().isOk())
                .andExpect(jsonPath("$.closedAt").isNotEmpty());
        mvc.perform(get("/api/incidents").param("status", "CLOSED").with(analyst()))
                .andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.counts.CLOSED").value(1));
        mvc.perform(get("/api/dashboard/summary").with(analyst())).andExpect(jsonPath("$.kpis.openIncidents").value(0));
        assertThat(db.queryForList("SELECT action FROM audit_log WHERE resource_type = 'incident' ORDER BY occurred_at", String.class))
                .containsExactly("INCIDENT_OPENED", "INCIDENT_STATUS_CHANGED", "INCIDENT_NOTE_ADDED", "INCIDENT_STATUS_CHANGED");
    }

    @Test
    void approvalStatsUseTheEffectiveStatusAndAreReservedToApprovers() throws Exception {
        db.update("INSERT INTO approvals(id, status, tool_name, parameters_hash, risk_level, reason, expires_at) VALUES"
                + " (gen_random_uuid(), 'PENDING', 'send_email', repeat('a',64), 'high', 'r', now() + interval '1 hour'),"
                + " (gen_random_uuid(), 'PENDING', 'send_email', repeat('b',64), 'high', 'r', now() - interval '1 hour')");
        db.update("INSERT INTO approvals(id, status, tool_name, parameters_hash, risk_level, reason, expires_at, execution_status) VALUES"
                + " (gen_random_uuid(), 'APPROVED', 'share_drive_file', repeat('c',64), 'medium', 'r', now(), 'EXECUTED')");
        mvc.perform(get("/api/approvals/stats").with(approver())).andExpect(status().isOk())
                .andExpect(jsonPath("$.byStatus.PENDING").value(1)).andExpect(jsonPath("$.byStatus.EXPIRED").value(1))
                .andExpect(jsonPath("$.byExecution.EXECUTED").value(1)).andExpect(jsonPath("$.total").value(3));
        mvc.perform(get("/api/approvals/stats").with(analyst())).andExpect(status().isForbidden());
        mvc.perform(get("/api/approvals").param("search", "drive").with(admin())).andExpect(jsonPath("$.total").value(1));
        mvc.perform(get("/api/approvals").param("tool", "send_email").param("status", "PENDING").with(admin()))
                .andExpect(jsonPath("$.total").value(1));
        mvc.perform(get("/api/approvals").param("tool", "Drop Table").with(admin())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/dashboard/summary").with(analyst())).andExpect(jsonPath("$.kpis.pendingApprovals").value(1));
    }

    @Test
    void aSimulatedOrUnavailableAgentIsRefusedAndTheFailureIsTraced() throws Exception {
        users.findByUsername("redacteur").ifPresent(users::delete);
        users.save(new UserAccount("redacteur", encoder.encode(TestCredentials.random()), Role.ANALYST, null));
        // Le service IA repond avec un LLM simule : le backend refuse de presenter une simulation comme un vrai resultat.
        org.mockito.BDDMockito.given(aiClient.runWorkspace(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyString()))
                .willAnswer(inv -> json.readTree("{\"finalDecision\":\"ALLOW\",\"correlationId\":\"" + inv.getArgument(1) + "\",\"llm\":{\"simulated\":true}}"));
        String conv = json.readTree(mvc.perform(post("/api/workspace/conversations").with(user("redacteur").roles("ANALYST")).with(csrf()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).path("id").asText();
        mvc.perform(post("/api/workspace/conversations/" + conv + "/runs").with(user("redacteur").roles("ANALYST")).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"requestId\":\"" + UUID.randomUUID() + "\",\"message\":\"Bonjour\"}"))
                .andExpect(status().isServiceUnavailable());
        assertThat(db.queryForList("SELECT action || ':' || outcome FROM audit_log WHERE actor = 'redacteur'", String.class))
                .containsExactly("WORKSPACE_RUN:FAILURE");
        assertThat(db.queryForObject("SELECT count(*) FROM events", Long.class)).isZero(); // aucun verdict invente
        db.update("DELETE FROM workspace_runs WHERE conversation_id = ?::uuid", conv);
        db.update("DELETE FROM workspace_conversations WHERE id = ?::uuid", conv);
        users.findByUsername("redacteur").ifPresent(users::delete);
    }
}
