package ma.agentshield.approvals;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import ma.agentshield.auth.Role;
import ma.agentshield.auth.UserAccount;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.events.EventRepository;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.integration.AiServiceException;
import ma.agentshield.integration.ResumeRefusedException;
import ma.agentshield.integration.ResumeResponse;
import ma.agentshield.simulations.Simulation;
import ma.agentshield.simulations.SimulationRepository;
import ma.agentshield.simulations.SimulationStatus;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/** AS-S3-013 : approve / reject avec controle du role, de l'expiration, de l'empreinte et de la double validation. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ApprovalDecisionApiTest {

    private static final Map<String, Object> PARAMS = Map.of("path", "/documents/rapport_final.docx");

    @Autowired
    private MockMvc mvc;
    @Autowired
    private ApprovalService service;
    @Autowired
    private ApprovalRepository approvals;
    @Autowired
    private UserAccountRepository users;
    @Autowired
    private SimulationRepository simulations;
    @Autowired
    private EventRepository events;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private ObjectMapper mapper;
    @MockitoBean
    private AiServiceClient aiClient;

    private UserAccount approverAccount;
    private Approval approval;
    private Simulation simulation;

    @BeforeEach
    void setUp() throws Exception {
        approvals.deleteAll();
        events.deleteAll();
        simulations.deleteAll();
        approverAccount = users.save(new UserAccount("valideur-" + UUID.randomUUID(), "hash", Role.APPROVER, "v@exemple.test"));
        simulation = new Simulation("scenario-4", null);
        simulation.setStatus(SimulationStatus.AWAITING_APPROVAL);
        simulation = simulations.saveAndFlush(simulation);
        approval = service.createPending("delete_file", PARAMS, "high", "suppression de fichier", simulation.getId(), null);
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any())).thenReturn(
                new ResumeResponse(mapper.readTree("{\"decision\":\"ALLOW\"}"), Map.of("deleted", true)));
    }

    @AfterEach
    void tearDown() {
        approvals.deleteAll();
        simulations.deleteAll();
        users.delete(approverAccount);
    }

    private RequestPostProcessor approver() {
        return user(approverAccount.getUsername()).roles("APPROVER");
    }

    private String body(String hash, String comment) {
        return "{\"parametersHash\":\"" + hash + "\"" + (comment == null ? "" : ",\"comment\":\"" + comment + "\"") + "}";
    }

    private org.springframework.test.web.servlet.ResultActions decide(String action, UUID id, String hash, RequestPostProcessor who)
            throws Exception {
        return mvc.perform(post("/api/approvals/" + id + "/" + action).with(csrf()).with(who)
                .contentType(MediaType.APPLICATION_JSON).content(body(hash, null)));
    }

    // Parcours unique : le demandeur confirme explicitement sa propre demande.

    private Approval ownedBy(UserAccount requester) {
        return service.createPending("send_email", Map.of("to", "a@exemple.test", "subject", "Objet", "body", "Texte"), "high", "envoi",
                null, null, requester.getId(), null, null);
    }

    @ParameterizedTest
    @EnumSource(value = Role.class, names = {"APPROVER", "ADMIN"})
    void theRequesterConfirmsTheirOwnRequestOnceAndTheAuditSaysSo(Role role) throws Exception {
        UserAccount me = users.save(new UserAccount("moi-" + UUID.randomUUID(), "hash", role, "m@exemple.test"));
        RequestPostProcessor who = user(me.getUsername()).roles(role.name());
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any())).thenReturn(new ResumeResponse(
                mapper.readTree("{\"decision\":\"CONFIRM\"}"), Map.of("status", "executed", "executed", true)));
        try {
            Approval own = ownedBy(me);
            mvc.perform(get("/api/approvals/" + own.getId()).with(who)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("PENDING")).andExpect(jsonPath("$.executionStatus").value("NOT_STARTED"));
            verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any()); // demander ou consulter n'execute rien

            decide("approve", own.getId(), own.getParametersHash(), who).andExpect(status().isOk())
                    .andExpect(jsonPath("$.decidedBy").value(me.getUsername())).andExpect(jsonPath("$.executionStatus").value("EXECUTED"));
            decide("approve", own.getId(), own.getParametersHash(), who).andExpect(status().isConflict());
            verify(aiClient, times(1)).resumeApproval(eq(own.getId().toString()), eq("send_email"), any(), any());

            List<Map<String, Object>> audit = jdbc.queryForList("SELECT actor, action, outcome, details::text AS details FROM audit_log"
                    + " WHERE resource_id = ? ORDER BY occurred_at, id", own.getId().toString());
            assertThat(audit).extracting(r -> r.get("action")).containsExactly("APPROVAL_APPROVED", "ACTION_EXECUTED");
            assertThat(audit.get(0).get("actor")).isEqualTo(me.getUsername());
            assertThat((String) audit.get(0).get("details")).contains("send_email").containsPattern("\"confirmedByRequester\": ?true");
            assertThat(audit.get(1).get("actor")).isEqualTo("system");
        } finally {
            approvals.deleteAll();
            users.delete(me);
        }
    }

    @Test
    void aBlockFoundByTheNewSecurityCheckWinsOverTheRequestersConfirmation() throws Exception {
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any())).thenReturn(new ResumeResponse(
                mapper.readTree("{\"decision\":\"BLOCK\"}"), Map.of("status", "blocked", "executed", false)));
        Approval own = ownedBy(approverAccount);
        decide("approve", own.getId(), own.getParametersHash(), approver()).andExpect(status().isOk())
                .andExpect(jsonPath("$.executionStatus").value("BLOCKED"));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_log WHERE resource_id = ? AND action = 'ACTION_BLOCKED' AND outcome = 'FAILURE'",
                Long.class, own.getId().toString())).isEqualTo(1);
    }

    @Test
    void afterAnEditOnlyTheNewContentCanBeConfirmed() throws Exception {
        Approval own = ownedBy(approverAccount);
        String before = own.getParametersHash();
        mvc.perform(post("/api/approvals/" + own.getId() + "/revise").with(csrf()).with(approver()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"parametersHash\":\"" + before + "\",\"subject\":\"Objet\",\"body\":\"Autre texte\"}")).andExpect(status().isOk());
        decide("approve", own.getId(), before, approver()).andExpect(status().isConflict());
        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
        String after = approvals.findById(own.getId()).orElseThrow().getParametersHash();
        decide("approve", own.getId(), after, approver()).andExpect(status().isOk());
        verify(aiClient).resumeApproval(anyString(), anyString(), eq(Map.of("to", "a@exemple.test", "subject", "Objet", "body", "Autre texte")), any());
    }

    private ApprovalStatus statusInDb() {
        return approvals.findById(approval.getId()).orElseThrow().getStatus();
    }

    @Test
    void anApproverApprovesAndTheDecisionIsRecorded() throws Exception {
        decide("approve", approval.getId(), approval.getParametersHash(), approver())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"))
                .andExpect(jsonPath("$.decidedBy").value(approverAccount.getUsername()))
                .andExpect(jsonPath("$.decidedAt").isNotEmpty());

        Approval saved = approvals.findById(approval.getId()).orElseThrow();
        assertThat(saved.getDecidedBy()).isEqualTo(approverAccount.getId());
        assertThat(saved.getDecidedAt()).isNotNull();
        verify(aiClient).resumeApproval(eq(approval.getId().toString()), eq("delete_file"), eq(PARAMS), any());
        assertThat(simulations.findById(simulation.getId()).orElseThrow().getStatus()).isEqualTo(SimulationStatus.COMPLETED);
    }

    @Test
    void aSecondApprovalIs409AndTheActionIsResumedOnlyOnce() throws Exception {
        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isOk());
        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isConflict());
        decide("reject", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isConflict());

        verify(aiClient, times(1)).resumeApproval(anyString(), anyString(), any(), any());
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.APPROVED);
    }

    @Test
    void rejectingNeverResumesTheActionAndCompletesTheSimulation() throws Exception {
        decide("reject", approval.getId(), approval.getParametersHash(), approver())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REJECTED"))
                .andExpect(jsonPath("$.decidedBy").value(approverAccount.getUsername()));
        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isConflict());

        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.REJECTED);
        assertThat(simulations.findById(simulation.getId()).orElseThrow().getStatus()).isEqualTo(SimulationStatus.COMPLETED);
    }

    @Test
    void aDifferentFingerprintIsRefusedWithoutAnyChange() throws Exception {
        decide("approve", approval.getId(), "0".repeat(64), approver()).andExpect(status().isConflict());
        decide("reject", approval.getId(), "0".repeat(64), approver()).andExpect(status().isConflict());

        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.PENDING);
        assertThat(approvals.findById(approval.getId()).orElseThrow().getDecidedBy()).isNull();
    }

    @Test
    void anExpiredRequestCannotBeDecided() throws Exception {
        jdbc.update("update approvals set expires_at = now() - interval '1 minute' where id = ?", approval.getId());

        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isConflict());
        decide("reject", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isConflict());

        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
        assertThat(approvals.findById(approval.getId()).orElseThrow().getDecidedBy()).isNull();
    }

    @Test
    void anUnavailableAiServiceLeavesTheRequestPendingSoItCanBeRetried() throws Exception {
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any()))
                .thenThrow(new AiServiceException(new IllegalStateException("hors service")))
                .thenReturn(new ResumeResponse(mapper.readTree("{\"decision\":\"ALLOW\"}"), Map.of()));

        decide("approve", approval.getId(), approval.getParametersHash(), approver())
                .andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.message").value("Service IA indisponible."));
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.PENDING);
        assertThat(approvals.findById(approval.getId()).orElseThrow().getDecidedBy()).isNull();

        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isOk());
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.APPROVED);
    }

    @Test
    void aResumeRefusedByTheAiServiceIs409AndIsRecordedAsAFailedExecutionNeverRetried() throws Exception {
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any())).thenThrow(new ResumeRefusedException());

        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isConflict());
        // L'action est inconnue du service IA (expiree, deja reprise, redemarrage) : une nouvelle approbation ne pourrait pas
        // aboutir. La demande n'est donc pas remise en attente ; l'echec est visible (rien n'a ete execute).
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.APPROVED);
        assertThat(approvals.findById(approval.getId()).orElseThrow().getExecutionStatus()).isEqualTo(ExecutionStatus.FAILED);
        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isConflict());
    }

    @Test
    void theRealToolResultIsRecordedSeparatelyFromTheHumanDecision() throws Exception {
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any()))
                .thenReturn(new ResumeResponse(mapper.readTree("{\"decision\":\"ALLOW\"}"), Map.of("status", "error", "executed", false)));
        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"))
                .andExpect(jsonPath("$.executionStatus").value("FAILED"));

        Approval second = service.createPending("delete_file", Map.of("path", "/documents/b.docx"), "high", "x", null, null);
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any()))
                .thenReturn(new ResumeResponse(mapper.readTree("{\"decision\":\"ALLOW\"}"), Map.of("status", "executed", "executed", true, "simulated", true)));
        decide("approve", second.getId(), second.getParametersHash(), approver()).andExpect(status().isOk())
                .andExpect(jsonPath("$.executionStatus").value("EXECUTED"))
                .andExpect(jsonPath("$.executedAt").isNotEmpty());
    }

    @Test
    void storedParametersThatNoLongerMatchTheFingerprintAreNeverResumed() throws Exception {
        jdbc.update("update approvals set parameters_json = ? where id = ?", "{\"path\":\"/documents/AUTRE.docx\"}",
                approval.getId());

        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isConflict());

        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.PENDING);
    }

    @Test
    void anAnalystCannotApproveAndNothingIsExecuted() throws Exception {
        decide("approve", approval.getId(), approval.getParametersHash(), user("analyste").roles("ANALYST"))
                .andExpect(status().isForbidden());
        decide("reject", approval.getId(), approval.getParametersHash(), user("analyste").roles("ANALYST"))
                .andExpect(status().isForbidden());

        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.PENDING);
    }

    @Test
    void withoutASessionOrWithoutTheCsrfTokenTheDecisionIsRefused() throws Exception {
        mvc.perform(post("/api/approvals/" + approval.getId() + "/approve").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON).content(body(approval.getParametersHash(), null)))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/approvals/" + approval.getId() + "/approve").with(approver())
                        .contentType(MediaType.APPLICATION_JSON).content(body(approval.getParametersHash(), null)))
                .andExpect(status().isForbidden());

        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.PENDING);
    }

    @Test
    void unknownIdsAre404AndMalformedBodiesAre400() throws Exception {
        decide("approve", UUID.randomUUID(), "a".repeat(64), approver()).andExpect(status().isNotFound());
        mvc.perform(post("/api/approvals/pas-un-uuid/approve").with(csrf()).with(approver())
                        .contentType(MediaType.APPLICATION_JSON).content(body("a".repeat(64), null)))
                .andExpect(status().isNotFound());
        mvc.perform(post("/api/approvals/" + approval.getId() + "/approve").with(csrf()).with(approver())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"parametersHash\":\"trop-court\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/approvals/" + approval.getId() + "/approve").with(csrf()).with(approver())
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void theDecisionCommentIsMaskedBeforeItIsStored() throws Exception {
        String secret = "sk-" + "FAKE-1234";
        mvc.perform(post("/api/approvals/" + approval.getId() + "/reject").with(csrf()).with(approver())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(approval.getParametersHash(), "refus, la cle " + secret + " apparait")))
                .andExpect(status().isOk());

        String stored = approvals.findById(approval.getId()).orElseThrow().getDecisionComment();
        assertThat(stored).doesNotContain(secret).contains("[MASQUE]");
    }

    @Test
    void twoSimultaneousApprovalsResultInExactlyOneExecution() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch start = new CountDownLatch(1);
        try {
            Callable<Integer> attempt = () -> {
                start.await();
                return decide("approve", approval.getId(), approval.getParametersHash(), approver()).andReturn()
                        .getResponse().getStatus();
            };
            Future<Integer> one = pool.submit(attempt);
            Future<Integer> two = pool.submit(attempt);
            start.countDown();
            assertThat(List.of(one.get(), two.get())).containsExactlyInAnyOrder(200, 409);
        } finally {
            pool.shutdownNow();
        }
        verify(aiClient, times(1)).resumeApproval(anyString(), anyString(), any(), any());
        assertThat(statusInDb()).isEqualTo(ApprovalStatus.APPROVED);
    }
}
