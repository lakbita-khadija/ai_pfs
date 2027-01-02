package ma.agentshield.approvals;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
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
import org.springframework.dao.DataIntegrityViolationException;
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
    private UserAccount requesterAccount;
    private Approval approval;
    private Simulation simulation;

    @BeforeEach
    void setUp() throws Exception {
        approvals.deleteAll();
        events.deleteAll();
        simulations.deleteAll();
        approverAccount = users.save(new UserAccount("valideur-" + UUID.randomUUID(), "hash", Role.APPROVER, "v@exemple.test"));
        requesterAccount = account(Role.ANALYST);
        simulation = new Simulation("scenario-4", requesterAccount.getId());
        simulation.setStatus(SimulationStatus.AWAITING_APPROVAL);
        simulation = simulations.saveAndFlush(simulation);
        approval = service.createPending("delete_file", PARAMS, "high", "suppression de fichier", simulation.getId(), null, requesterAccount.getId(), null, null);
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any())).thenReturn(
                new ResumeResponse(mapper.readTree("{\"decision\":\"ALLOW\"}"), Map.of("deleted", true)));
    }

    @AfterEach
    void tearDown() {
        approvals.deleteAll();
        simulations.deleteAll();
        users.deleteAll(users.findAll().stream().filter(u -> u.getUsername().matches("(valideur|admin|approver|analyst)-[0-9a-f-]{36}")).toList());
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

    // ------------------------------------------------------------------------------------- separation des taches

    private UserAccount account(Role role) {
        return users.save(new UserAccount(role.name().toLowerCase() + "-" + UUID.randomUUID(), "hash", role, "x@exemple.test"));
    }

    private static RequestPostProcessor as(UserAccount account) {
        return user(account.getUsername()).roles(account.getRole().name());
    }

    private Approval emailBy(UserAccount who) {
        return service.createPending("send_email", Map.of("to", "a@exemple.test", "subject", "Objet", "body", "Texte"), "high", "envoi",
                null, null, who == null ? null : who.getId(), null, null);
    }

    private Approval revise(Approval a, UserAccount who, String text) throws Exception {
        mvc.perform(post("/api/approvals/" + a.getId() + "/revise").with(csrf()).with(as(who)).contentType(MediaType.APPLICATION_JSON)
                .content("{\"parametersHash\":\"" + a.getParametersHash() + "\",\"subject\":\"Objet\",\"body\":\"" + text + "\"}"))
                .andExpect(status().isOk());
        return approvals.findById(a.getId()).orElseThrow();
    }

    private List<Map<String, Object>> audit(Approval a) {
        return jdbc.queryForList("SELECT actor, action, outcome, details::text AS details FROM audit_log WHERE resource_id = ? ORDER BY occurred_at, id",
                a.getId().toString());
    }

    private void nothingResumed() {
        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
    }

    @ParameterizedTest
    @EnumSource(value = Role.class, names = {"APPROVER", "ADMIN"})
    void nobodyApprovesTheirOwnRequestEvenAnAdminCallingTheApiDirectly(Role role) throws Exception {
        UserAccount me = account(role);
        Approval own = emailBy(me);
        // Aucun champ de la requete ne permet de se faire passer pour un autre approbateur ni d'assouplir la regle.
        mvc.perform(post("/api/approvals/" + own.getId() + "/approve?approverId=" + approverAccount.getId()).with(csrf()).with(as(me))
                .header("X-User", approverAccount.getUsername()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"parametersHash\":\"" + own.getParametersHash() + "\",\"approverId\":\"" + approverAccount.getId()
                        + "\",\"decidedBy\":\"" + approverAccount.getUsername() + "\"}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.message").value(containsString("un autre compte")));
        nothingResumed();
        assertThat(approvals.findById(own.getId()).orElseThrow().getStatus()).isEqualTo(ApprovalStatus.PENDING);
        assertThat(audit(own)).singleElement().satisfies(r -> {
            assertThat(r).containsEntry("actor", me.getUsername()).containsEntry("action", "APPROVAL_SELF_DENIED").containsEntry("outcome", "DENIED");
            assertThat((String) r.get("details")).contains("OWN_REQUEST", me.getUsername());
        });
        mvc.perform(get("/api/approvals/" + own.getId()).with(as(me))).andExpect(jsonPath("$.ownRequest").value(true))
                .andExpect(jsonPath("$.approvalBlock").value("OWN_REQUEST"));
    }

    @Test
    void anIndependentApproverExecutesItOnceAndTheAuditKeepsBothIdentities() throws Exception {
        UserAccount requester = account(Role.ADMIN);
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any())).thenReturn(new ResumeResponse(
                mapper.readTree("{\"decision\":\"CONFIRM\"}"), Map.of("status", "executed", "executed", true)));
        Approval a = emailBy(requester);
        mvc.perform(get("/api/approvals/" + a.getId()).with(approver())).andExpect(jsonPath("$.requestedBy").value(requester.getUsername()))
                .andExpect(jsonPath("$.ownRequest").value(false)).andExpect(jsonPath("$.approvalBlock").doesNotExist());
        decide("approve", a.getId(), a.getParametersHash(), approver()).andExpect(status().isOk())
                .andExpect(jsonPath("$.executionStatus").value("EXECUTED"));
        decide("approve", a.getId(), a.getParametersHash(), approver()).andExpect(status().isConflict()); // rejeu
        verify(aiClient, times(1)).resumeApproval(eq(a.getId().toString()), eq("send_email"),
                eq(Map.of("to", "a@exemple.test", "subject", "Objet", "body", "Texte")), any());
        var log = audit(a);
        assertThat(log).extracting(r -> r.get("action")).containsExactly("APPROVAL_APPROVED", "ACTION_EXECUTED", "APPROVAL_REPLAY_DENIED");
        assertThat(log.get(0)).containsEntry("actor", approverAccount.getUsername());
        assertThat((String) log.get(0).get("details")).contains(requester.getUsername()).doesNotContain("a@exemple.test");
    }

    @Test
    void theDatabaseItselfRefusesASelfApproval() {
        Approval own = emailBy(approverAccount);
        assertThatThrownBy(() -> jdbc.update("UPDATE approvals SET status = 'APPROVED', decided_by = requested_by WHERE id = ?", own.getId()))
                .isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("ck_approvals_independent_approver");
    }

    @Test
    void whoeverRewroteTheContentCannotApproveItAndTheOldFingerprintIsDead() throws Exception {
        UserAccount requester = account(Role.ADMIN);
        Approval first = emailBy(requester);
        UserAccount editor = account(Role.ADMIN);
        mvc.perform(post("/api/approvals/" + first.getId() + "/revise").with(csrf()).with(approver()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"parametersHash\":\"" + first.getParametersHash() + "\",\"subject\":\"Objet\",\"body\":\"x\"}"))
                .andExpect(status().isForbidden()); // un APPROVER decide, il n'ecrit pas le contenu
        Approval edited = revise(first, editor, "Texte d'un autre administrateur");
        decide("approve", edited.getId(), first.getParametersHash(), as(editor)).andExpect(status().isConflict());
        decide("approve", edited.getId(), edited.getParametersHash(), as(editor)).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message").value(containsString("modifie le contenu")));
        edited = revise(edited, requester, "Texte du demandeur"); // une modification ulterieure ne blanchit pas la premiere
        decide("approve", edited.getId(), edited.getParametersHash(), as(editor)).andExpect(status().isForbidden());
        decide("approve", edited.getId(), edited.getParametersHash(), as(requester)).andExpect(status().isForbidden());
        nothingResumed();
        decide("approve", edited.getId(), edited.getParametersHash(), as(account(Role.APPROVER))).andExpect(status().isOk());
    }

    @Test
    void anUnknownRequesterIsRefusedBecauseTheSeparationCannotBeProven() throws Exception {
        Approval orphan = emailBy(null);
        decide("approve", orphan.getId(), orphan.getParametersHash(), approver()).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message").value(containsString("Demandeur inconnu")));
        nothingResumed();
        assertThat(audit(orphan)).singleElement().satisfies(r -> assertThat(r).containsEntry("action", "APPROVAL_UNAUTHORIZED"));
    }

    @Test
    void anOpenSessionIsNotEnoughOnceTheAccountLostItsRightsOrWasDisabled() throws Exception {
        UserAccount demoted = account(Role.ANALYST);
        decide("approve", approval.getId(), approval.getParametersHash(), user(demoted.getUsername()).roles("ADMIN")).andExpect(status().isForbidden());
        jdbc.update("UPDATE users SET enabled = false WHERE id = ?", approverAccount.getId());
        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isForbidden());
        nothingResumed();
        assertThat(audit(approval)).hasSize(2).allSatisfy(r -> assertThat(r).containsEntry("action", "APPROVAL_UNAUTHORIZED"));
    }

    @Test
    void aBlockFoundByTheNewSecurityCheckWinsOverAnIndependentApproval() throws Exception {
        when(aiClient.resumeApproval(anyString(), anyString(), any(), any())).thenReturn(new ResumeResponse(
                mapper.readTree("{\"decision\":\"BLOCK\"}"), Map.of("status", "blocked", "executed", false)));
        decide("approve", approval.getId(), approval.getParametersHash(), approver()).andExpect(status().isOk())
                .andExpect(jsonPath("$.executionStatus").value("BLOCKED"));
        assertThat(audit(approval)).extracting(r -> r.get("action")).containsExactly("APPROVAL_APPROVED", "ACTION_BLOCKED");
    }

    @Test
    void theRequesterCanWithdrawTheirOwnRequest() throws Exception {
        Approval own = emailBy(approverAccount);
        decide("reject", own.getId(), own.getParametersHash(), approver()).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REJECTED"));
        nothingResumed();
    }

    @Test
    void eachUserSeesTheirOwnRequestsAndTheApproverTheOnesToDecide() throws Exception {
        UserAccount analyst = account(Role.ANALYST);
        Approval theirs = emailBy(analyst);
        Approval mine = emailBy(approverAccount);
        mvc.perform(get("/api/workspace/approvals").with(as(analyst))).andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items[0].id").value(theirs.getId().toString()));
        mvc.perform(get("/api/workspace/approvals/" + theirs.getId()).with(as(analyst))).andExpect(jsonPath("$.approvalBlock").value("NOT_AUTHORIZED"));
        mvc.perform(get("/api/workspace/approvals/" + mine.getId()).with(as(analyst))).andExpect(status().isNotFound());
        mvc.perform(get("/api/approvals?status=PENDING&scope=decidable").with(approver())).andExpect(jsonPath("$.total").value(2)); // theirs + setUp
        mvc.perform(get("/api/approvals/stats").with(approver())).andExpect(jsonPath("$.decidable").value(2)).andExpect(jsonPath("$.total").value(3));
        mvc.perform(get("/api/approvals?scope=autre").with(approver())).andExpect(status().isBadRequest());
    }

    @Test
    void theApproverSeesTheInitialRequestTheGuardAlertsAndNoSecret() throws Exception {
        UserAccount analyst = account(Role.ANALYST);
        UUID conversation = UUID.randomUUID(), run = UUID.randomUUID();
        jdbc.update("INSERT INTO workspace_conversations(id, owner_id) VALUES (?, ?)", conversation, analyst.getId());
        jdbc.update("INSERT INTO workspace_runs(id, conversation_id, status, correlation_id, user_text, result_json) VALUES (?, ?, 'REVIEW_REQUIRED', ?, ?, ?)",
                run, conversation, run.toString(), "Envoie le rapport, cle sk-" + "FAKE-1234",
                "{\"events\":[{\"module\":\"A\",\"stage\":\"input\",\"decision\":\"ALLOW\"},{\"module\":\"C\",\"stage\":\"tool_call\",\"decision\":\"CONFIRM\","
                        + "\"riskLevel\":\"high\",\"reasonCode\":\"C_UNKNOWN_RECIPIENT\"}]}");
        Approval a = service.createPending("send_email", Map.of("to", "a@exemple.test"), "high", "envoi", null, null, analyst.getId(), conversation, run);
        mvc.perform(get("/api/approvals/" + a.getId()).with(approver())).andExpect(status().isOk())
                .andExpect(jsonPath("$.initialRequest").value(containsString("Envoie le rapport")))
                .andExpect(jsonPath("$.initialRequest").value(not(containsString("FAKE-1234"))))
                .andExpect(jsonPath("$.guardAlerts.length()").value(1)).andExpect(jsonPath("$.guardAlerts[0].module").value("C"))
                .andExpect(jsonPath("$.guardAlerts[0].reasonCode").value("C_UNKNOWN_RECIPIENT"))
                .andExpect(jsonPath("$.guardDecisions.length()").value(2)).andExpect(jsonPath("$.guardDecisions[0].decision").value("ALLOW"));
        approvals.deleteAll();
        jdbc.update("DELETE FROM workspace_runs WHERE id = ?", run);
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

        Approval second = service.createPending("delete_file", Map.of("path", "/documents/b.docx"), "high", "x", null, null, requesterAccount.getId(), null, null);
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
        assertThat(audit(approval)).hasSize(2).allSatisfy(r -> assertThat(r).containsEntry("action", "APPROVAL_UNAUTHORIZED").containsEntry("actor", "analyste"));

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
