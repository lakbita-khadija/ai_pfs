package ma.agentshield.workspace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.UUID;
import ma.agentshield.auth.Role;
import ma.agentshield.auth.UserAccount;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.support.PostgresTestConfig;
import ma.agentshield.support.StubAiService;
import ma.agentshield.support.TestCredentials;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * P0 : envoi d'un e-mail redige. Le bouton « Envoyer » ne repasse plus par le texte libre et le LLM : les parametres exacts du
 * brouillon sont controles (service IA), une approbation liee au demandeur, a la conversation et au brouillon est creee, son etat
 * REEL (en attente, refusee, envoyee, echec) est relu dans l'historique, et l'execution n'a lieu qu'apres la decision d'un approbateur.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class WorkspaceDraftSendApiTest {

    private static final StubAiService AI = new StubAiService();
    private static final ObjectMapper JSON = new ObjectMapper();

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
    @Autowired
    private UserAccountRepository users;

    private static final String DRAFT = """
            {"correlationId":"%s","finalDecision":"ALLOW","totalMs":12.0,"halted":null,"llm":{"simulated":false},
             "response":"Voici une proposition.",
             "composition":{"kind":"email","subject":"Candidature PFE","body":"Madame, Monsieur,\\n\\nJe sollicite un stage PFE.\\n\\nCordialement"},
             "events":[{"module":"A","stage":"input","decision":"ALLOW"},{"module":"D","stage":"final_response","decision":"ALLOW"},{"module":"ENGINE","stage":"final_response","decision":"ALLOW"}],"toolAttempts":[],"agent":{"simulatedTools":false}}
            """;

    @BeforeEach
    void setUp() {
        for (String name : new String[] {"send-alice", "send-bob"}) {
            if (!users.existsByUsername(name)) users.save(new UserAccount(name, TestCredentials.random(), Role.ANALYST, name + "@exemple.test"));
        }
        if (!users.existsByUsername("send-approver")) users.save(new UserAccount("send-approver", TestCredentials.random(), Role.APPROVER, "a@exemple.test"));
        AI.respondWith("/internal/security/analyze", body -> {
            try {
                String text = JSON.readTree(body).path("text").asText();
                return new String[] {"200", JSON.writeValueAsString(java.util.Map.of("module", "D", "attackType", "none", "score", 0.0,
                        "riskLevel", "low", "reason", "ok", "correlationId", "c", "cleaned", text, "degraded", false))};
            } catch (Exception e) {
                return new String[] {"500", "{}"};
            }
        });
        // Controle du service IA : renvoie les parametres recus tels quels, action suspendue (CONFIRM).
        AI.respondWith("/internal/actions/prepare", body -> {
            try {
                JsonNode req = JSON.readTree(body);
                if (req.path("arguments").path("to").asText().contains("*")) return new String[] {"422", "{\"message\":\"invalide\"}"};
                return new String[] {"200", JSON.writeValueAsString(java.util.Map.of("decision", "CONFIRM", "correlationId", req.path("correlationId").asText(),
                        "verdicts", java.util.List.of(java.util.Map.of("module", "C", "decision", "CONFIRM", "attackType", "none", "riskLevel", "medium", "score", 0.5)),
                        "checks", java.util.List.of(
                                java.util.Map.of("module", "C", "stage", "tool_call", "decision", "CONFIRM", "riskLevel", "medium", "reasonCode", "C_UNKNOWN_RECIPIENT"),
                                java.util.Map.of("module", "ENGINE", "stage", "tool_call", "decision", "CONFIRM", "reasonCode", "texte libre <b>"),
                                java.util.Map.of("module", "X", "decision", "ALLOW")),
                        "pending", java.util.Map.of("actionId", "a-1", "kind", "tool_call", "tool", "send_email", "arguments", req.path("arguments"), "riskLevel", "medium",
                                "reason", "destinataire inconnu", "status", "pending")))};
            } catch (Exception e) {
                return new String[] {"500", "{}"};
            }
        });
    }

    private static RequestPostProcessor alice() {
        return user("send-alice").roles("ANALYST");
    }

    private static RequestPostProcessor bob() {
        return user("send-bob").roles("ANALYST");
    }

    private static RequestPostProcessor approver() {
        return user("send-approver").roles("APPROVER");
    }

    private String[] draft() throws Exception {
        String conv = JSON.readTree(mvc.perform(post("/api/workspace/conversations").with(csrf()).with(alice()))
                .andReturn().getResponse().getContentAsString()).path("id").asText();
        UUID run = UUID.randomUUID();
        AI.respondWith("/internal/agent/run", body -> new String[] {"200", DRAFT.formatted(run)});
        mvc.perform(post("/api/workspace/conversations/" + conv + "/runs").with(csrf()).with(alice()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"requestId\":\"" + run + "\",\"message\":\"Rédige un e-mail pour demander un stage PFE.\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.result.composition.to").doesNotExist()) // aucun destinataire invente
                .andExpect(jsonPath("$.result.composition.version").value(1));
        return new String[] {conv, run.toString()};
    }

    private String send(String conv, String run, String to, RequestPostProcessor who, int expected) throws Exception {
        return mvc.perform(post("/api/workspace/conversations/" + conv + "/runs/" + run + "/composition/send").with(csrf()).with(who)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"to\":\"" + to + "\"}"))
                .andExpect(status().is(expected)).andReturn().getResponse().getContentAsString();
    }

    @Test
    void sendCreatesOneLinkedApprovalAndTheStateFollowsTheRealExecution() throws Exception {
        String[] d = draft();
        int before = AI.received("/internal/actions/prepare").size();
        // Destinataire absent, masque ou invalide : refuse AVANT tout controle, rien n'est suspendu.
        send(d[0], d[1], "", alice(), 400);
        send(d[0], d[1], "s***@example.com", alice(), 400);
        send(d[0], d[1], "a@b.c, d@e.f", alice(), 400);
        assertThat(AI.received("/internal/actions/prepare")).hasSize(before);

        JsonNode first = JSON.readTree(send(d[0], d[1], "rh@entreprise.ma", alice(), 200)).path("composition");
        assertThat(first.path("send").path("status").asText()).isEqualTo("PENDING_APPROVAL");
        String approvalId = first.path("send").path("approvalId").asText();
        JsonNode prepared = JSON.readTree(AI.received("/internal/actions/prepare").get(AI.received("/internal/actions/prepare").size() - 1));
        assertThat(prepared.path("arguments").path("to").asText()).isEqualTo("rh@entreprise.ma");
        assertThat(prepared.path("arguments").path("subject").asText()).isEqualTo("Candidature PFE");

        // Double clic : la meme demande, aucun second controle ni seconde approbation.
        int prepares = AI.received("/internal/actions/prepare").size();
        JsonNode again = JSON.readTree(send(d[0], d[1], "rh@entreprise.ma", alice(), 200)).path("composition");
        assertThat(again.path("send").path("approvalId").asText()).isEqualTo(approvalId);
        assertThat(AI.received("/internal/actions/prepare")).hasSize(prepares);

        // Le demandeur suit sa demande ; un autre utilisateur ne la voit pas.
        mvc.perform(get("/api/workspace/approvals/" + approvalId).with(alice())).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("PENDING")).andExpect(jsonPath("$.parameters.to").value("rh@entreprise.ma"))
                .andExpect(jsonPath("$.requestedBy").value("send-alice"))
                // Controles de l'ENVOI (Guard C, moteur suspendu), pas ceux du message de chat (moteur ALLOW) ; origine annoncee.
                .andExpect(jsonPath("$.fromDraft").value(true))
                .andExpect(jsonPath("$.guardDecisions[?(@.module=='C')].reasonCode").value("C_UNKNOWN_RECIPIENT"))
                .andExpect(jsonPath("$.guardDecisions[?(@.module=='ENGINE')].decision").value("CONFIRM"))
                .andExpect(jsonPath("$.guardDecisions[?(@.module=='A')].decision").value("ALLOW"))
                .andExpect(jsonPath("$.guardDecisions.length()").value(3));
        mvc.perform(get("/api/workspace/approvals/" + approvalId).with(bob())).andExpect(status().isNotFound());
        // La meme demande est dans l'Approval Center.
        mvc.perform(get("/api/approvals?status=PENDING").with(approver())).andExpect(status().isOk())
                .andExpect(jsonPath("$.items[?(@.id=='" + approvalId + "')]").exists());

        // Approbation : l'outil echoue (Gmail indisponible) -> statut FAILED, jamais « envoye ».
        AI.respond("/internal/approvals/" + approvalId + "/resume", 200,
                "{\"verdict\":{\"module\":\"ENGINE\",\"decision\":\"CONFIRM\",\"score\":0.5,\"attackType\":\"none\",\"riskLevel\":\"medium\",\"reason\":\"ok\",\"correlationId\":\"c\"},"
                        + "\"result\":{\"status\":\"error\",\"executed\":false}}");
        String hash = JSON.readTree(mvc.perform(get("/api/workspace/approvals/" + approvalId).with(alice())).andReturn().getResponse().getContentAsString())
                .path("parametersHash").asText();
        mvc.perform(post("/api/approvals/" + approvalId + "/approve").with(csrf()).with(approver()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"parametersHash\":\"" + hash + "\"}")).andExpect(status().isOk()).andExpect(jsonPath("$.executionStatus").value("FAILED"));
        mvc.perform(get("/api/workspace/conversations/" + d[0] + "/runs").with(alice()))
                .andExpect(jsonPath("$[0].result.composition.send.status").value("FAILED"));
        // Une seconde approbation est refusee : jamais deux executions.
        mvc.perform(post("/api/approvals/" + approvalId + "/approve").with(csrf()).with(approver()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"parametersHash\":\"" + hash + "\"}")).andExpect(status().isConflict());
    }

    @Test
    void editingTheDraftCancelsThePendingRequestAndTheRecipientIsEditable() throws Exception {
        String[] d = draft();
        String approvalId = JSON.readTree(send(d[0], d[1], "rh@entreprise.ma", alice(), 200)).path("composition").path("send").path("approvalId").asText();
        mvc.perform(put("/api/workspace/conversations/" + d[0] + "/runs/" + d[1] + "/composition").with(csrf()).with(alice())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"subject\":\"Candidature\",\"body\":\"Bonjour,\\n\\nVersion courte.\",\"to\":\"stages@entreprise.ma\",\"version\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.composition.to").value("stages@entreprise.ma"))
                .andExpect(jsonPath("$.composition.version").value(2))
                .andExpect(jsonPath("$.composition.send").doesNotExist());
        mvc.perform(get("/api/workspace/approvals/" + approvalId).with(alice())).andExpect(jsonPath("$.status").value("CANCELLED"));
        // Version obsolete et destinataire invalide refuses.
        mvc.perform(put("/api/workspace/conversations/" + d[0] + "/runs/" + d[1] + "/composition").with(csrf()).with(alice())
                .contentType(MediaType.APPLICATION_JSON).content("{\"subject\":\"x\",\"body\":\"y\",\"version\":1}")).andExpect(status().isConflict());
        mvc.perform(put("/api/workspace/conversations/" + d[0] + "/runs/" + d[1] + "/composition").with(csrf()).with(alice())
                .contentType(MediaType.APPLICATION_JSON).content("{\"subject\":\"x\",\"body\":\"y\",\"to\":\"x***@y.com\"}")).andExpect(status().isBadRequest());
        // Un autre utilisateur ne peut pas envoyer le brouillon.
        send(d[0], d[1], "rh@entreprise.ma", bob(), 404);
    }

    @Test
    void aBlockedSendCreatesNoApprovalAndExplainsWhy() throws Exception {
        String[] d = draft();
        AI.respondWith("/internal/actions/prepare", body -> new String[] {"200", "{\"decision\":\"BLOCK\",\"correlationId\":\"c\",\"pending\":null,\"verdicts\":[],\"explanation\":null}"});
        JsonNode c = JSON.readTree(send(d[0], d[1], "rh@entreprise.ma", alice(), 200)).path("composition");
        assertThat(c.path("send").path("status").asText()).isEqualTo("BLOCKED");
        assertThat(c.path("send").has("approvalId")).isFalse();
    }

    private static final String SHA = "a".repeat(64);
    private static final String SHA2 = "b".repeat(64);

    private static String resolved(String id, String name, String sha) {
        return "{\"status\":\"resolved\",\"candidates\":[],\"analysis\":{\"decision\":\"ALLOW\",\"riskLevel\":\"high\",\"sensitiveCategories\":[\"personal_data\"],\"characters\":1200},"
                + "\"attachment\":{\"file_id\":\"" + id + "\",\"name\":\"" + name + "\",\"mime_type\":\"application/pdf\",\"size_bytes\":2048,\"md5\":\"" + "c".repeat(32)
                + "\",\"sha256\":\"" + sha + "\"}}";
    }

    private String attach(String conv, String run, String body, int expected) throws Exception {
        return mvc.perform(post("/api/workspace/conversations/" + conv + "/runs/" + run + "/composition/attachments").with(csrf()).with(alice())
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().is(expected)).andReturn().getResponse().getContentAsString();
    }

    @Test
    void realAttachmentsAreBoundToTheDraftAndAnyChangeInvalidatesTheApproval() throws Exception {
        String[] d = draft();
        // Plusieurs fichiers correspondent : rien n'est modifie, les candidats sont proposes (jamais un choix au hasard).
        AI.respondWith("/internal/attachments/resolve", body -> new String[] {"200",
                "{\"status\":\"ambiguous\",\"reason\":\"2 fichiers\",\"candidates\":[{\"fileId\":\"cvFile000001\",\"name\":\"CV FR.pdf\",\"mimeType\":\"application/pdf\"},"
                        + "{\"fileId\":\"cvFile000002\",\"name\":\"CV EN.pdf\",\"mimeType\":\"application/pdf\"},{\"fileId\":\"../etc\",\"name\":\"x\",\"mimeType\":\"application/pdf\"}]}"});
        JsonNode amb = JSON.readTree(attach(d[0], d[1], "{\"query\":\"mon CV\",\"version\":1}", 200));
        assertThat(amb.path("status").asText()).isEqualTo("ambiguous");
        assertThat(amb.path("candidates")).hasSize(2); // identifiant invalide ecarte
        assertThat(amb.path("composition").has("attachments")).isFalse();

        // Choix d'un fichier : reference exacte (SHA-256), nouvelle version.
        AI.respondWith("/internal/attachments/resolve", body -> new String[] {"200", resolved("cvFile000001", "CV FR.pdf", SHA)});
        JsonNode added = JSON.readTree(attach(d[0], d[1], "{\"fileId\":\"cvFile000001\",\"version\":1}", 200));
        assertThat(added.path("composition").path("attachments").get(0).path("sha256").asText()).isEqualTo(SHA);
        assertThat(added.path("composition").path("version").asInt()).isEqualTo(2);
        assertThat(added.path("analysis").path("sensitiveCategories").get(0).asText()).isEqualTo("personal_data");

        // L'envoi transmet les references EXACTES au controle de securite.
        JsonNode sent = JSON.readTree(send(d[0], d[1], "rh@entreprise.ma", alice(), 200)).path("composition");
        String approvalId = sent.path("send").path("approvalId").asText();
        JsonNode prepared = JSON.readTree(AI.received("/internal/actions/prepare").get(AI.received("/internal/actions/prepare").size() - 1));
        assertThat(prepared.path("arguments").path("attachments").get(0).path("file_id").asText()).isEqualTo("cvFile000001");
        assertThat(prepared.path("arguments").path("attachments").get(0).path("sha256").asText()).isEqualTo(SHA);

        // Remplacement : l'approbation en attente ne vaut plus.
        AI.respondWith("/internal/attachments/resolve", body -> new String[] {"200", resolved("cvFile000002", "CV EN.pdf", SHA2)});
        JsonNode replaced = JSON.readTree(attach(d[0], d[1], "{\"fileId\":\"cvFile000002\",\"replaceFileId\":\"cvFile000001\",\"version\":2}", 200));
        assertThat(replaced.path("composition").path("attachments")).hasSize(1);
        assertThat(replaced.path("composition").path("attachments").get(0).path("name").asText()).isEqualTo("CV EN.pdf");
        assertThat(replaced.path("composition").has("send")).isFalse();
        mvc.perform(get("/api/workspace/approvals/" + approvalId).with(alice())).andExpect(jsonPath("$.status").value("CANCELLED"));

        // Version obsolete refusee ; retrait par un autre utilisateur impossible ; retrait par le proprietaire.
        attach(d[0], d[1], "{\"fileId\":\"cvFile000001\",\"version\":1}", 409);
        mvc.perform(delete("/api/workspace/conversations/" + d[0] + "/runs/" + d[1] + "/composition/attachments/cvFile000002").with(csrf()).with(bob()))
                .andExpect(status().isNotFound());
        mvc.perform(delete("/api/workspace/conversations/" + d[0] + "/runs/" + d[1] + "/composition/attachments/cvFile000002?version=3").with(csrf()).with(alice()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.composition.attachments").doesNotExist())
                .andExpect(jsonPath("$.composition.version").value(4));
    }

    @Test
    void aRejectedOrIncoherentAttachmentIsNeverAdded() throws Exception {
        String[] d = draft();
        AI.respondWith("/internal/attachments/resolve", body -> new String[] {"200",
                "{\"status\":\"rejected\",\"reason\":\"le document contient un secret critique\",\"candidates\":[]}"});
        attach(d[0], d[1], "{\"fileId\":\"secretFile0001\"}", 422);
        // Reference sans empreinte ou avec un nom de chemin : jamais stockee.
        AI.respondWith("/internal/attachments/resolve", body -> new String[] {"200", resolved("cvFile000001", "../../passwd", SHA)});
        attach(d[0], d[1], "{\"fileId\":\"cvFile000001\"}", 503);
        AI.respondWith("/internal/attachments/resolve", body -> new String[] {"200", resolved("cvFile000001", "CV.pdf", "nothex")});
        attach(d[0], d[1], "{\"fileId\":\"cvFile000001\"}", 503);
        attach(d[0], d[1], "{\"fileId\":\"../x\"}", 400);
        attach(d[0], d[1], "{}", 400);
        mvc.perform(get("/api/workspace/conversations/" + d[0] + "/runs").with(alice()))
                .andExpect(jsonPath("$[0].result.composition.attachments").doesNotExist())
                .andExpect(jsonPath("$[0].result.composition.version").value(1));
    }
}
