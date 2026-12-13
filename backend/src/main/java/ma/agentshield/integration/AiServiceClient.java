package ma.agentshield.integration;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * Client du service IA (FastAPI). Chaque appel porte la cle de service ({@code X-AI-Service-Key}) et un
 * correlationId, avec un timeout de connexion et de lecture. Toute erreur devient une {@link AiServiceException}
 * generique : l'appelant decide (statut FAILED, decision BLOCK...), le backend ne laisse jamais passer une action
 * parce que le service IA est tombe.
 *
 * <p>Jamais de contenu utilisateur ni de cle dans les journaux : seulement chemin, correlationId et type d'erreur.
 */
@Component
public class AiServiceClient {

    static final String KEY_HEADER = "X-AI-Service-Key";
    static final String CORRELATION_HEADER = "X-Correlation-Id";

    private static final Logger log = LoggerFactory.getLogger(AiServiceClient.class);

    private final RestClient client;

    public AiServiceClient(RestClient.Builder builder, AiServiceProperties properties) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(properties.timeoutMs());
        factory.setReadTimeout(properties.timeoutMs());
        this.client = builder
                .baseUrl(properties.baseUrl())
                .requestFactory(factory)
                .defaultHeader(KEY_HEADER, properties.serviceKey())
                .build();
    }

    /** Execute un guard (A, B ou D) sur un texte et renvoie son verdict. */
    public Verdict analyze(String module, String text, String correlationId) {
        String id = correlationId != null ? correlationId : CorrelationIds.newId();
        return post("/internal/security/analyze", new AnalyzeRequest(module, text, "user_input", id), Verdict.class, id);
    }

    /** Fait executer un scenario par l'agent (sans ou avec protection). */
    public AgentRunResponse runAgent(AgentRunRequest request, String correlationId) {
        String id = correlationId != null ? correlationId : CorrelationIds.newId();
        return post("/internal/agent/run", request, AgentRunResponse.class, id);
    }

    /**
     * Reprend une action CONFIRM approuvee (AS-S3-002) : le backend renvoie les parametres exacts de l'action suspendue ;
     * le service refuse (409) s'ils different, repasse l'action dans le Guard C et le moteur, puis l'execute.
     * @throws ResumeRefusedException si le service repond 409
     * @throws AiServiceException pour toute autre erreur (service indisponible, reponse inexploitable)
     */
    public ResumeResponse resumeApproval(String approvalId, String tool, java.util.Map<String, Object> arguments,
            String correlationId) {
        String id = correlationId != null ? correlationId : CorrelationIds.newId();
        try {
            ResumeResponse result = client.post()
                    .uri("/internal/approvals/{id}/resume", approvalId)
                    .contentType(MediaType.APPLICATION_JSON)
                    .header(CORRELATION_HEADER, id)
                    .body(java.util.Map.of("tool", tool, "arguments", arguments == null ? java.util.Map.of() : arguments,
                            "correlationId", id))
                    .retrieve()
                    .body(ResumeResponse.class);
            if (result == null) {
                throw new AiServiceException(new IllegalStateException("reponse vide"));
            }
            return result;
        } catch (org.springframework.web.client.HttpClientErrorException.Conflict e) {
            log.warn("Reprise refusee par le service IA correlationId={}", id);
            throw new ResumeRefusedException();
        } catch (RestClientException e) {
            log.warn("Appel au service IA en echec path=/internal/approvals/{id}/resume correlationId={} erreur={}", id,
                    e.getClass().getSimpleName());
            throw new AiServiceException(e);
        }
    }

    public void reviseApproval(String approvalId, String tool, java.util.Map<String, Object> previous,
            java.util.Map<String, Object> arguments, String correlationId) {
        var result = post("/internal/approvals/" + approvalId + "/revise",
                java.util.Map.of("tool", tool, "previous", previous, "arguments", arguments, "correlationId", correlationId),
                com.fasterxml.jackson.databind.JsonNode.class, correlationId);
        if (!result.path("revised").asBoolean(false)) {
            throw new AiServiceException(new IllegalStateException("revision non confirmee"));
        }
    }

    /**
     * Valide un document importe et en extrait le texte (service IA, en memoire, sans macro). Le contenu n'est jamais journalise.
     * @throws DocumentRejectedException document refuse (422) : message destine a l'utilisateur
     * @throws AiServiceException toute autre erreur
     */
    public DocumentExtraction extractDocument(String filename, String mimeType, byte[] content, String correlationId) {
        String id = correlationId != null ? correlationId : CorrelationIds.newId();
        var body = java.util.Map.of("filename", filename, "mimeType", mimeType == null ? "" : mimeType,
                "contentBase64", java.util.Base64.getEncoder().encodeToString(content));
        try {
            return post("/internal/documents/extract", body, DocumentExtraction.class, id);
        } catch (AiServiceException e) {
            if (e.getCause() instanceof org.springframework.web.client.HttpClientErrorException.UnprocessableEntity rejected) {
                String message = "Document refuse.";
                try {
                    var node = new com.fasterxml.jackson.databind.ObjectMapper().readTree(rejected.getResponseBodyAsString());
                    String detail = node.path("message").asText("");
                    if (!detail.isBlank() && detail.length() <= 300 && !"Requête invalide".equals(detail)) message = detail;
                } catch (Exception ignored) { /* message generique */ }
                throw new DocumentRejectedException(message);
            }
            throw e;
        }
    }

    /**
     * Controle (Guard C + D + moteur) d'une action structuree issue d'un bloc de redaction, SANS execution. Reponse :
     * {@code decision} BLOCK ou CONFIRM et, pour CONFIRM, l'action suspendue {@code pending} (parametres exacts).
     * @throws ActionRejectedException parametres refuses (422)
     * @throws AiServiceException toute autre erreur
     */
    public com.fasterxml.jackson.databind.JsonNode prepareAction(String tool, java.util.Map<String, Object> arguments, String correlationId) {
        try {
            return post("/internal/actions/prepare", java.util.Map.of("tool", tool, "arguments", arguments, "correlationId", correlationId),
                    com.fasterxml.jackson.databind.JsonNode.class, correlationId);
        } catch (AiServiceException e) {
            if (e.getCause() instanceof org.springframework.web.client.HttpClientErrorException.UnprocessableEntity) {
                throw new ActionRejectedException("Destinataire, objet ou contenu invalide.");
            }
            throw e;
        }
    }

    /** Titre court genere par le LLM a partir d'un texte DEJA filtre par le DLP ; {@code null} si refuse ou indisponible. */
    public String generateTitle(String safeText, String correlationId) {
        var node = post("/internal/titles", java.util.Map.of("text", safeText, "correlationId", correlationId),
                com.fasterxml.jackson.databind.JsonNode.class, correlationId);
        String title = node.path("title").isTextual() ? node.path("title").asText().strip() : "";
        return title.isEmpty() || title.length() > 60 ? null : title;
    }

    /** Full internal response; callers must project safe fields before exposing it. */
    public com.fasterxml.jackson.databind.JsonNode runWorkspace(AgentRunRequest request, String correlationId) {
        return post("/internal/agent/run", request, com.fasterxml.jackson.databind.JsonNode.class, correlationId);
    }

    private <T> T post(String path, Object body, Class<T> responseType, String correlationId) {
        try {
            T result = client.post()
                    .uri(path)
                    .contentType(MediaType.APPLICATION_JSON)
                    .header(CORRELATION_HEADER, correlationId)
                    .body(body)
                    .retrieve()
                    .body(responseType);
            if (result == null) {
                throw new AiServiceException(new IllegalStateException("reponse vide"));
            }
            return result;
        } catch (RestClientException e) {
            // Timeout, connexion refusee, statut 4xx/5xx ou JSON illisible.
            log.warn("Appel au service IA en echec path={} correlationId={} erreur={}", path, correlationId,
                    e.getClass().getSimpleName());
            throw new AiServiceException(e);
        }
    }
}
