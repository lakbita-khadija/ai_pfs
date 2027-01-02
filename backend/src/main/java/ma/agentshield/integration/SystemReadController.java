package ma.agentshield.integration;

import org.springframework.security.access.prepost.PreAuthorize;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.actuate.health.HealthEndpoint;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class SystemReadController {
    private final RestClient ai;
    private final HealthEndpoint health;
    private final JdbcTemplate db;
    private final ma.agentshield.events.SecretMasker masker;

    public SystemReadController(AiServiceProperties properties, HealthEndpoint health, JdbcTemplate db,
            ma.agentshield.events.SecretMasker masker) {
        this.masker = masker;
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(3000);
        factory.setReadTimeout(5000);
        this.ai = RestClient.builder().baseUrl(properties.baseUrl()).requestFactory(factory)
                .defaultHeader("X-AI-Service-Key", properties.serviceKey()).build();
        this.health = health;
        this.db = db;
    }

    @GetMapping("/api/system/services")
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    public Map<String, Object> services() {
        String database;
        try { db.queryForObject("SELECT 1", Integer.class); database = "UP"; }
        catch (RuntimeException ex) { database = "DOWN"; }
        String backend = "UP".equals(health.health().getStatus().getCode()) ? "UP" : "DEGRADED";
        String aiStatus = "DOWN";
        String model = null;
        Map<String, Object> guards = new LinkedHashMap<>();
        Map<String, Object> aiInfo = new LinkedHashMap<>();
        try {
            JsonNode data = read("/internal/health");
            if ("ok".equals(data.path("status").asText())) {
                boolean degraded = !data.path("agent").path("available").asBoolean()
                        || data.path("agent").path("simulated").asBoolean()
                        || data.path("stub").asBoolean() || data.path("policy").path("reloadFailed").asBoolean();
                for (JsonNode guard : data.path("degraded")) { degraded |= guard.asBoolean(); }
                aiStatus = degraded ? "DEGRADED" : "UP";
                // Model name only (never provider URL or key), and only for a real, non-simulated LLM.
                String m = data.path("agent").path("model").asText("");
                if (!data.path("agent").path("simulated").asBoolean(true) && m.matches(SAFE_NAME)) model = m;
                // Etat REEL de chaque guard charge (le detecteur de phishing est un composant du Guard B).
                data.path("degraded").fields().forEachRemaining(f -> {
                    if (f.getKey().matches("[A-Za-z]{1,12}")) guards.put(f.getKey(), f.getValue().asBoolean() ? "DEGRADED" : "UP");
                });
                aiInfo.put("available", data.path("agent").path("available").asBoolean(false));
                aiInfo.put("simulated", data.path("agent").path("simulated").asBoolean(true));
                String provider = data.path("agent").path("provider").asText("");
                aiInfo.put("provider", provider.matches(SAFE_NAME) ? provider : null);
                aiInfo.put("model", model);
                aiInfo.put("stub", data.path("stub").asBoolean(false));
                String version = data.path("version").asText("");
                aiInfo.put("version", version.matches("[0-9A-Za-z.+-]{1,20}") ? version : null);
                JsonNode emb = data.path("embeddings");
                Map<String, Object> embeddings = new LinkedHashMap<>();
                String ep = emb.path("provider").asText(""), em = emb.path("model").asText("");
                embeddings.put("provider", ep.matches(SAFE_NAME) ? ep : null);
                embeddings.put("model", em.matches(SAFE_NAME) ? em : null);
                embeddings.put("fallback", "lexical".equals(emb.path("fallback").asText("")) ? "lexical" : null);
                aiInfo.put("embeddings", embeddings);
                aiInfo.put("policyReloadFailed", data.path("policy").path("reloadFailed").asBoolean(false));
            }
        } catch (ResponseStatusException ex) { /* no upstream evidence */ }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "UP".equals(backend) && "UP".equals(database) && "UP".equals(aiStatus) ? "UP" : "DEGRADED");
        body.put("services", List.of(Map.of("name", "Backend", "status", backend),
                        Map.of("name", "PostgreSQL", "status", database),
                        aiService(aiStatus, model)));
        body.put("guards", guards);
        body.put("ai", aiInfo);
        body.put("checkedAt", java.time.Instant.now());
        return body;
    }

    private static final String SAFE_NAME = "[A-Za-z0-9._:/@+-]{1,80}";

    private static Map<String, Object> aiService(String status, String model) {
        Map<String, Object> service = new LinkedHashMap<>();
        service.put("name", "Service IA");
        service.put("status", status);
        service.put("detail", "Sonde du service, pas un test d'inference");
        if (model != null) service.put("model", model);
        return service;
    }

    /** Etat des integrations Google SANS appel a Google : configuration et dernier resultat de verification connu. */
    @GetMapping("/api/system/integrations")
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    public Map<String, Object> integrations() {
        return integrationView(read("/internal/integrations"));
    }

    /** Verification REELLE (un appel Google en lecture par service active). Tracee dans le journal d'audit. */
    @org.springframework.web.bind.annotation.PostMapping("/api/system/integrations/check")
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    public Map<String, Object> checkIntegrations(org.springframework.security.core.Authentication authentication) {
        Map<String, Object> view = integrationView(read("/internal/integrations?probe=true"));
        if (audit != null) {
            Map<String, Object> details = new LinkedHashMap<>();
            for (Object o : (List<?>) view.get("items")) {
                Map<?, ?> item = (Map<?, ?>) o;
                details.put(String.valueOf(item.get("id")), String.valueOf(item.get("status")));
            }
            audit.record(ma.agentshield.auditlog.AuditLogService.Entry.of(authentication.getName(), "INTEGRATIONS_CHECKED", "SUCCESS")
                    .resource("integration", null).details(details));
        }
        return view;
    }

    private ma.agentshield.auditlog.AuditLogService audit;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setAudit(ma.agentshield.auditlog.AuditLogService audit) { this.audit = audit; }

    private static final java.util.Set<String> INTEGRATION_STATUS = java.util.Set.of("CONNECTED", "NOT_VERIFIED", "NOT_CONFIGURED", "ERROR");

    /** Liste blanche des champs relayes (jamais de jeton ni d'adresse). Le detail est masque. */
    private Map<String, Object> integrationView(JsonNode data) {
        List<Map<String, Object>> items = new java.util.ArrayList<>();
        for (JsonNode i : data.path("items")) {
            String id = i.path("id").asText("");
            if (!java.util.Set.of("gmail", "drive", "calendar").contains(id)) continue;
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", id);
            item.put("label", i.path("label").asText(id));
            item.put("enabled", i.path("enabled").asBoolean(false));
            String status = i.path("status").asText("");
            item.put("status", INTEGRATION_STATUS.contains(status) ? status : "ERROR");
            String cred = i.path("credentials").asText("");
            item.put("credentials", java.util.Set.of("present", "missing", "invalid").contains(cred) ? cred : null);
            List<String> scopes = new java.util.ArrayList<>();
            i.path("scopes").forEach(s -> { if (s.asText("").matches("[a-z.]{1,60}")) scopes.add(s.asText()); });
            item.put("scopes", scopes);
            item.put("detail", i.hasNonNull("detail") ? masker.mask(i.path("detail").asText()) : null);
            item.put("checkedAt", i.hasNonNull("checkedAt") ? i.path("checkedAt").asText() : null);
            item.put("latencyMs", i.path("latencyMs").isNumber() ? i.path("latencyMs").asDouble() : null);
            items.add(item);
        }
        Map<String, Object> restrictions = new LinkedHashMap<>();
        data.path("restrictions").fields().forEachRemaining(f -> {
            if (f.getKey().matches("[A-Za-z]{1,40}") && (f.getValue().isBoolean() || f.getValue().isInt())) {
                restrictions.put(f.getKey(), f.getValue().isBoolean() ? f.getValue().asBoolean() : f.getValue().asInt());
            }
        });
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("realTools", data.path("realTools").asBoolean(false));
        body.put("account", GoogleAccountController.accountView(data.path("account"), masker));
        if (data.path("driveFolder").isObject()) {
            body.put("driveFolder", GoogleAccountController.driveFolderView(data.path("driveFolder"), masker));
        }
        body.put("items", items);
        body.put("restrictions", restrictions);
        return body;
    }

    @GetMapping("/api/analytics/metrics")
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    public JsonNode metrics() { return read("/internal/metrics"); }

    @GetMapping("/api/policy")
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    public JsonNode policy() { return read("/internal/policy"); }

    private JsonNode read(String path) {
        try {
            JsonNode result = ai.get().uri(path).retrieve().body(JsonNode.class);
            if (result == null || !result.isObject()) { throw new ResponseStatusException(HttpStatus.BAD_GATEWAY); }
            return result;
        } catch (RestClientException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Service IA indisponible.");
        }
    }
}
