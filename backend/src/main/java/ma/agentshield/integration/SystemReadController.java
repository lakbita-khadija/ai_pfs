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

    public SystemReadController(AiServiceProperties properties, HealthEndpoint health, JdbcTemplate db) {
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(3000);
        factory.setReadTimeout(5000);
        this.ai = RestClient.builder().baseUrl(properties.baseUrl()).requestFactory(factory)
                .defaultHeader("X-AI-Service-Key", properties.serviceKey()).build();
        this.health = health;
        this.db = db;
    }

    @GetMapping("/api/system/services")
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    public Map<String, Object> services() {
        String database;
        try { db.queryForObject("SELECT 1", Integer.class); database = "UP"; }
        catch (RuntimeException ex) { database = "DOWN"; }
        String backend = "UP".equals(health.health().getStatus().getCode()) ? "UP" : "DEGRADED";
        String aiStatus = "DOWN";
        String model = null;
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
                if (!data.path("agent").path("simulated").asBoolean(true) && m.matches("[A-Za-z0-9._:/@+-]{1,80}")) model = m;
            }
        } catch (ResponseStatusException ex) { /* no upstream evidence */ }
        return Map.of("status", "UP".equals(backend) && "UP".equals(database) && "UP".equals(aiStatus) ? "UP" : "DEGRADED",
                "services", List.of(Map.of("name", "Backend", "status", backend),
                        Map.of("name", "PostgreSQL", "status", database),
                        aiService(aiStatus, model)));
    }

    private static Map<String, Object> aiService(String status, String model) {
        Map<String, Object> service = new LinkedHashMap<>();
        service.put("name", "Service IA");
        service.put("status", status);
        service.put("detail", "Sonde du service, pas un test d'inference");
        if (model != null) service.put("model", model);
        return service;
    }

    @GetMapping("/api/analytics/metrics")
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    public JsonNode metrics() { return read("/internal/metrics"); }

    @GetMapping("/api/policy")
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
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
