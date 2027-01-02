package ma.agentshield.auditlog;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import ma.agentshield.audit.CsvSanitizer;
import ma.agentshield.events.SecretMasker;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Journal d'audit des actions : LECTURE SEULE (aucun endpoint de modification ou de suppression). Filtres et pagination
 * cote serveur. Export CSV reserve a ADMIN, masque (NF01) et neutralise contre l'injection de formules.
 */
@RestController
public class AuditLogController {

    static final int MAX_SIZE = 100;
    static final int MAX_EXPORT = 10_000;
    private static final Set<String> DECISIONS = Set.of("ALLOW", "SANITIZE", "CONFIRM", "BLOCK");
    private static final String[] HEADER = {"timestamp", "actor", "role", "action", "resourceType", "resourceId", "outcome",
            "decision", "module", "correlationId"};

    private final JdbcTemplate db;
    private final SecretMasker masker;
    private final ObjectMapper json;
    private final AuditLogService audit;

    public AuditLogController(JdbcTemplate db, SecretMasker masker, ObjectMapper json, AuditLogService audit) {
        this.db = db;
        this.masker = masker;
        this.json = json;
        this.audit = audit;
    }

    record Filter(String where, List<Object> args) { }

    /**
     * Perimetre de lecture, deduit de la session et jamais d'un parametre : ANALYST et ADMIN lisent tout le journal ; tout autre role
     * (APPROVER) seulement les traces des demandes d'approbation.
     */
    private static String scope(Authentication authentication) {
        boolean all = authentication.getAuthorities().stream().map(a -> a.getAuthority())
                .anyMatch(a -> a.equals("ROLE_ANALYST") || a.equals("ROLE_ADMIN"));
        return all ? " FROM audit_log WHERE 1=1" : " FROM audit_log WHERE resource_type = 'approval'";
    }

    private static Filter filter(String scope, String search, String actor, String action, String outcome, String decision, String from, String to) {
        if (search.length() > 200 || actor.length() > 100 || action.length() > 40) {
            throw badRequest();
        }
        if (!outcome.isEmpty() && !AuditLogService.OUTCOMES.contains(outcome)) {
            throw badRequest();
        }
        if (!decision.isEmpty() && !DECISIONS.contains(decision)) {
            throw badRequest();
        }
        Instant f = instant(from);
        Instant t = instant(to);
        if (f != null && t != null && !f.isBefore(t)) {
            throw badRequest();
        }
        StringBuilder where = new StringBuilder(scope);
        List<Object> args = new ArrayList<>();
        if (!search.isEmpty()) {
            where.append(" AND strpos(lower(concat_ws(' ', id::text, actor, action, resource_type, resource_id, correlation_id)), lower(?)) > 0");
            args.add(search);
        }
        if (!actor.isEmpty()) { where.append(" AND actor = ?"); args.add(actor); }
        if (!action.isEmpty()) { where.append(" AND action = ?"); args.add(action); }
        if (!outcome.isEmpty()) { where.append(" AND outcome = ?"); args.add(outcome); }
        if (!decision.isEmpty()) { where.append(" AND decision = ?"); args.add(decision); }
        if (f != null) { where.append(" AND occurred_at >= ?"); args.add(Timestamp.from(f)); }
        if (t != null) { where.append(" AND occurred_at < ?"); args.add(Timestamp.from(t)); }
        return new Filter(where.toString(), args);
    }

    @GetMapping("/api/audit/log")
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    public Map<String, Object> list(@RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "25") int size,
            @RequestParam(defaultValue = "") String search, @RequestParam(defaultValue = "") String actor,
            @RequestParam(defaultValue = "") String action, @RequestParam(defaultValue = "") String outcome,
            @RequestParam(defaultValue = "") String decision, @RequestParam(defaultValue = "") String from,
            @RequestParam(defaultValue = "") String to, Authentication authentication) {
        if (page < 0 || size < 1 || size > MAX_SIZE) {
            throw badRequest();
        }
        String scope = scope(authentication);
        Filter f = filter(scope, search, actor, action, outcome, decision, from, to);
        Long total = db.queryForObject("SELECT count(*)" + f.where(), Long.class, f.args().toArray());
        List<Object> args = new ArrayList<>(f.args());
        args.add(size);
        args.add((long) page * size);
        List<Map<String, Object>> items = db.query("SELECT id::text AS id, occurred_at, actor, actor_role, action, resource_type, resource_id,"
                + " outcome, decision, module, correlation_id, details" + f.where() + " ORDER BY occurred_at DESC, id LIMIT ? OFFSET ?",
                (rs, n) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getString("id"));
                    row.put("timestamp", rs.getTimestamp("occurred_at").toInstant());
                    row.put("actor", rs.getString("actor"));
                    row.put("role", rs.getString("actor_role"));
                    row.put("action", rs.getString("action"));
                    row.put("resourceType", rs.getString("resource_type"));
                    row.put("resourceId", rs.getString("resource_id"));
                    row.put("outcome", rs.getString("outcome"));
                    row.put("decision", rs.getString("decision"));
                    row.put("module", rs.getString("module"));
                    row.put("correlationId", rs.getString("correlation_id"));
                    row.put("details", details(rs.getString("details")));
                    return row;
                }, args.toArray());
        Map<String, Object> facets = new LinkedHashMap<>();
        facets.put("actions", db.queryForList("SELECT DISTINCT action" + scope + " ORDER BY action LIMIT 100", String.class));
        facets.put("actors", db.queryForList("SELECT DISTINCT actor" + scope + " ORDER BY actor LIMIT 100", String.class));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", items);
        body.put("page", page);
        body.put("size", size);
        body.put("total", total);
        body.put("facets", facets);
        return body;
    }

    @GetMapping("/api/audit/log/export")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<byte[]> export(@RequestParam(defaultValue = "") String search, @RequestParam(defaultValue = "") String actor,
            @RequestParam(defaultValue = "") String action, @RequestParam(defaultValue = "") String outcome,
            @RequestParam(defaultValue = "") String decision, @RequestParam(defaultValue = "") String from,
            @RequestParam(defaultValue = "") String to, Authentication authentication) {
        Filter f = filter(scope(authentication), search, actor, action, outcome, decision, from, to);
        List<Object> args = new ArrayList<>(f.args());
        args.add(MAX_EXPORT);
        List<Map<String, Object>> rows = db.queryForList("SELECT to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS timestamp,"
                + " actor, actor_role AS role, action, resource_type AS \"resourceType\", resource_id AS \"resourceId\", outcome, decision, module,"
                + " correlation_id AS \"correlationId\"" + f.where() + " ORDER BY occurred_at DESC, id LIMIT ?", args.toArray());
        StringBuilder csv = new StringBuilder(CsvSanitizer.row(HEADER));
        for (Map<String, Object> r : rows) {
            String[] cells = new String[HEADER.length];
            for (int i = 0; i < HEADER.length; i++) {
                Object v = r.get(HEADER[i]);
                cells[i] = masker.mask(v == null ? "" : v.toString());
            }
            csv.append(CsvSanitizer.row(cells));
        }
        audit.record(AuditLogService.Entry.of(authentication.getName(), "AUDIT_EXPORTED", "SUCCESS")
                .resource("audit_log", null).details(Map.of("rows", rows.size())));
        return ResponseEntity.ok()
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"agentshield-audit-log.csv\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(csv.toString().getBytes(StandardCharsets.UTF_8));
    }

    private JsonNode details(String raw) {
        if (raw == null) {
            return null;
        }
        try {
            return json.readTree(masker.mask(raw));
        } catch (Exception e) {
            return null;
        }
    }

    private static Instant instant(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException e) {
            throw badRequest();
        }
    }

    private static ResponseStatusException badRequest() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Filtres invalides.");
    }
}
