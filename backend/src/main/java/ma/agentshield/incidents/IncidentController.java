package ma.agentshield.incidents;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import ma.agentshield.auditlog.AuditLogService;
import ma.agentshield.events.SecretMasker;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Incidents : workflow MINIMAL et persistant. Une detection n'est pas un incident : un analyste (ou ADMIN) ouvre un incident a
 * partir d'un evenement, le fait progresser (OPEN, INVESTIGATING, RESOLVED, CLOSED) et y ajoute des notes. Lecture pour les trois
 * roles. Chaque changement est trace (incident_notes + journal d'audit). Notes masquees (NF01), rendues comme texte par l'interface.
 */
@RestController
@RequestMapping("/api/incidents")
public class IncidentController {

    static final Set<String> STATUSES = Set.of("OPEN", "INVESTIGATING", "RESOLVED", "CLOSED");
    /** Transitions autorisees : un incident clos peut etre rouvert (nouvelle preuve), jamais supprime. */
    static final Map<String, Set<String>> TRANSITIONS = Map.of(
            "OPEN", Set.of("INVESTIGATING", "RESOLVED", "CLOSED"),
            "INVESTIGATING", Set.of("OPEN", "RESOLVED", "CLOSED"),
            "RESOLVED", Set.of("INVESTIGATING", "CLOSED"),
            "CLOSED", Set.of("OPEN"));

    private final JdbcTemplate db;
    private final SecretMasker masker;
    private final AuditLogService audit;

    public IncidentController(JdbcTemplate db, SecretMasker masker, AuditLogService audit) {
        this.db = db;
        this.masker = masker;
        this.audit = audit;
    }

    public record CreateIncident(@NotNull UUID eventId, @Size(max = 200) String title, @Size(max = 2000) String note) { }

    public record StatusChange(@NotBlank @Pattern(regexp = "OPEN|INVESTIGATING|RESOLVED|CLOSED") String status,
            @Size(max = 2000) String note) { }

    public record Note(@NotBlank @Size(max = 2000) String body) { }

    @GetMapping
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    public Map<String, Object> list(@RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(defaultValue = "") String status) {
        if (page < 0 || size < 1 || size > 100 || (!status.isEmpty() && !STATUSES.contains(status))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Filtres invalides.");
        }
        String where = status.isEmpty() ? "" : " WHERE i.status = ?";
        List<Object> args = new ArrayList<>();
        if (!status.isEmpty()) {
            args.add(status);
        }
        Long total = db.queryForObject("SELECT count(*) FROM incidents i" + where, Long.class, args.toArray());
        args.add(size);
        args.add((long) page * size);
        List<Map<String, Object>> items = db.query(SELECT + where + " ORDER BY i.created_at DESC, i.id LIMIT ? OFFSET ?",
                (rs, n) -> row(rs), args.toArray());
        Map<String, Long> counts = new LinkedHashMap<>();
        for (String s : List.of("OPEN", "INVESTIGATING", "RESOLVED", "CLOSED")) {
            counts.put(s, 0L);
        }
        db.query("SELECT status, count(*) AS n FROM incidents GROUP BY status", rs -> { counts.put(rs.getString("status"), rs.getLong("n")); });
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", items);
        body.put("page", page);
        body.put("size", size);
        body.put("total", total);
        body.put("counts", counts);
        return body;
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    public Map<String, Object> get(@PathVariable String id) {
        UUID uuid = parse(id);
        List<Map<String, Object>> rows = db.query(SELECT + " WHERE i.id = ?", (rs, n) -> row(rs), uuid);
        if (rows.isEmpty()) {
            throw notFound();
        }
        Map<String, Object> incident = new LinkedHashMap<>(rows.get(0));
        incident.put("timeline", db.query("SELECT n.id::text AS id, n.kind, n.from_status, n.to_status, n.body, n.created_at, u.username"
                + " FROM incident_notes n LEFT JOIN users u ON u.id = n.author_id WHERE n.incident_id = ? ORDER BY n.created_at, n.id",
                (rs, n) -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", rs.getString("id"));
                    m.put("kind", rs.getString("kind"));
                    m.put("fromStatus", rs.getString("from_status"));
                    m.put("toStatus", rs.getString("to_status"));
                    m.put("body", masker.mask(rs.getString("body")));
                    m.put("timestamp", rs.getTimestamp("created_at").toInstant());
                    m.put("author", rs.getString("username"));
                    return m;
                }, uuid));
        return incident;
    }

    /** Ouvre un incident a partir d'un evenement de securite (un seul incident par evenement : 409 sinon). */
    @PostMapping
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public Map<String, Object> create(@RequestBody CreateIncident body, Authentication auth) {
        // Validation explicite APRES le controle de role : un role non autorise recoit 403, jamais 400.
        if (body == null || body.eventId() == null || (body.title() != null && body.title().length() > 200)
                || (body.note() != null && body.note().length() > 2000)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Requete invalide.");
        }
        List<Map<String, Object>> ev = db.queryForList("SELECT attack_type, risk_level, correlation_id, module FROM events WHERE id = ?", body.eventId());
        if (ev.isEmpty()) {
            throw notFound();
        }
        Map<String, Object> e = ev.get(0);
        String category = (String) e.get("attack_type");
        String title = body.title() == null || body.title().isBlank()
                ? defaultTitle(category, (String) e.get("module")) : masker.mask(body.title().strip());
        UUID id = UUID.randomUUID();
        try {
            db.update("INSERT INTO incidents(id, title, severity, status, category, source_event_id, correlation_id, created_by)"
                    + " VALUES (?,?,?,'OPEN',?,?,?,(SELECT id FROM users WHERE username = ?))",
                    id, title, e.get("risk_level"), category, body.eventId(), e.get("correlation_id"), auth.getName());
        } catch (DuplicateKeyException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Un incident existe deja pour cet evenement.");
        }
        note(id, auth.getName(), "STATUS", null, "OPEN", body.note());
        audit.record(AuditLogService.Entry.of(auth.getName(), "INCIDENT_OPENED", "SUCCESS").resource("incident", id)
                .correlation((String) e.get("correlation_id")).details(Map.of("category", category, "severity", e.get("risk_level"))));
        return get(id.toString());
    }

    @PostMapping("/{id}/status")
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    @Transactional
    public Map<String, Object> status(@PathVariable String id, @RequestBody StatusChange body, Authentication auth) {
        if (body == null || body.status() == null || !STATUSES.contains(body.status())
                || (body.note() != null && body.note().length() > 2000)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Requete invalide.");
        }
        UUID uuid = parse(id);
        List<String> current = db.queryForList("SELECT status FROM incidents WHERE id = ? FOR UPDATE", String.class, uuid);
        if (current.isEmpty()) {
            throw notFound();
        }
        String from = current.get(0);
        if (from.equals(body.status()) || !TRANSITIONS.get(from).contains(body.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Transition de statut non autorisee.");
        }
        db.update("UPDATE incidents SET status = ?, updated_at = now(), closed_at = CASE WHEN ? IN ('RESOLVED','CLOSED') THEN now() ELSE NULL END"
                + " WHERE id = ?", body.status(), body.status(), uuid);
        note(uuid, auth.getName(), "STATUS", from, body.status(), body.note());
        audit.record(AuditLogService.Entry.of(auth.getName(), "INCIDENT_STATUS_CHANGED", "SUCCESS").resource("incident", uuid)
                .details(Map.of("from", from, "to", body.status())));
        return get(id);
    }

    @PostMapping("/{id}/notes")
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    @Transactional
    public Map<String, Object> addNote(@PathVariable String id, @RequestBody Note body, Authentication auth) {
        if (body == null || body.body() == null || body.body().isBlank() || body.body().length() > 2000) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Requete invalide.");
        }
        UUID uuid = parse(id);
        if (db.queryForList("SELECT 1 FROM incidents WHERE id = ?", Integer.class, uuid).isEmpty()) {
            throw notFound();
        }
        note(uuid, auth.getName(), "NOTE", null, null, body.body());
        db.update("UPDATE incidents SET updated_at = now() WHERE id = ?", uuid);
        audit.record(AuditLogService.Entry.of(auth.getName(), "INCIDENT_NOTE_ADDED", "SUCCESS").resource("incident", uuid));
        return get(id);
    }

    private void note(UUID incident, String username, String kind, String from, String to, String body) {
        String text = body == null || body.isBlank() ? null : masker.mask(body.strip());
        if ("NOTE".equals(kind) && text == null) {
            return;
        }
        db.update("INSERT INTO incident_notes(incident_id, author_id, kind, from_status, to_status, body)"
                + " VALUES (?,(SELECT id FROM users WHERE username = ?),?,?,?,?)", incident, username, kind, from, to, text);
    }

    private static final String SELECT = "SELECT i.id::text AS id, i.title, i.severity, i.status, i.category, i.source_event_id::text AS event_id,"
            + " i.correlation_id, i.created_at, i.updated_at, i.closed_at, u.username AS created_by"
            + " FROM incidents i LEFT JOIN users u ON u.id = i.created_by";

    private Map<String, Object> row(java.sql.ResultSet rs) throws java.sql.SQLException {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", rs.getString("id"));
        m.put("title", masker.mask(rs.getString("title")));
        m.put("severity", rs.getString("severity"));
        m.put("status", rs.getString("status"));
        m.put("category", rs.getString("category"));
        m.put("eventId", rs.getString("event_id"));
        m.put("correlationId", rs.getString("correlation_id"));
        m.put("createdAt", rs.getTimestamp("created_at").toInstant());
        m.put("updatedAt", rs.getTimestamp("updated_at").toInstant());
        Timestamp closed = rs.getTimestamp("closed_at");
        m.put("closedAt", closed == null ? null : closed.toInstant());
        m.put("createdBy", rs.getString("created_by"));
        return m;
    }

    private static String defaultTitle(String category, String module) {
        String label = switch (category == null ? "" : category) {
            case "direct_injection" -> "Injection de prompt directe";
            case "indirect_injection" -> "Injection de prompt indirecte";
            case "data_leak" -> "Fuite de donnees sensibles";
            case "tool_abuse" -> "Abus d'outil";
            case "phishing" -> "E-mail de phishing";
            default -> "Evenement de securite";
        };
        return label + " (Guard " + module + ")";
    }

    private static UUID parse(String id) {
        try {
            return UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            throw notFound();
        }
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, "Ressource introuvable.");
    }
}
