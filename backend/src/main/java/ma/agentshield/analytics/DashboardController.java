package ma.agentshield.analytics;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.time.Clock;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Agregations du centre de pilotage, calculees EN BASE sur les verdicts reellement persistes (jamais dans le navigateur, jamais
 * estimees). Une meme definition sert la Vue d'ensemble, Threats et Detection Analytics : les chiffres sont coherents entre pages.
 *
 * <p>Definitions (exposees dans {@code definitions}) :
 * <ul>
 *   <li>requete analysee : un identifiant de correlation distinct (un message du Workspace, une demande d'envoi, un cas de banc) ;
 *       sa decision finale est la plus severe de ses verdicts (BLOCK &gt; CONFIRM &gt; SANITIZE &gt; ALLOW) ;</li>
 *   <li>menace : requete dont au moins un verdict porte une categorie d'attaque ET une decision autre qu'ALLOW ;</li>
 *   <li>e-mail suspect : requete avec un verdict du detecteur de phishing (categorie {@code phishing}).</li>
 * </ul>
 * Par defaut, les evenements du banc de simulation interne sont EXCLUS : ce sont des statistiques operationnelles.
 */
@RestController
public class DashboardController {

    static final Duration MAX_SPAN = Duration.ofDays(366);
    private static final String SEV = "CASE decision WHEN 'BLOCK' THEN 4 WHEN 'CONFIRM' THEN 3 WHEN 'SANITIZE' THEN 2 ELSE 1 END";

    private final JdbcTemplate db;
    private final Clock clock;

    public DashboardController(JdbcTemplate db, Clock clock) {
        this.db = db;
        this.clock = clock;
    }

    record Period(Instant from, Instant to, String bucket, ZoneId zone) {
        Duration span() {
            return Duration.between(from, to);
        }
    }

    Period period(String range, String from, String to, String tz) {
        ZoneId zone;
        try {
            zone = tz == null || tz.isBlank() ? ZoneId.of("UTC") : ZoneId.of(tz);
        } catch (RuntimeException e) {
            throw badRequest("Fuseau horaire invalide.");
        }
        Instant now = clock.instant();
        Instant f;
        Instant t;
        switch (range == null ? "7d" : range) {
            case "24h" -> { t = now; f = now.minus(24, ChronoUnit.HOURS); }
            case "7d" -> { t = now; f = now.minus(7, ChronoUnit.DAYS); }
            case "30d" -> { t = now; f = now.minus(30, ChronoUnit.DAYS); }
            case "custom" -> {
                f = instant(from, "from");
                t = instant(to, "to");
                if (f == null || t == null || !f.isBefore(t) || Duration.between(f, t).compareTo(MAX_SPAN) > 0) {
                    throw badRequest("Periode personnalisee invalide (366 jours au plus).");
                }
            }
            default -> throw badRequest("Periode invalide.");
        }
        String bucket = Duration.between(f, t).compareTo(Duration.ofHours(48)) <= 0 ? "hour" : "day";
        return new Period(f, t, bucket, zone);
    }

    @GetMapping("/api/dashboard/summary")
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    public Map<String, Object> summary(@RequestParam(defaultValue = "7d") String range,
            @RequestParam(required = false) String from, @RequestParam(required = false) String to,
            @RequestParam(required = false) String tz, @RequestParam(defaultValue = "false") boolean includeSimulations) {
        Period p = period(range, from, to, tz);
        String scope = includeSimulations ? "" : " AND simulation_id IS NULL";
        Map<String, Object> body = new LinkedHashMap<>();
        Map<String, Object> period = new LinkedHashMap<>();
        period.put("range", range);
        period.put("from", p.from());
        period.put("to", p.to());
        period.put("bucket", p.bucket());
        period.put("timezone", p.zone().getId());
        period.put("includeSimulations", includeSimulations);
        body.put("period", period);
        body.put("generatedAt", clock.instant());

        Map<String, Object> kpis = kpis(p.from(), p.to(), scope);
        kpis.put("pendingApprovals", db.queryForObject(
                "SELECT count(*) FROM approvals WHERE status = 'PENDING' AND expires_at > now()", Long.class));
        kpis.put("openIncidents", db.queryForObject(
                "SELECT count(*) FROM incidents WHERE status IN ('OPEN', 'INVESTIGATING')", Long.class));
        body.put("kpis", kpis);
        // Periode precedente de meme duree : variation calculable des que des donnees existent sur cette fenetre.
        Instant previousFrom = p.from().minus(p.span());
        Map<String, Object> previous = kpis(previousFrom, p.from(), scope);
        Long previousData = db.queryForObject("SELECT count(*) FROM events WHERE occurred_at < ?" + scope, Long.class, Timestamp.from(p.from()));
        previous.put("available", previousData != null && previousData > 0);
        previous.put("from", previousFrom);
        previous.put("to", p.from());
        body.put("previous", previous);

        body.put("timeline", timeline(p, scope));
        body.put("decisions", decisions(p, scope));
        body.put("byGuard", byGuard(p, scope));
        body.put("byCategory", grouped("SELECT attack_type AS label, count(DISTINCT coalesce(correlation_id, id::text)) AS n FROM events"
                + " WHERE occurred_at >= ? AND occurred_at < ? AND attack_type <> 'none' AND decision <> 'ALLOW'" + scope
                + " GROUP BY 1 ORDER BY 2 DESC", p));
        body.put("byRisk", grouped("SELECT risk_level AS label, count(DISTINCT coalesce(correlation_id, id::text)) AS n FROM events"
                + " WHERE occurred_at >= ? AND occurred_at < ? AND attack_type <> 'none' AND decision <> 'ALLOW'" + scope
                + " GROUP BY 1", p));
        body.put("latency", latency(p, scope));
        body.put("reasonCodes", reasonCodes(p, scope));
        body.put("recent", recent(p, scope));
        body.put("approvals", approvals(p));
        body.put("definitions", Map.of(
                "analyzedRequests", "Identifiants de correlation distincts ayant traverse au moins un guard sur la periode.",
                "threats", "Requetes avec une categorie d'attaque et une decision autre qu'ALLOW.",
                "blocked", "Requetes dont la decision finale (la plus severe) est BLOCK.",
                "sanitized", "Requetes dont la decision finale est SANITIZE (contenu nettoye puis autorise).",
                "allowed", "Requetes autorisees sans modification (decision finale ALLOW).",
                "suspiciousEmails", "Requetes ou le detecteur de phishing a signale un e-mail lu.",
                "pendingApprovals", "Demandes en attente non expirees, a l'instant present (independant de la periode)."));
        return body;
    }

    private Map<String, Object> kpis(Instant from, Instant to, String scope) {
        Map<String, Object> row = db.queryForMap("WITH r AS (SELECT coalesce(correlation_id, id::text) AS req, max(" + SEV + ") AS sev,"
                + " bool_or(attack_type <> 'none' AND decision <> 'ALLOW') AS threat, bool_or(attack_type = 'phishing') AS phishing"
                + " FROM events WHERE occurred_at >= ? AND occurred_at < ?" + scope + " GROUP BY 1)"
                + " SELECT count(*) AS total, count(*) FILTER (WHERE sev = 4) AS blocked, count(*) FILTER (WHERE sev = 3) AS confirm,"
                + " count(*) FILTER (WHERE sev = 2) AS sanitized, count(*) FILTER (WHERE sev = 1) AS allowed,"
                + " count(*) FILTER (WHERE threat) AS threats, count(*) FILTER (WHERE phishing) AS phishing FROM r",
                Timestamp.from(from), Timestamp.from(to));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("analyzedRequests", row.get("total"));
        out.put("threats", row.get("threats"));
        out.put("blocked", row.get("blocked"));
        out.put("sanitized", row.get("sanitized"));
        out.put("confirm", row.get("confirm"));
        out.put("allowed", row.get("allowed"));
        out.put("suspiciousEmails", row.get("phishing"));
        return out;
    }

    private List<Map<String, Object>> timeline(Period p, String scope) {
        String unit = p.bucket();
        String step = "hour".equals(unit) ? "1 hour" : "1 day";
        String zone = p.zone().getId();
        return db.query("WITH b AS (SELECT generate_series(date_trunc('" + unit + "', ?::timestamptz AT TIME ZONE ?),"
                + " date_trunc('" + unit + "', (?::timestamptz - interval '1 microsecond') AT TIME ZONE ?), interval '" + step + "') AS bucket),"
                + " r AS (SELECT date_trunc('" + unit + "', min(occurred_at) AT TIME ZONE ?) AS bucket, max(" + SEV + ") AS sev,"
                + " bool_or(attack_type <> 'none' AND decision <> 'ALLOW') AS threat"
                + " FROM events WHERE occurred_at >= ? AND occurred_at < ?" + scope + " GROUP BY coalesce(correlation_id, id::text))"
                + " SELECT (b.bucket AT TIME ZONE ?) AS bucket, count(r.sev) AS requests, count(r.sev) FILTER (WHERE r.threat) AS threats,"
                + " count(r.sev) FILTER (WHERE r.sev = 4) AS blocked, count(r.sev) FILTER (WHERE r.sev = 2) AS sanitized"
                + " FROM b LEFT JOIN r ON r.bucket = b.bucket GROUP BY b.bucket ORDER BY b.bucket",
                (rs, n) -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("bucket", rs.getTimestamp("bucket").toInstant());
                    m.put("requests", rs.getLong("requests"));
                    m.put("threats", rs.getLong("threats"));
                    m.put("blocked", rs.getLong("blocked"));
                    m.put("sanitized", rs.getLong("sanitized"));
                    return m;
                },
                Timestamp.from(p.from()), zone, Timestamp.from(p.to()), zone, zone, Timestamp.from(p.from()), Timestamp.from(p.to()), zone);
    }

    private Map<String, Long> decisions(Period p, String scope) {
        Map<String, Long> out = new LinkedHashMap<>();
        for (String d : List.of("ALLOW", "SANITIZE", "CONFIRM", "BLOCK")) {
            out.put(d, 0L);
        }
        db.query("SELECT (ARRAY['ALLOW','SANITIZE','CONFIRM','BLOCK'])[max(" + SEV + ")] AS label FROM events"
                + " WHERE occurred_at >= ? AND occurred_at < ?" + scope + " GROUP BY coalesce(correlation_id, id::text)",
                rs -> { out.merge(rs.getString("label"), 1L, Long::sum); }, Timestamp.from(p.from()), Timestamp.from(p.to()));
        return out;
    }

    private Map<String, Map<String, Long>> byGuard(Period p, String scope) {
        Map<String, Map<String, Long>> out = new LinkedHashMap<>();
        for (String m : List.of("A", "B", "C", "D")) {
            Map<String, Long> d = new LinkedHashMap<>();
            for (String k : List.of("ALLOW", "SANITIZE", "CONFIRM", "BLOCK")) {
                d.put(k, 0L);
            }
            out.put(m, d);
        }
        db.query("SELECT module, decision, count(*) AS n FROM events WHERE occurred_at >= ? AND occurred_at < ? AND module IN ('A','B','C','D')"
                + scope + " GROUP BY 1, 2", rs -> { out.get(rs.getString("module")).put(rs.getString("decision"), rs.getLong("n")); },
                Timestamp.from(p.from()), Timestamp.from(p.to()));
        return out;
    }

    private Map<String, Map<String, Object>> latency(Period p, String scope) {
        Map<String, Map<String, Object>> out = new LinkedHashMap<>();
        db.query("SELECT module, count(latency_ms) AS n, avg(latency_ms) AS mean,"
                + " percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) AS p50, percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95"
                + " FROM events WHERE occurred_at >= ? AND occurred_at < ? AND latency_ms IS NOT NULL" + scope + " GROUP BY module",
                rs -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("n", rs.getLong("n"));
                    m.put("mean", rs.getDouble("mean"));
                    m.put("p50", rs.getDouble("p50"));
                    m.put("p95", rs.getDouble("p95"));
                    out.put(rs.getString("module"), m);
                }, Timestamp.from(p.from()), Timestamp.from(p.to()));
        return out;
    }

    private Map<String, List<Map<String, Object>>> reasonCodes(Period p, String scope) {
        Map<String, List<Map<String, Object>>> out = new LinkedHashMap<>();
        db.query("SELECT module, reason_code, count(*) AS n FROM events WHERE occurred_at >= ? AND occurred_at < ? AND reason_code IS NOT NULL"
                + scope + " GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 60",
                rs -> {
                    List<Map<String, Object>> l = out.computeIfAbsent(rs.getString("module"), k -> new ArrayList<>());
                    if (l.size() < 8) {
                        l.add(Map.of("code", rs.getString("reason_code"), "count", rs.getLong("n")));
                    }
                }, Timestamp.from(p.from()), Timestamp.from(p.to()));
        return out;
    }

    private List<Map<String, Object>> recent(Period p, String scope) {
        return db.query("SELECT coalesce(correlation_id, id::text) AS req, max(occurred_at) AS at,"
                + " (ARRAY['ALLOW','SANITIZE','CONFIRM','BLOCK'])[max(" + SEV + ")] AS decision,"
                + " (array_agg(id::text ORDER BY " + SEV + " DESC, occurred_at))[1] AS event_id,"
                + " (array_agg(module ORDER BY " + SEV + " DESC, (attack_type = 'none'), occurred_at))[1] AS module,"
                + " (array_agg(attack_type ORDER BY (attack_type = 'none'), " + SEV + " DESC, occurred_at))[1] AS attack_type,"
                + " count(*) AS verdicts FROM events WHERE occurred_at >= ? AND occurred_at < ?" + scope
                + " GROUP BY 1 ORDER BY 2 DESC LIMIT 8",
                (rs, n) -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("correlationId", rs.getString("req"));
                    m.put("eventId", rs.getString("event_id"));
                    m.put("timestamp", rs.getTimestamp("at").toInstant());
                    m.put("decision", rs.getString("decision"));
                    m.put("module", rs.getString("module"));
                    m.put("attackType", rs.getString("attack_type"));
                    m.put("verdicts", rs.getLong("verdicts"));
                    return m;
                }, Timestamp.from(p.from()), Timestamp.from(p.to()));
    }

    private Map<String, Object> approvals(Period p) {
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Long> status = new LinkedHashMap<>();
        for (String s : List.of("PENDING", "APPROVED", "REJECTED", "EXPIRED", "CANCELLED")) {
            status.put(s, 0L);
        }
        db.query("SELECT CASE WHEN status = 'PENDING' AND expires_at <= now() THEN 'EXPIRED' ELSE status END AS label, count(*) AS n"
                + " FROM approvals WHERE created_at >= ? AND created_at < ? GROUP BY 1",
                rs -> { status.put(rs.getString("label"), rs.getLong("n")); }, Timestamp.from(p.from()), Timestamp.from(p.to()));
        Map<String, Long> execution = new LinkedHashMap<>();
        for (String s : List.of("EXECUTED", "FAILED", "BLOCKED")) {
            execution.put(s, 0L);
        }
        db.query("SELECT execution_status AS label, count(*) AS n FROM approvals WHERE created_at >= ? AND created_at < ?"
                + " AND execution_status IN ('EXECUTED','FAILED','BLOCKED') GROUP BY 1",
                rs -> { execution.put(rs.getString("label"), rs.getLong("n")); }, Timestamp.from(p.from()), Timestamp.from(p.to()));
        out.put("byStatus", status);
        out.put("byExecution", execution);
        return out;
    }

    private Map<String, Long> grouped(String sql, Period p) {
        Map<String, Long> result = new LinkedHashMap<>();
        db.query(sql, rs -> { result.put(rs.getString("label"), rs.getLong("n")); }, Timestamp.from(p.from()), Timestamp.from(p.to()));
        return result;
    }

    private static Instant instant(String value, String name) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException e) {
            throw badRequest("Parametre invalide : " + name + ".");
        }
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
