package ma.agentshield.auditlog;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import ma.agentshield.events.SecretMasker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Journal d'audit des ACTIONS (qui, quoi, sur quelle ressource, avec quel resultat). Ecriture seule : aucune methode de
 * modification ni de suppression, et la base refuse UPDATE/DELETE (declencheur V5). Les details sont masques
 * ({@link SecretMasker}) et limites a une liste blanche de types simples : jamais de contenu de message, de jeton ni de
 * mot de passe. Un echec d'ecriture est journalise mais ne masque jamais le resultat de l'action elle-meme.
 */
@Service
public class AuditLogService {

    private static final Logger log = LoggerFactory.getLogger(AuditLogService.class);
    public static final String SYSTEM = "system";
    public static final String UNKNOWN = "compte inconnu";
    static final Set<String> OUTCOMES = Set.of("SUCCESS", "FAILURE", "DENIED");
    private static final int MAX_DETAIL = 300;

    private final JdbcTemplate db;
    private final SecretMasker masker;
    private final ObjectMapper json;

    public AuditLogService(JdbcTemplate db, SecretMasker masker, ObjectMapper json) {
        this.db = db;
        this.masker = masker;
        this.json = json;
    }

    /** Entree d'audit. {@code actor} : nom d'utilisateur authentifie, ou {@link #SYSTEM}. */
    public record Entry(String actor, String action, String resourceType, String resourceId, String outcome,
            String decision, String module, String correlationId, Map<String, ?> details) {

        public static Entry of(String actor, String action, String outcome) {
            return new Entry(actor, action, null, null, outcome, null, null, null, null);
        }

        public Entry resource(String type, Object id) {
            return new Entry(actor, action, type, id == null ? null : id.toString(), outcome, decision, module, correlationId, details);
        }

        public Entry decision(String value, String guard) {
            return new Entry(actor, action, resourceType, resourceId, outcome, value, guard, correlationId, details);
        }

        public Entry correlation(String value) {
            return new Entry(actor, action, resourceType, resourceId, outcome, decision, module, value, details);
        }

        public Entry details(Map<String, ?> value) {
            return new Entry(actor, action, resourceType, resourceId, outcome, decision, module, correlationId, value);
        }
    }

    public void record(Entry e) {
        try {
            String actor = e.actor() == null || e.actor().isBlank() ? SYSTEM : truncate(e.actor(), 100);
            UUID actorId = null;
            String role = null;
            if (!SYSTEM.equals(actor)) {
                List<Map<String, Object>> rows = db.queryForList("SELECT id, role FROM users WHERE username = ?", actor);
                if (!rows.isEmpty()) {
                    actorId = (UUID) rows.get(0).get("id");
                    role = (String) rows.get(0).get("role");
                } else if ("AUTH_LOGIN".equals(e.action())) {
                    actor = UNKNOWN; // identifiant saisi a la connexion : jamais conserve (il peut contenir un mot de passe tape par erreur)
                }
            }
            String outcome = OUTCOMES.contains(e.outcome()) ? e.outcome() : "FAILURE";
            db.update("INSERT INTO audit_log(actor_id, actor, actor_role, action, resource_type, resource_id, outcome, decision, module,"
                    + " correlation_id, details) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    actorId, actor, role, truncate(e.action(), 40), truncate(e.resourceType(), 30), truncate(e.resourceId(), 128),
                    outcome, e.decision(), e.module(), truncate(e.correlationId(), 128), details(e.details()));
        } catch (RuntimeException ex) {
            log.error("Ecriture du journal d'audit impossible action={} ({})", e.action(), ex.getClass().getSimpleName());
        }
    }

    private String details(Map<String, ?> details) {
        if (details == null || details.isEmpty()) {
            return null;
        }
        Map<String, Object> safe = new LinkedHashMap<>();
        details.forEach((k, v) -> {
            if (k == null || v == null) {
                return;
            }
            if (v instanceof Number || v instanceof Boolean) {
                safe.put(truncate(k, 40), v);
            } else {
                safe.put(truncate(k, 40), masker.mask(truncate(v.toString(), MAX_DETAIL)));
            }
        });
        try {
            return json.writeValueAsString(safe);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String truncate(String s, int max) {
        return s == null ? null : s.length() <= max ? s : s.substring(0, max);
    }
}
