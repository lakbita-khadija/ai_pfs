package ma.agentshield.events;

import jakarta.persistence.criteria.Predicate;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Threat Monitoring : consultation des evenements de securite. LECTURE SEULE (les evenements sont en ecriture seule) ;
 * ouvert aux trois roles. Tri : du plus recent au plus ancien, puis par id pour une pagination stable.
 */
@RestController
@RequestMapping("/api/security/events")
public class SecurityEventController {

    static final int MAX_SIZE = 100;
    private static final Set<String> ATTACK_TYPES =
            Set.of("direct_injection", "indirect_injection", "data_leak", "tool_abuse", "phishing", "none");
    private static final Set<String> RISK_LEVELS = Set.of("low", "medium", "high");
    private static final Set<String> SOURCES = Set.of("live", "simulation", "all");

    private final EventRepository events;
    private final SecretMasker masker;

    public SecurityEventController(EventRepository events, SecretMasker masker) {
        this.events = events;
        this.masker = masker;
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    @Transactional(readOnly = true)
    public SecurityEventPage list(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String module,
            @RequestParam(required = false) String decision,
            @RequestParam(required = false) String attackType,
            @RequestParam(required = false) String riskLevel,
            @RequestParam(required = false) String from,
            @RequestParam(required = false) String to,
            @RequestParam(required = false) String search,
            @RequestParam(required = false) String source,
            @RequestParam(required = false) Boolean threatsOnly) {
        if (page < 0 || size < 1 || size > MAX_SIZE) {
            throw badRequest("Pagination invalide.");
        }
        String searchFilter = search == null || search.isBlank() ? null : search.strip().toLowerCase(java.util.Locale.ROOT);
        if (searchFilter != null && searchFilter.length() > 200) {
            throw badRequest("Recherche trop longue.");
        }
        String sourceFilter = oneOf(SOURCES, source, "source");
        UUID searchId = uuidOrNull(searchFilter);
        GuardModule moduleFilter = enumValue(GuardModule.class, module, "module");
        Decision decisionFilter = enumValue(Decision.class, decision, "decision");
        String attackFilter = oneOf(ATTACK_TYPES, attackType, "attackType");
        String riskFilter = oneOf(RISK_LEVELS, riskLevel, "riskLevel");
        Instant fromFilter = instant(from, "from");
        Instant toFilter = instant(to, "to");
        if (fromFilter != null && toFilter != null && !fromFilter.isBefore(toFilter)) {
            throw badRequest("Periode invalide : from doit preceder to.");
        }

        Specification<Event> spec = (root, query, cb) -> {
            List<Predicate> where = new ArrayList<>();
            if (moduleFilter != null) {
                where.add(cb.equal(root.get("module"), moduleFilter));
            }
            if (decisionFilter != null) {
                where.add(cb.equal(root.get("decision"), decisionFilter));
            }
            if (attackFilter != null) {
                where.add(cb.equal(root.get("attackType"), attackFilter));
            }
            if (riskFilter != null) {
                where.add(cb.equal(root.get("riskLevel"), riskFilter));
            }
            if (fromFilter != null) {
                where.add(cb.greaterThanOrEqualTo(root.get("occurredAt"), fromFilter));
            }
            if (toFilter != null) {
                where.add(cb.lessThan(root.get("occurredAt"), toFilter));
            }
            if ("live".equals(sourceFilter)) {
                where.add(cb.isNull(root.get("simulationId")));
            } else if ("simulation".equals(sourceFilter)) {
                where.add(cb.isNotNull(root.get("simulationId")));
            }
            if (Boolean.TRUE.equals(threatsOnly)) {
                where.add(cb.notEqual(root.get("attackType"), "none"));
            }
            if (searchFilter != null) {
                String like = "%" + searchFilter.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
                where.add(cb.or(
                        cb.like(cb.lower(cb.coalesce(root.<String>get("correlationId"), "")), like, '\\'),
                        cb.like(cb.lower(cb.coalesce(root.<String>get("toolName"), "")), like, '\\'),
                        cb.like(cb.lower(cb.coalesce(root.<String>get("reasonCode"), "")), like, '\\'),
                        cb.like(cb.lower(root.<String>get("attackType")), like, '\\'),
                        searchId == null ? cb.disjunction() : cb.equal(root.get("id"), searchId)));
            }
            return cb.and(where.toArray(Predicate[]::new));
        };
        Page<Event> result = events.findAll(spec,
                PageRequest.of(page, size, Sort.by(Sort.Order.desc("occurredAt"), Sort.Order.asc("id"))));
        return new SecurityEventPage(
                result.getContent().stream().map(e -> SecurityEventView.of(e, false)).toList(),
                page, size, result.getTotalElements());
    }

    /**
     * Detail d'un evenement. L'extrait est TOUJOURS masque (NF01), meme pour ADMIN : il est deja masque a l'ecriture,
     * et re-masque ici par precaution. Id inconnu ou mal forme : 404.
     */
    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    @Transactional(readOnly = true)
    public SecurityEventView get(@PathVariable String id) {
        UUID uuid;
        try {
            uuid = UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            throw notFound();
        }
        Event event = events.findById(uuid).orElseThrow(SecurityEventController::notFound);
        SecurityEventView view = SecurityEventView.of(event, true);
        return new SecurityEventView(view.id(), view.timestamp(), view.module(), view.attackType(), view.score(),
                view.riskLevel(), view.decision(), masker.mask(view.reason()), view.correlationId(), view.simulationId(),
                view.toolName(), masker.mask(view.excerpt()), view.stage(), view.latencyMs(), view.reasonCode(), view.source());
    }

    /**
     * Evenements associes : les autres verdicts de la MEME requete (meme identifiant de correlation), dans l'ordre
     * chronologique. Liste (sans extrait). Un evenement sans correlation n'a pas d'evenement associe.
     */
    @GetMapping("/{id}/related")
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    @Transactional(readOnly = true)
    public java.util.List<SecurityEventView> related(@PathVariable String id) {
        UUID uuid;
        try {
            uuid = UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            throw notFound();
        }
        Event event = events.findById(uuid).orElseThrow(SecurityEventController::notFound);
        if (event.getCorrelationId() == null) {
            return java.util.List.of();
        }
        Specification<Event> spec = (root, query, cb) -> cb.equal(root.get("correlationId"), event.getCorrelationId());
        return events.findAll(spec, PageRequest.of(0, 50, Sort.by(Sort.Order.asc("occurredAt"), Sort.Order.asc("id"))))
                .getContent().stream().map(e -> SecurityEventView.of(e, false))
                .map(v -> new SecurityEventView(v.id(), v.timestamp(), v.module(), v.attackType(), v.score(), v.riskLevel(), v.decision(),
                        masker.mask(v.reason()), v.correlationId(), v.simulationId(), v.toolName(), null, v.stage(), v.latencyMs(),
                        v.reasonCode(), v.source()))
                .toList();
    }

    public static UUID uuidOrNull(String value) {
        try {
            return value == null ? null : UUID.fromString(value.strip());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, "Ressource introuvable.");
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    private static <E extends Enum<E>> E enumValue(Class<E> type, String value, String name) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Enum.valueOf(type, value);
        } catch (IllegalArgumentException e) {
            throw badRequest("Parametre invalide : " + name + ".");
        }
    }

    private static String oneOf(Set<String> allowed, String value, String name) {
        if (value == null || value.isBlank()) {
            return null;
        }
        if (!allowed.contains(value)) {
            throw badRequest("Parametre invalide : " + name + ".");
        }
        return value;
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
}
