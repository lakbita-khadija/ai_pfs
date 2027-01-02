package ma.agentshield.approvals;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import ma.agentshield.auth.UserAccount;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.events.SecretMasker;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Lecture des demandes de validation (AS-S3-012) : statut effectif, parametres masques, auteur de la decision. */
@Service
public class ApprovalReadService {

    private final ApprovalRepository approvals;
    private final UserAccountRepository users;
    private final SecretMasker masker;
    private final ObjectMapper mapper;
    private final Clock clock;
    private final ApprovalPolicy policy;
    private final ApprovalContext context;

    public ApprovalReadService(ApprovalRepository approvals, UserAccountRepository users, SecretMasker masker,
            ObjectMapper mapper, Clock clock, ApprovalPolicy policy, ApprovalContext context) {
        this.approvals = approvals;
        this.users = users;
        this.masker = masker;
        this.mapper = mapper;
        this.clock = clock;
        this.policy = policy;
        this.context = context;
    }

    /** ALL : toutes ; DECIDABLE : demandees par un AUTRE compte (a traiter par l'approbateur) ; MINE : les siennes. */
    public enum Scope { ALL, DECIDABLE, MINE }

    private static Specification<Approval> requestedBy(UUID user) {
        return (root, q, cb) -> cb.equal(root.get("requestedBy"), user);
    }

    private static Specification<Approval> decidableBy(UUID user) {
        return (root, q, cb) -> cb.and(cb.isNotNull(root.get("requestedBy")), cb.notEqual(root.get("requestedBy"), user));
    }

    @Transactional(readOnly = true)
    public ApprovalPageView list(ApprovalStatus status, int page, int size) {
        return list(status, page, size, null, null, null, Scope.ALL, null);
    }

    @Transactional(readOnly = true)
    public ApprovalPageView list(ApprovalStatus status, int page, int size, String search, String tool, ExecutionStatus execution,
            Scope scope, String username) {
        Instant now = clock.instant();
        Specification<Approval> spec = withStatus(status, now);
        if (scope != Scope.ALL) {
            UUID viewer = users.findByUsername(username).map(UserAccount::getId).orElse(new UUID(0, 0));
            spec = spec.and(scope == Scope.MINE ? requestedBy(viewer) : decidableBy(viewer));
        }
        if (tool != null && !tool.isBlank()) {
            spec = spec.and((root, q, cb) -> cb.equal(root.get("toolName"), tool));
        }
        if (execution != null) {
            spec = spec.and((root, q, cb) -> cb.equal(root.get("executionStatus"), execution));
        }
        if (search != null && !search.isBlank()) {
            String needle = search.strip().toLowerCase(java.util.Locale.ROOT);
            List<UUID> requesters = users.findAll().stream()
                    .filter(u -> u.getUsername().toLowerCase(java.util.Locale.ROOT).contains(needle)).map(UserAccount::getId).toList();
            UUID searchId = ma.agentshield.events.SecurityEventController.uuidOrNull(needle);
            String like = "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
            spec = spec.and((root, q, cb) -> {
                var byText = cb.or(cb.like(cb.lower(root.<String>get("toolName")), like, '\\'),
                        searchId == null ? cb.disjunction() : cb.equal(root.get("id"), searchId),
                        cb.like(cb.lower(root.<String>get("reason")), like, '\\'));
                return requesters.isEmpty() ? byText : cb.or(byText, root.get("requestedBy").in(requesters));
            });
        }
        var result = approvals.findAll(spec,
                PageRequest.of(page, size, Sort.by(Sort.Order.desc("createdAt"), Sort.Order.asc("id"))));
        Map<UUID, String> names = new HashMap<>();
        users.findAllById(result.getContent().stream().flatMap(a -> java.util.stream.Stream.of(a.getDecidedBy(), a.getRequestedBy()))
                .filter(java.util.Objects::nonNull).distinct().toList()).forEach(u -> names.put(u.getId(), u.getUsername()));
        List<ApprovalView> items = result.getContent().stream()
                .map(a -> view(a, now, names.get(a.getDecidedBy()), names.get(a.getRequestedBy()))).toList();
        return new ApprovalPageView(items, page, size, result.getTotalElements());
    }

    @Transactional(readOnly = true)
    public Optional<ApprovalView> find(UUID id) {
        return approvals.findById(id).map(this::view);
    }

    /** Detail pour un compte donne : contexte de la demande et possibilite de l'approuver, calcules ici et jamais par le navigateur. */
    @Transactional(readOnly = true)
    public Optional<ApprovalView> findFor(UUID id, String username) {
        UserAccount viewer = users.findByUsername(username).orElse(null);
        return approvals.findById(id).map(a -> detail(a, viewer));
    }

    private ApprovalView detail(Approval a, UserAccount viewer) {
        return view(a).detail(viewer != null && viewer.getId().equals(a.getRequestedBy()),
                viewer == null ? ApprovalPolicy.Block.NOT_AUTHORIZED : policy.blockFor(a, viewer).orElse(null), context.of(a));
    }

    ApprovalView view(Approval a) {
        String by = a.getDecidedBy() == null ? null : users.findById(a.getDecidedBy()).map(UserAccount::getUsername).orElse(null);
        String requester = a.getRequestedBy() == null ? null : users.findById(a.getRequestedBy()).map(UserAccount::getUsername).orElse(null);
        return view(a, clock.instant(), by, requester);
    }

    /** Compteurs globaux par statut effectif et par resultat d'execution. */
    @Transactional(readOnly = true)
    public Map<String, Object> stats(String username) {
        Instant now = clock.instant();
        Map<String, Long> status = new java.util.LinkedHashMap<>();
        for (ApprovalStatus s : ApprovalStatus.values()) {
            status.put(s.name(), approvals.count(withStatus(s, now)));
        }
        Map<String, Long> execution = new java.util.LinkedHashMap<>();
        for (ExecutionStatus s : List.of(ExecutionStatus.EXECUTED, ExecutionStatus.FAILED, ExecutionStatus.BLOCKED, ExecutionStatus.EXECUTING)) {
            execution.put(s.name(), approvals.count((root, q, cb) -> cb.equal(root.get("executionStatus"), s)));
        }
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("byStatus", status);
        out.put("decidable", approvals.count(withStatus(ApprovalStatus.PENDING, now)
                .and(decidableBy(users.findByUsername(username).map(UserAccount::getId).orElse(new UUID(0, 0))))));
        out.put("byExecution", execution);
        out.put("total", approvals.count());
        return out;
    }

    /**
     * Chronologie d'une demande : evenements du journal d'audit pour cette ressource (decision, execution, revision), completes par
     * la creation (horodatage de la demande). Aucun contenu de parametre.
     */
    @Transactional(readOnly = true)
    public List<Map<String, Object>> history(UUID id) {
        List<Map<String, Object>> out = new java.util.ArrayList<>();
        approvals.findById(id).ifPresent(a -> {
            Map<String, Object> created = new java.util.LinkedHashMap<>();
            created.put("timestamp", a.getCreatedAt());
            created.put("action", "APPROVAL_REQUESTED");
            created.put("actor", a.getRequestedBy() == null ? null : users.findById(a.getRequestedBy()).map(UserAccount::getUsername).orElse(null));
            created.put("outcome", "SUCCESS");
            out.add(created);
        });
        if (jdbc != null) {
            jdbc.query("SELECT occurred_at, action, actor, outcome FROM audit_log WHERE resource_type = 'approval' AND resource_id = ?"
                    + " AND action <> 'APPROVAL_REQUESTED' ORDER BY occurred_at, id", rs -> {
                Map<String, Object> row = new java.util.LinkedHashMap<>();
                row.put("timestamp", rs.getTimestamp("occurred_at").toInstant());
                row.put("action", rs.getString("action"));
                row.put("actor", rs.getString("actor"));
                row.put("outcome", rs.getString("outcome"));
                out.add(row);
            }, id.toString());
        }
        return out;
    }

    private org.springframework.jdbc.core.JdbcTemplate jdbc;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setJdbc(org.springframework.jdbc.core.JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Demande visible par son DEMANDEUR (Workspace) : jamais celle d'un autre utilisateur. */
    @Transactional(readOnly = true)
    public Optional<ApprovalView> findRequestedBy(UUID id, UUID requester) {
        return approvals.findById(id).filter(a -> requester != null && requester.equals(a.getRequestedBy()))
                .map(a -> detail(a, users.findById(requester).orElse(null)));
    }

    /** Une demande en attente dont le delai est depasse est EXPIRED, meme si le planificateur n'est pas encore passe. */
    static ApprovalStatus effectiveStatus(Approval a, Instant now) {
        return a.getStatus() == ApprovalStatus.PENDING && !a.getExpiresAt().isAfter(now) ? ApprovalStatus.EXPIRED : a.getStatus();
    }

    private ApprovalView view(Approval a, Instant now, String decidedBy, String requestedBy) {
        return new ApprovalView(a.getId().toString(), effectiveStatus(a, now), a.getToolName(), a.getRiskLevel(),
                masker.mask(a.getReason()), a.getParametersHash(), maskedParameters(a),
                a.getSimulationId() == null ? null : a.getSimulationId().toString(), a.getCreatedAt(), a.getExpiresAt(),
                a.getDecidedAt(), decidedBy, a.getExecutionStatus(), masker.mask(a.getExecutionDetail()), a.getExecutedAt(), requestedBy,
                masker.mask(a.getDecisionComment()), null, null, null, null, null, null);
    }

    private Map<String, Object> maskedParameters(Approval a) {
        if (a.getParametersJson() == null) {
            return null;
        }
        try {
            return mapper.readValue(masker.mask(a.getParametersJson()), new TypeReference<Map<String, Object>>() { });
        } catch (Exception e) {
            return null; // jamais de contenu brut en repli
        }
    }

    private static Specification<Approval> withStatus(ApprovalStatus status, Instant now) {
        return (root, query, cb) -> {
            if (status == null) {
                return cb.conjunction();
            }
            return switch (status) {
                case PENDING -> cb.and(cb.equal(root.get("status"), ApprovalStatus.PENDING),
                        cb.greaterThan(root.get("expiresAt"), now));
                case EXPIRED -> cb.or(cb.equal(root.get("status"), ApprovalStatus.EXPIRED),
                        cb.and(cb.equal(root.get("status"), ApprovalStatus.PENDING), cb.lessThanOrEqualTo(root.get("expiresAt"), now)));
                default -> cb.equal(root.get("status"), status);
            };
        };
    }
}
