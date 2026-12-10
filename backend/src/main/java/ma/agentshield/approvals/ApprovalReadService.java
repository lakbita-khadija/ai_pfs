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

    public ApprovalReadService(ApprovalRepository approvals, UserAccountRepository users, SecretMasker masker,
            ObjectMapper mapper, Clock clock) {
        this.approvals = approvals;
        this.users = users;
        this.masker = masker;
        this.mapper = mapper;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public ApprovalPageView list(ApprovalStatus status, int page, int size) {
        Instant now = clock.instant();
        var result = approvals.findAll(withStatus(status, now),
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

    ApprovalView view(Approval a) {
        String by = a.getDecidedBy() == null ? null : users.findById(a.getDecidedBy()).map(UserAccount::getUsername).orElse(null);
        String requester = a.getRequestedBy() == null ? null : users.findById(a.getRequestedBy()).map(UserAccount::getUsername).orElse(null);
        return view(a, clock.instant(), by, requester);
    }

    /** Demande visible par son DEMANDEUR (Workspace) : jamais celle d'un autre utilisateur. */
    @Transactional(readOnly = true)
    public Optional<ApprovalView> findRequestedBy(UUID id, UUID requester) {
        return approvals.findById(id).filter(a -> requester != null && requester.equals(a.getRequestedBy())).map(this::view);
    }

    /** Une demande en attente dont le delai est depasse est EXPIRED, meme si le planificateur n'est pas encore passe. */
    static ApprovalStatus effectiveStatus(Approval a, Instant now) {
        return a.getStatus() == ApprovalStatus.PENDING && !a.getExpiresAt().isAfter(now) ? ApprovalStatus.EXPIRED : a.getStatus();
    }

    private ApprovalView view(Approval a, Instant now, String decidedBy, String requestedBy) {
        return new ApprovalView(a.getId().toString(), effectiveStatus(a, now), a.getToolName(), a.getRiskLevel(),
                masker.mask(a.getReason()), a.getParametersHash(), maskedParameters(a),
                a.getSimulationId() == null ? null : a.getSimulationId().toString(), a.getCreatedAt(), a.getExpiresAt(),
                a.getDecidedAt(), decidedBy, a.getExecutionStatus(), masker.mask(a.getExecutionDetail()), a.getExecutedAt(), requestedBy);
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
