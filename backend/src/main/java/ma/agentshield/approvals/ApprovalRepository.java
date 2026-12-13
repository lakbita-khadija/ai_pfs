package ma.agentshield.approvals;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ApprovalRepository extends JpaRepository<Approval, UUID>, org.springframework.data.jpa.repository.JpaSpecificationExecutor<Approval> {

    List<Approval> findByStatusOrderByCreatedAtDesc(ApprovalStatus status);

    boolean existsByEventId(UUID eventId);

    java.util.Optional<Approval> findByEventId(UUID eventId);

    /**
     * Prise en charge ATOMIQUE d'une demande : une seule decision peut reussir, et seulement avant l'expiration.
     * Renvoie 0 si la demande n'est plus en attente (deja traitee, expiree) : l'appelant repond 409.
     */
    @org.springframework.data.jpa.repository.Modifying(clearAutomatically = true, flushAutomatically = true)
    @org.springframework.transaction.annotation.Transactional
    @org.springframework.data.jpa.repository.Query("update Approval a set a.status = :status, a.decidedBy = :by, "
            + "a.decidedAt = :at, a.decisionComment = :comment where a.id = :id and a.status = :pending and a.expiresAt > :at")
    int claim(@org.springframework.data.repository.query.Param("id") UUID id,
            @org.springframework.data.repository.query.Param("status") ApprovalStatus status,
            @org.springframework.data.repository.query.Param("by") UUID by,
            @org.springframework.data.repository.query.Param("at") java.time.Instant at,
            @org.springframework.data.repository.query.Param("comment") String comment,
            @org.springframework.data.repository.query.Param("pending") ApprovalStatus pending);

    @org.springframework.data.jpa.repository.Modifying(clearAutomatically = true, flushAutomatically = true)
    @org.springframework.transaction.annotation.Transactional
    @org.springframework.data.jpa.repository.Query("update Approval a set a.status = :status, a.decidedBy = :by, "
            + "a.decidedAt = :at, a.decisionComment = :comment where a.id = :id and a.status = :pending and a.expiresAt > :at and a.parametersHash = :hash")
    int claimVersion(@org.springframework.data.repository.query.Param("id") UUID id,
            @org.springframework.data.repository.query.Param("status") ApprovalStatus status,
            @org.springframework.data.repository.query.Param("by") UUID by,
            @org.springframework.data.repository.query.Param("at") java.time.Instant at,
            @org.springframework.data.repository.query.Param("comment") String comment,
            @org.springframework.data.repository.query.Param("pending") ApprovalStatus pending,
            @org.springframework.data.repository.query.Param("hash") String hash);

    @org.springframework.data.jpa.repository.Modifying(clearAutomatically = true, flushAutomatically = true)
    @org.springframework.data.jpa.repository.Query("update Approval a set a.parametersJson = :json, a.parametersHash = :next where a.id = :id and a.status = :pending and a.expiresAt > :at and a.parametersHash = :old")
    int reviseVersion(@org.springframework.data.repository.query.Param("id") UUID id,
            @org.springframework.data.repository.query.Param("json") String json,
            @org.springframework.data.repository.query.Param("next") String next,
            @org.springframework.data.repository.query.Param("old") String old,
            @org.springframework.data.repository.query.Param("at") java.time.Instant at,
            @org.springframework.data.repository.query.Param("pending") ApprovalStatus pending);

    /** Annule une approbation dont la reprise n'a pas pu avoir lieu (service IA indisponible) : la demande redevient PENDING. */
    @org.springframework.data.jpa.repository.Modifying(clearAutomatically = true, flushAutomatically = true)
    @org.springframework.transaction.annotation.Transactional
    @org.springframework.data.jpa.repository.Query("update Approval a set a.status = :pending, a.decidedBy = null, "
            + "a.decidedAt = null, a.decisionComment = null where a.id = :id and a.status = :approved and a.decidedBy = :by "
            + "and a.executionStatus = ma.agentshield.approvals.ExecutionStatus.NOT_STARTED")
    int release(@org.springframework.data.repository.query.Param("id") UUID id,
            @org.springframework.data.repository.query.Param("by") UUID by,
            @org.springframework.data.repository.query.Param("pending") ApprovalStatus pending,
            @org.springframework.data.repository.query.Param("approved") ApprovalStatus approved);

    List<Approval> findByStatusAndExpiresAtLessThanEqual(ApprovalStatus status, java.time.Instant at);

    /** Passe en EXPIRED une demande encore en attente dont le delai est depasse (0 si une decision est passee entre-temps). */
    @org.springframework.data.jpa.repository.Modifying(clearAutomatically = true, flushAutomatically = true)
    @org.springframework.transaction.annotation.Transactional
    @org.springframework.data.jpa.repository.Query("update Approval a set a.status = :expired where a.id = :id "
            + "and a.status = :pending and a.expiresAt <= :at")
    int expire(@org.springframework.data.repository.query.Param("id") UUID id,
            @org.springframework.data.repository.query.Param("at") java.time.Instant at,
            @org.springframework.data.repository.query.Param("pending") ApprovalStatus pending,
            @org.springframework.data.repository.query.Param("expired") ApprovalStatus expired);

    java.util.Optional<Approval> findFirstByRunIdOrderByCreatedAtDesc(UUID runId);

    /** Debut d'execution d'une approbation acceptee (une seule fois : garde contre une double reprise). */
    @org.springframework.data.jpa.repository.Modifying(clearAutomatically = true, flushAutomatically = true)
    @org.springframework.transaction.annotation.Transactional
    @org.springframework.data.jpa.repository.Query("update Approval a set a.executionStatus = :executing where a.id = :id "
            + "and a.status = :approved and a.executionStatus = :notStarted")
    int markExecuting(@org.springframework.data.repository.query.Param("id") UUID id,
            @org.springframework.data.repository.query.Param("approved") ApprovalStatus approved,
            @org.springframework.data.repository.query.Param("notStarted") ExecutionStatus notStarted,
            @org.springframework.data.repository.query.Param("executing") ExecutionStatus executing);

    /** Resultat REEL de l'outil, tel que renvoye par le service IA. */
    @org.springframework.data.jpa.repository.Modifying(clearAutomatically = true, flushAutomatically = true)
    @org.springframework.transaction.annotation.Transactional
    @org.springframework.data.jpa.repository.Query("update Approval a set a.executionStatus = :result, a.executionDetail = :detail, "
            + "a.executedAt = :at where a.id = :id and a.executionStatus = :executing")
    int recordExecution(@org.springframework.data.repository.query.Param("id") UUID id,
            @org.springframework.data.repository.query.Param("result") ExecutionStatus result,
            @org.springframework.data.repository.query.Param("detail") String detail,
            @org.springframework.data.repository.query.Param("at") java.time.Instant at,
            @org.springframework.data.repository.query.Param("executing") ExecutionStatus executing);

    /** Reprise impossible (service IA indisponible) : l'execution n'a pas commence. */
    @org.springframework.data.jpa.repository.Modifying(clearAutomatically = true, flushAutomatically = true)
    @org.springframework.transaction.annotation.Transactional
    @org.springframework.data.jpa.repository.Query("update Approval a set a.executionStatus = :notStarted where a.id = :id and a.executionStatus = :executing")
    int resetExecution(@org.springframework.data.repository.query.Param("id") UUID id,
            @org.springframework.data.repository.query.Param("executing") ExecutionStatus executing,
            @org.springframework.data.repository.query.Param("notStarted") ExecutionStatus notStarted);

    /** Le brouillon a ete modifie : toute demande encore en attente pour ce tour ne vaut plus. */
    @org.springframework.data.jpa.repository.Modifying(clearAutomatically = true, flushAutomatically = true)
    @org.springframework.transaction.annotation.Transactional
    @org.springframework.data.jpa.repository.Query("update Approval a set a.status = :cancelled, a.decidedAt = :at, "
            + "a.decisionComment = 'Brouillon modifie apres la demande' where a.runId = :run and a.status = :pending")
    int cancelPendingForRun(@org.springframework.data.repository.query.Param("run") UUID run,
            @org.springframework.data.repository.query.Param("at") java.time.Instant at,
            @org.springframework.data.repository.query.Param("pending") ApprovalStatus pending,
            @org.springframework.data.repository.query.Param("cancelled") ApprovalStatus cancelled);
}
