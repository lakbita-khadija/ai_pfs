package ma.agentshield.approvals;

import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** AS-S3-012/013 : liste, detail, approve et reject. Roles : APPROVER, ADMIN (contrat). Parametres toujours masques. */
@RestController
@RequestMapping("/api/approvals")
public class ApprovalController {

    private final ApprovalReadService reads;
    private final ApprovalDecisionService decisions;

    public ApprovalController(ApprovalReadService reads, ApprovalDecisionService decisions) {
        this.reads = reads;
        this.decisions = decisions;
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('APPROVER', 'ADMIN')")
    public ApprovalPageView list(@RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String status, @RequestParam(required = false) String search,
            @RequestParam(required = false) String tool, @RequestParam(required = false) String execution,
            @RequestParam(defaultValue = "all") String scope, Authentication authentication) {
        if (page < 0 || size < 1 || size > 100) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Pagination invalide.");
        }
        if ((search != null && search.length() > 100) || (tool != null && !tool.isEmpty() && !tool.matches("[a-z_]{1,60}"))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Filtres invalides.");
        }
        ExecutionStatus executionFilter = null;
        if (execution != null && !execution.isEmpty()) {
            try {
                executionFilter = ExecutionStatus.valueOf(execution);
            } catch (IllegalArgumentException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Statut d'execution invalide.");
            }
        }
        ApprovalStatus wanted = null;
        if (status != null && !status.isEmpty()) {
            try {
                wanted = ApprovalStatus.valueOf(status);
            } catch (IllegalArgumentException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Statut invalide.");
            }
        }
        return reads.list(wanted, page, size, search, tool, executionFilter, scopeOf(scope), authentication.getName());
    }

    /** Compteurs de l'Approval Center : statut EFFECTIF (une demande en attente expiree compte comme EXPIRED) et execution reelle. */
    @GetMapping("/stats")
    @PreAuthorize("hasAnyRole('APPROVER', 'ADMIN')")
    public Map<String, Object> stats(Authentication authentication) {
        return reads.stats(authentication.getName());
    }

    /** Historique d'une demande : creation, decision, execution (journal d'audit et horodatages de la demande). */
    @GetMapping("/{id}/history")
    @PreAuthorize("hasAnyRole('APPROVER', 'ADMIN')")
    public List<Map<String, Object>> history(@PathVariable String id) {
        UUID uuid = parse(id);
        reads.find(uuid).orElseThrow(ApprovalController::notFound);
        return reads.history(uuid);
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('APPROVER', 'ADMIN')")
    public ApprovalView get(@PathVariable String id, Authentication authentication) {
        UUID uuid;
        try {
            uuid = UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            throw notFound();
        }
        return reads.findFor(uuid, authentication.getName()).orElseThrow(ApprovalController::notFound);
    }

    /** AS-S3-013. 409 : deja traitee, expiree, empreinte differente ou reprise refusee. */
    @PostMapping("/{id}/approve")
    @PreAuthorize("hasAnyRole('APPROVER', 'ADMIN')")
    public ApprovalView approve(@PathVariable String id, @Valid @RequestBody ApprovalDecisionRequest body,
            Authentication authentication) {
        return decisions.approve(parse(id), body.parametersHash(), body.comment(), authentication.getName());
    }

    @PostMapping("/{id}/reject")
    @PreAuthorize("hasAnyRole('APPROVER', 'ADMIN')")
    public ApprovalView reject(@PathVariable String id, @Valid @RequestBody ApprovalDecisionRequest body,
            Authentication authentication) {
        return decisions.reject(parse(id), body.parametersHash(), body.comment(), authentication.getName());
    }

    public record RevisionRequest(
            @jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Pattern(regexp = "^[0-9a-f]{64}$") String parametersHash,
            @jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Size(max = 200) String subject,
            @jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Size(max = 20000) String body) {}

    /** Reserve a ADMIN : un APPROVER decide du contenu, il ne l'ecrit pas. */
    @PostMapping("/{id}/revise")
    @PreAuthorize("hasRole('ADMIN')")
    public ApprovalView revise(@PathVariable String id, @Valid @RequestBody RevisionRequest body, Authentication authentication) {
        return decisions.revise(parse(id), body.parametersHash(), body.subject(), body.body(), authentication.getName());
    }

    private static ApprovalReadService.Scope scopeOf(String scope) {
        return switch (scope) {
            case "all" -> ApprovalReadService.Scope.ALL;
            case "decidable" -> ApprovalReadService.Scope.DECIDABLE;
            case "mine" -> ApprovalReadService.Scope.MINE;
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Filtres invalides.");
        };
    }

    private static UUID parse(String id) {
        try {
            return UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            throw notFound();
        }
    }

    static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, "Ressource introuvable.");
    }
}
