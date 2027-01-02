package ma.agentshield.autoreply;

import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Reponses automatiques : configuration (section « Reponses automatiques » des Parametres) et modification d'un brouillon depuis
 * le Workspace. L'approbation et le refus utilisent l'API EXISTANTE {@code /api/approvals/{id}/approve|reject} (source unique de
 * verite, role APPROVER ou ADMIN) : aucune seconde mecanique d'approbation.
 */
@RestController
public class AutoReplyController {

    private final AutoReplyService service;

    public AutoReplyController(AutoReplyService service) {
        this.service = service;
    }

    /** Lecture de la configuration : tous les roles (la page Parametres l'affiche ; seuls les administrateurs la modifient). */
    @GetMapping("/api/system/auto-replies")
    @PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
    public Map<String, Object> get() {
        return view(service.settings());
    }

    @PutMapping("/api/system/auto-replies")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> update(@RequestBody(required = false) AutoReplyService.Update body, Principal principal) {
        return view(service.update(body, principal.getName()));
    }

    /** Verification immediate des nouveaux e-mails (aucun envoi : seules des demandes d'approbation peuvent etre creees). */
    @PostMapping("/api/system/auto-replies/scan")
    @PreAuthorize("hasRole('ADMIN')")
    public AutoReplyService.ScanSummary scan(Principal principal) {
        return service.scanNow(principal.getName());
    }

    /** Modification du brouillon dans la carte du Workspace : annule la demande en attente et relance l'analyse complete. */
    @PutMapping("/api/workspace/conversations/{id}/runs/{runId}/auto-reply")
    public Map<String, Object> edit(@PathVariable UUID id, @PathVariable UUID runId, @RequestBody(required = false) AutoReplyService.Edit body,
            Principal principal) {
        return Map.of("autoReply", service.edit(id, runId, body, principal.getName()));
    }

    static Map<String, Object> view(AutoReplyService.Settings s) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enabled", s.enabled());
        out.put("categories", s.categories());
        out.put("availableCategories", AutoReplyService.CATEGORIES);
        out.put("intervalMinutes", s.intervalMinutes());
        out.put("lookbackDays", s.lookbackDays());
        out.put("instructions", s.instructions());
        out.put("owner", s.owner());
        out.put("conversationId", s.conversationId());
        out.put("lastScanAt", s.lastScanAt());
        out.put("lastScanStatus", s.lastScanStatus());
        out.put("lastScanDetail", s.lastScanDetail());
        out.put("updatedBy", s.updatedBy());
        out.put("updatedAt", s.updatedAt());
        out.put("requiresApproval", true); // premiere version : aucun envoi sans approbation humaine (non configurable)
        return out;
    }
}
