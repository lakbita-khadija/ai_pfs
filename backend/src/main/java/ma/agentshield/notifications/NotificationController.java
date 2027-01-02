package ma.agentshield.notifications;

import java.security.Principal;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Centre de notifications de l'utilisateur CONNECTE (tous les roles) : chaque requete est limitee a ses propres notifications.
 * Actualisation par interrogation legere de {@code /unread-count} (intervalle configurable cote frontend) : compatible avec la
 * session, le CSRF et le proxy existants, sans connexion permanente.
 */
@RestController
@PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
public class NotificationController {

    private final NotificationService service;
    private final MailWatchService watch;

    public NotificationController(NotificationService service, MailWatchService watch) {
        this.service = service;
        this.watch = watch;
    }

    @GetMapping("/api/notifications")
    public Map<String, Object> list(@RequestParam(required = false) String group, @RequestParam(defaultValue = "false") boolean unreadOnly,
            @RequestParam(required = false) String before, @RequestParam(defaultValue = "30") int limit, Principal principal,
            jakarta.servlet.http.HttpServletRequest request) {
        Instant cursor = null;
        if (before != null && !before.isBlank()) {
            try {
                cursor = Instant.parse(before);
            } catch (DateTimeParseException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Curseur invalide.");
            }
        }
        try {
            var page = service.list(principal.getName(), group, unreadOnly, cursor, limit);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("items", page.items());
            out.put("unread", page.unread());
            out.put("unreadByGroup", page.unreadByGroup());
            out.put("hasMore", page.hasMore());
            if (request.isUserInRole("ANALYST") || request.isUserInRole("ADMIN")) {
                out.put("watch", watch.status()); // surveillance Gmail : hors perimetre d'un APPROVER
            }
            return out;
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Filtre inconnu.");
        }
    }

    @GetMapping("/api/notifications/unread-count")
    public Map<String, Object> unread(Principal principal) {
        return Map.of("unread", service.unreadCount(principal.getName()), "unreadByGroup", service.unreadByGroup(principal.getName()));
    }

    @PostMapping("/api/notifications/{id}/read")
    public Map<String, Object> read(@PathVariable UUID id, Principal principal) {
        if (!service.markRead(principal.getName(), id, true)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Notification introuvable.");
        }
        return Map.of("unread", service.unreadCount(principal.getName()));
    }

    @PostMapping("/api/notifications/{id}/unread")
    public Map<String, Object> unreadOne(@PathVariable UUID id, Principal principal) {
        if (!service.markRead(principal.getName(), id, false)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Notification introuvable.");
        }
        return Map.of("unread", service.unreadCount(principal.getName()));
    }

    @PostMapping("/api/notifications/read-all")
    public Map<String, Object> readAll(@RequestParam(required = false) String group, Principal principal) {
        try {
            int changed = service.markAllRead(principal.getName(), group);
            return Map.of("updated", changed, "unread", service.unreadCount(principal.getName()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Filtre inconnu.");
        }
    }

    /** Verification immediate de la boite Gmail et de l'agenda (ADMIN) ; lecture seule, rien n'est envoye. */
    @PostMapping("/api/notifications/watch/scan")
    @PreAuthorize("hasRole('ADMIN')")
    public MailWatchService.Summary scan(Principal principal) {
        return watch.scanNow(principal.getName());
    }
}
