package ma.agentshield.notifications;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import ma.agentshield.events.SecretMasker;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.integration.AiServiceException;
import ma.agentshield.integration.CorrelationIds;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Assistant proactif : suggestions d'actions calculees a partir de la boite Gmail de l'agent et de l'agenda. Rien n'est execute :
 * chaque suggestion est une demande que l'utilisateur peut envoyer dans le chat (Guards et approbation habituels). Reservee aux roles
 * qui voient deja les e-mails recus ({@code agentshield.mail-watch.mail-roles}) ; titres masques par le {@link SecretMasker}.
 */
@RestController
@PreAuthorize("hasAnyRole('ANALYST', 'ADMIN')")
public class ProactiveController {

    private static final Set<String> KINDS = Set.of("security", "meeting", "document", "reply", "calendar_conflict", "meeting_prep");
    private static final Pattern ID = Pattern.compile("^[A-Za-z0-9_:-]{1,200}$");
    private static final Pattern REF_ID = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");

    private final AiServiceClient ai;
    private final MailWatchService watch;
    private final SecretMasker masker;

    public ProactiveController(AiServiceClient ai, MailWatchService watch, SecretMasker masker) {
        this.ai = ai;
        this.watch = watch;
        this.masker = masker;
    }

    @GetMapping("/api/assistant/suggestions")
    public Map<String, Object> suggestions(Authentication auth) {
        Map<String, Object> out = new LinkedHashMap<>();
        boolean allowed = auth.getAuthorities().stream().anyMatch(a -> watch.mailRoles().stream().anyMatch(r -> a.getAuthority().equals("ROLE_" + r)));
        if (!allowed) {
            out.put("available", false);
            out.put("reason", "Suggestions reservees aux roles qui consultent la boite Gmail de l'agent.");
            out.put("suggestions", List.of());
            return out;
        }
        JsonNode raw;
        try {
            raw = ai.proactiveSuggestions(Map.of(), CorrelationIds.newId());
        } catch (AiServiceException e) {
            out.put("available", false);
            out.put("reason", "Service IA indisponible : aucune suggestion pour le moment.");
            out.put("suggestions", List.of());
            return out;
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (JsonNode s : raw.path("suggestions")) {
            String id = s.path("id").asText(""), kind = s.path("kind").asText("");
            if (!ID.matcher(id).matches() || !KINDS.contains(kind) || items.size() >= 8) {
                continue;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", id);
            item.put("kind", kind);
            item.put("priority", Math.max(1, Math.min(4, s.path("priority").asInt(4))));
            item.put("title", clip(masker.mask(s.path("title").asText("")), 160));
            item.put("detail", clip(masker.mask(s.path("detail").asText("")), 300));
            item.put("prompt", s.path("prompt").isTextual() ? clip(masker.mask(s.path("prompt").asText()), 400) : null);
            String email = s.path("ref").path("emailId").asText("");
            if (REF_ID.matcher(email).matches()) {
                item.put("emailId", email);
            }
            items.add(item);
        }
        out.put("available", raw.path("available").asBoolean(false));
        out.put("google", raw.path("google").path("status").asText("unknown"));
        out.put("suggestions", items);
        return out;
    }

    private static String clip(String s, int max) {
        String clean = s == null ? "" : s.replaceAll("\\p{Cntrl}", " ").strip();
        return clean.length() <= max ? clean : clean.substring(0, max - 1) + "…";
    }
}
