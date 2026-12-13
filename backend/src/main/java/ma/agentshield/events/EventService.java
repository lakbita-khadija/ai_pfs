package ma.agentshield.events;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import ma.agentshield.integration.AgentRunResponse.AgentEvent;
import ma.agentshield.integration.Verdict;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Persiste les verdicts de securite (F09). Les evenements sont en ECRITURE SEULE : ce service n'expose ni mise a jour
 * ni suppression, et aucun endpoint n'en propose. Tout texte libre passe par {@link SecretMasker} avant insertion.
 */
@Service
public class EventService {

    private static final Logger log = LoggerFactory.getLogger(EventService.class);
    static final int MAX_REASON = 1000;
    static final int MAX_EXCERPT = 500;
    private static final Set<String> ATTACK_TYPES =
            Set.of("direct_injection", "indirect_injection", "data_leak", "tool_abuse", "phishing", "none");
    private static final Set<String> RISK_LEVELS = Set.of("low", "medium", "high");
    public static final Set<String> STAGES = Set.of("input", "tool_call", "tool_content", "final_response");

    private final EventRepository events;
    private final SecretMasker masker;

    public EventService(EventRepository events, SecretMasker masker) {
        this.events = events;
        this.masker = masker;
    }

    /**
     * Enregistre un point de controle de l'agent. La decision retenue est celle du moteur ({@code event.decision()}).
     * Retourne vide (et journalise sans contenu) si le module ou la decision sont hors contrat.
     */
    @Transactional
    public Optional<Event> record(AgentEvent event, UUID simulationId, String correlationId) {
        GuardModule module = parse(GuardModule.class, event.module());
        Decision decision = parse(Decision.class, event.decision());
        if (module == null || decision == null) {
            log.warn("Evenement ignore (module ou decision hors contrat) simulation={} stage={}", simulationId, event.stage());
            return Optional.empty();
        }
        Verdict v = event.verdict();
        String attackType = v != null && ATTACK_TYPES.contains(v.attackType()) ? v.attackType() : "none";
        String riskLevel = v != null && RISK_LEVELS.contains(v.riskLevel()) ? v.riskLevel() : "low";
        double score = clamp(v != null ? v.score() : event.score() == null ? 0.0 : event.score());
        String reason = truncate(masker.mask(firstNonBlank(event.reason(), v == null ? null : v.reason(), "n/a")), MAX_REASON);

        Event row = new Event(module, attackType, decision, riskLevel, score, reason);
        row.setSimulationId(simulationId);
        row.setCorrelationId(correlationId);
        if (event.stage() != null && STAGES.contains(event.stage())) {
            row.setStage(event.stage());
        }
        if (event.latencyMs() != null && Double.isFinite(event.latencyMs()) && event.latencyMs() >= 0) {
            row.setLatencyMs(event.latencyMs());
        }
        // Jamais le contenu brut : l'extrait ne reprend que la raison masquee du guard.
        row.setExcerpt(truncate(masker.mask(v != null && v.reason() != null ? v.reason() : event.reason()), MAX_EXCERPT));
        return Optional.of(events.save(row));
    }

    private static <E extends Enum<E>> E parse(Class<E> type, String value) {
        if (value == null) {
            return null;
        }
        try {
            return Enum.valueOf(type, value);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static double clamp(double score) {
        if (Double.isNaN(score)) {
            return 0.0;
        }
        return Math.max(0.0, Math.min(1.0, score));
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return "n/a";
    }

    private static String truncate(String text, int max) {
        if (text == null) {
            return null;
        }
        return text.length() <= max ? text : text.substring(0, max);
    }
}
