package ma.agentshield.approvals;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.List;
import ma.agentshield.events.SecretMasker;
import ma.agentshield.simulations.ScenarioCatalog;
import ma.agentshield.simulations.SimulationRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Contexte montre a l'approbateur : intention initiale du demandeur et decisions des Guards. Relu dans les donnees deja conservees (texte
 * filtre par le DLP, verdicts), masque une seconde fois, sans copie supplementaire.
 */
@Component
class ApprovalContext {

    /** Decision d'un Guard ou du moteur. {@code attackType} et {@code reasonCode} sont des codes stables, jamais du texte libre. */
    public record Alert(String module, String stage, String decision, String attackType, String riskLevel, String reasonCode) {
    }

    /** {@code fromDraft} : l'action vient du bouton Envoyer d'un brouillon ; {@code initialRequest} est alors la demande qui a produit ce brouillon. */
    record View(String initialRequest, List<Alert> decisions, boolean fromDraft) {
        View(String initialRequest, List<Alert> decisions) {
            this(initialRequest, decisions, false);
        }
    }

    private final JdbcTemplate db;
    private final ObjectMapper json;
    private final SecretMasker masker;
    private final SimulationRepository simulations;
    private final ScenarioCatalog scenarios;

    ApprovalContext(JdbcTemplate db, ObjectMapper json, SecretMasker masker, SimulationRepository simulations, ScenarioCatalog scenarios) {
        this.db = db;
        this.json = json;
        this.masker = masker;
        this.simulations = simulations;
        this.scenarios = scenarios;
    }

    View of(Approval a) {
        if (a.getRunId() != null) {
            return db.query("SELECT user_text, result_json FROM workspace_runs WHERE id = ?",
                    rs -> rs.next() ? ofRun(a, masker.mask(rs.getString(1)), rs.getString(2)) : new View(null, List.of()), a.getRunId());
        }
        if (a.getSimulationId() != null) {
            String message = simulations.findById(a.getSimulationId()).flatMap(s -> scenarios.find(s.getScenarioId()))
                    .map(ScenarioCatalog.Scenario::message).orElse(null);
            return new View(masker.mask(message), db.query(
                    "SELECT module, decision, attack_type, risk_level FROM events WHERE simulation_id = ? ORDER BY occurred_at, id",
                    (rs, i) -> new Alert(rs.getString(1), null, rs.getString(2), rs.getString(3), rs.getString(4), null), a.getSimulationId()));
        }
        return new View(null, List.of());
    }

    /**
     * Un envoi lance depuis un brouillon a ses propres controles, faits au clic (Guards C et D, moteur). Ceux du message de chat ne
     * portent que sur la redaction : seuls la requete (Guard A) et les contenus lus (Guard B) restent utiles, jamais leur decision finale.
     */
    private View ofRun(Approval a, String request, String result) {
        try {
            JsonNode stored = result == null ? json.createObjectNode() : json.readTree(result);
            List<Alert> events = alerts(stored.path("events"));
            if (!"send_email".equals(a.getToolName()) || !stored.path("composition").isObject()) {
                return new View(request, events);
            }
            List<Alert> out = new ArrayList<>(events.stream().filter(e -> "A".equals(e.module()) || "B".equals(e.module())).toList());
            JsonNode send = stored.path("composition").path("send");
            if (a.getId().toString().equals(send.path("approvalId").asText())) {
                out.addAll(alerts(send.path("checks")));
            }
            return new View(request, out, true);
        } catch (Exception ex) {
            return new View(request, List.of()); // contexte d'aide seulement : la decision repose sur les parametres et leur empreinte
        }
    }

    private static List<Alert> alerts(JsonNode events) {
        List<Alert> out = new ArrayList<>();
        for (JsonNode e : events) {
            out.add(new Alert(text(e, "module"), text(e, "stage"), text(e, "decision"), text(e, "attackType"), text(e, "riskLevel"), text(e, "reasonCode")));
        }
        return out;
    }

    private static String text(JsonNode node, String field) {
        return node.hasNonNull(field) ? node.path(field).asText() : null;
    }
}
