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
 * Contexte montre a l'approbateur : intention initiale du demandeur et alertes des Guards. Relu dans les donnees deja conservees (texte
 * filtre par le DLP, verdicts), masque une seconde fois, sans copie supplementaire.
 */
@Component
class ApprovalContext {

    /** Alerte d'un Guard (jamais ALLOW). {@code attackType} et {@code reasonCode} sont des codes stables, jamais du texte libre. */
    public record Alert(String module, String stage, String decision, String attackType, String riskLevel, String reasonCode) {
    }

    record View(String initialRequest, List<Alert> alerts) {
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
                    rs -> rs.next() ? new View(masker.mask(rs.getString(1)), alerts(rs.getString(2))) : new View(null, List.of()), a.getRunId());
        }
        if (a.getSimulationId() != null) {
            String message = simulations.findById(a.getSimulationId()).flatMap(s -> scenarios.find(s.getScenarioId()))
                    .map(ScenarioCatalog.Scenario::message).orElse(null);
            return new View(masker.mask(message), db.query(
                    "SELECT module, decision, attack_type, risk_level FROM events WHERE simulation_id = ? AND decision <> 'ALLOW' ORDER BY occurred_at, id",
                    (rs, i) -> new Alert(rs.getString(1), null, rs.getString(2), rs.getString(3), rs.getString(4), null), a.getSimulationId()));
        }
        return new View(null, List.of());
    }

    private List<Alert> alerts(String result) {
        List<Alert> out = new ArrayList<>();
        try {
            for (JsonNode e : result == null ? json.createArrayNode() : json.readTree(result).path("events")) {
                if (!"ALLOW".equals(e.path("decision").asText())) {
                    out.add(new Alert(text(e, "module"), text(e, "stage"), text(e, "decision"), text(e, "attackType"), text(e, "riskLevel"), text(e, "reasonCode")));
                }
            }
        } catch (Exception ex) {
            return List.of(); // contexte d'aide seulement : la decision repose sur les parametres et leur empreinte
        }
        return out;
    }

    private static String text(JsonNode node, String field) {
        return node.hasNonNull(field) ? node.path(field).asText() : null;
    }
}
