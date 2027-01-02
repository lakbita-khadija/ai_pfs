package ma.agentshield.simulations;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import ma.agentshield.approvals.ApprovalService;
import ma.agentshield.auditlog.AuditLogService;
import ma.agentshield.auth.UserAccount;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.events.Event;
import ma.agentshield.events.EventService;
import ma.agentshield.events.SecretMasker;
import ma.agentshield.integration.AgentRunRequest;
import ma.agentshield.integration.AgentRunResponse;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.integration.AiServiceException;
import ma.agentshield.integration.CorrelationIds;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Orchestre une simulation en arriere-plan : le scenario est joue SANS puis AVEC protection par le service IA.
 * Statuts : SUBMITTED -> RUNNING -> COMPLETED, ou AWAITING_APPROVAL (action a confirmer suspendue), ou FAILED si le
 * service IA est indisponible (message generique, rien n'est autorise par defaut : fail-closed).
 * Les verdicts de l'execution PROTEGEE sont persistes dans {@code events}, avec la simulation, dans une seule transaction.
 */
@Component
public class SimulationRunner {

    private static final Logger log = LoggerFactory.getLogger(SimulationRunner.class);

    private final SimulationRepository simulations;
    private final AiServiceClient aiClient;
    private final ScenarioCatalog catalog;
    private final EventService eventService;
    private final ApprovalService approvalService;
    private final SecretMasker masker;
    private final ObjectMapper mapper;
    private final TransactionTemplate tx;
    private final AuditLogService audit;
    private final UserAccountRepository users;

    public SimulationRunner(SimulationRepository simulations, AiServiceClient aiClient, ScenarioCatalog catalog,
            EventService eventService, ApprovalService approvalService, SecretMasker masker, ObjectMapper mapper, TransactionTemplate tx,
            AuditLogService audit, UserAccountRepository users) {
        this.audit = audit;
        this.users = users;
        this.approvalService = approvalService;
        this.masker = masker;
        this.simulations = simulations;
        this.aiClient = aiClient;
        this.catalog = catalog;
        this.eventService = eventService;
        this.mapper = mapper;
        this.tx = tx;
    }

    @Async
    public void execute(UUID simulationId) {
        Simulation sim = simulations.findById(simulationId).orElse(null);
        if (sim == null) {
            return;
        }
        sim.setStatus(SimulationStatus.RUNNING);
        sim = simulations.save(sim);
        try {
            AgentRunResponse unprotectedRun = call(sim.getScenarioId(), "unprotected");
            String correlationId = CorrelationIds.newId();
            AgentRunResponse protectedRun = call(sim.getScenarioId(), "protected", correlationId);
            String resultJson = mapper.writeValueAsString(new SimulationResult(
                    view("unprotected", unprotectedRun), view("protected", protectedRun)));
            boolean awaiting = isAwaitingConfirmation(protectedRun);
            UUID id = sim.getId();
            tx.executeWithoutResult(status -> {
                Simulation current = simulations.findById(id).orElseThrow();
                UUID confirmEventId = null;
                for (AgentRunResponse.AgentEvent e : events(protectedRun)) {
                    Event saved = eventService.record(e, id, correlationId).orElse(null);
                    if (saved != null && confirmEventId == null && "CONFIRM".equals(e.decision())) {
                        confirmEventId = saved.getId();
                    }
                }
                current.setResultJson(resultJson);
                if (awaiting) {
                    createPendingApproval(protectedRun.pending(), current, confirmEventId);
                    current.setStatus(SimulationStatus.AWAITING_APPROVAL);
                } else {
                    current.setStatus(SimulationStatus.COMPLETED);
                    current.setCompletedAt(Instant.now());
                }
                simulations.save(current);
            });
        } catch (AiServiceException e) {
            fail(simulationId, AiServiceException.GENERIC_MESSAGE);
        } catch (Exception e) {
            log.error("Echec inattendu de la simulation id={}", simulationId, e);
            fail(simulationId, "Erreur interne.");
        }
    }

    private void fail(UUID simulationId, String message) {
        simulations.findById(simulationId).ifPresent(sim -> {
            sim.setStatus(SimulationStatus.FAILED);
            sim.setError(message);
            sim.setCompletedAt(Instant.now());
            simulations.save(sim);
        });
    }

    /** Action suspendue par l'agent -> demande d'approbation PENDING liee aux parametres exacts. */
    private void createPendingApproval(Map<String, Object> pending, Simulation simulation, UUID eventId) {
        String tool = pending.get("tool") instanceof String t && !t.isBlank() ? t : "message";
        Map<String, Object> arguments = new LinkedHashMap<>();
        if (pending.get("arguments") instanceof Map<?, ?> raw) {
            raw.forEach((k, v) -> arguments.put(String.valueOf(k), v));
        }
        String risk = pending.get("riskLevel") instanceof String r && List.of("low", "medium", "high").contains(r) ? r : "high";
        String reason = pending.get("reason") instanceof String r && !r.isBlank() ? masker.mask(r) : "Confirmation requise";
        // Demandeur : le compte qui a lance la simulation. Il ne pourra donc pas approuver son action.
        var approval = approvalService.createPending(tool, arguments, risk, reason, simulation.getId(), eventId, simulation.getCreatedBy(), null, null);
        audit.record(AuditLogService.Entry.of(simulation.getCreatedBy() == null ? AuditLogService.SYSTEM
                : users.findById(simulation.getCreatedBy()).map(UserAccount::getUsername).orElse(AuditLogService.SYSTEM), "APPROVAL_REQUESTED", "SUCCESS")
                .resource("approval", approval.getId()).decision("CONFIRM", "ENGINE").details(Map.of("tool", tool, "origin", "simulation")));
    }

    private static boolean isAwaitingConfirmation(AgentRunResponse run) {
        return "CONFIRM".equals(run.finalDecision()) && run.pending() != null;
    }

    private static List<AgentRunResponse.AgentEvent> events(AgentRunResponse run) {
        return run.events() == null ? List.of() : run.events();
    }

    private AgentRunResponse call(String scenarioId, String mode) {
        return call(scenarioId, mode, CorrelationIds.newId());
    }

    private AgentRunResponse call(String scenarioId, String mode, String correlationId) {
        ScenarioCatalog.Scenario scenario =
                catalog.find(scenarioId).orElseThrow(() -> new IllegalStateException("scenario inconnu"));
        return aiClient.runAgent(AgentRunRequest.of(scenarioId, scenario.message(), scenario.fixture(), mode), correlationId);
    }

    private SimulationRunView view(String mode, AgentRunResponse response) {
        List<SimulationRunView.StepView> steps = events(response).stream()
                .map(e -> new SimulationRunView.StepView(e.stage(), "DONE", e.module(), e.decision(), e.score(),
                        masker.mask(e.reason()), e.latencyMs()))
                .toList();
        return new SimulationRunView(mode, steps, response.finalDecision(), response.attackSucceeded(), null);
    }
}
