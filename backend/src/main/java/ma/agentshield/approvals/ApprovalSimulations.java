package ma.agentshield.approvals;

import java.time.Instant;
import java.util.UUID;
import ma.agentshield.simulations.SimulationRepository;
import ma.agentshield.simulations.SimulationStatus;
import org.springframework.stereotype.Component;

/** Termine la simulation suspendue (AWAITING_APPROVAL) une fois sa demande decidee ou expiree : le Lab cesse d'attendre. */
@Component
class ApprovalSimulations {

    private final SimulationRepository simulations;

    ApprovalSimulations(SimulationRepository simulations) {
        this.simulations = simulations;
    }

    void complete(UUID simulationId, Instant now) {
        if (simulationId == null) {
            return;
        }
        simulations.findById(simulationId).filter(s -> s.getStatus() == SimulationStatus.AWAITING_APPROVAL).ifPresent(s -> {
            s.setStatus(SimulationStatus.COMPLETED);
            s.setCompletedAt(now);
            simulations.save(s);
        });
    }
}
