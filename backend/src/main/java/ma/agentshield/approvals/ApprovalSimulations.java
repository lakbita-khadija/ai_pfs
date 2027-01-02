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

    /** Compte qui a lance la simulation ; {@code null} si la demande n'en vient pas ou si le compte est inconnu. */
    UUID createdBy(UUID simulationId) {
        return simulationId == null ? null : simulations.findById(simulationId).map(s -> s.getCreatedBy()).orElse(null);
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
