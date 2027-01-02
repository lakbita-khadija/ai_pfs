package ma.agentshield.approvals;

import java.util.Optional;
import java.util.UUID;
import ma.agentshield.auth.Role;
import ma.agentshield.auth.UserAccount;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Separation des taches : QUI peut approuver une demande. L'approbateur est toujours un AUTRE compte que le demandeur, ADMIN
 * compris, et n'a pas ecrit lui-meme le contenu qu'il approuve. Cette regle s'ajoute au role, a l'empreinte, a l'expiration, a
 * l'usage unique et au controle rejoue avant l'execution : elle n'en remplace aucun et ne leve jamais un BLOCK.
 */
@Component
public class ApprovalPolicy {

    /** Motif de refus, stable (contrat : Approval.approvalBlock ; journal d'audit : reason). */
    public enum Block {
        OWN_REQUEST("Vous etes a l'origine de cette demande : un autre compte APPROVER ou ADMIN doit l'approuver."),
        EDITED_CONTENT("Vous avez modifie le contenu de cette demande : un autre compte APPROVER ou ADMIN doit l'approuver."),
        UNKNOWN_REQUESTER("Demandeur inconnu : la separation entre demandeur et approbateur n'est pas verifiable."),
        NOT_AUTHORIZED("Votre compte n'est pas habilite a approuver.");

        private final String message;

        Block(String message) {
            this.message = message;
        }

        public String message() {
            return message;
        }
    }

    private final JdbcTemplate db;

    ApprovalPolicy(JdbcTemplate db) {
        this.db = db;
    }

    /** Role et activation relus en base : une session ouverte avant une retrogradation ou une desactivation ne suffit pas. */
    public static boolean mayDecide(UserAccount user) {
        return user.isEnabled() && (user.getRole() == Role.APPROVER || user.getRole() == Role.ADMIN);
    }

    /** Motif qui interdit a ce compte d'APPROUVER cette demande ; vide s'il le peut. Aucune exception pour ADMIN, aucun repli. */
    public Optional<Block> blockFor(Approval approval, UserAccount user) {
        if (!mayDecide(user)) {
            return Optional.of(Block.NOT_AUTHORIZED);
        }
        if (user.getId().equals(approval.getRequestedBy())) {
            return Optional.of(Block.OWN_REQUEST);
        }
        if (approval.getRequestedBy() == null) {
            return Optional.of(Block.UNKNOWN_REQUESTER); // echec ferme : impossible de prouver que les deux comptes different
        }
        // Toute revision compte, pas seulement la derniere : l'auteur d'une partie du contenu n'est plus un regard independant.
        boolean edited = Boolean.TRUE.equals(db.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM approval_revisions WHERE approval_id = ? AND revised_by = ?)", Boolean.class,
                approval.getId(), user.getId()));
        return edited ? Optional.of(Block.EDITED_CONTENT) : Optional.empty();
    }

    /** Enregistre l'auteur d'une modification, dans la transaction de celle-ci. */
    void recordRevision(UUID approval, UUID author, String previousHash, String nextHash) {
        db.update("INSERT INTO approval_revisions (approval_id, revised_by, previous_hash, next_hash) VALUES (?, ?, ?, ?)",
                approval, author, previousHash, nextHash);
    }
}
