package ma.agentshield.auth;

import java.util.List;

/**
 * Identite renvoyee au frontend (contrat : SessionUser). Jamais de hash ni de mot de passe. {@code permissions} : pages et
 * actions autorisees pour ce role (voir {@link Permissions}) ; confort d'affichage, le backend controle chaque appel.
 */
public record SessionUser(String username, Role role, String email, List<String> permissions) {

    public SessionUser(String username, Role role, String email) {
        this(username, role, email, Permissions.of(role));
    }
}
