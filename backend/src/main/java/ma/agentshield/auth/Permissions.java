package ma.agentshield.auth;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Source UNIQUE des permissions d'interface, derivee des regles d'acces reelles des endpoints (@PreAuthorize et
 * SecurityConfig). Le frontend s'en sert pour n'afficher que les pages et actions autorisees ; le backend reste l'autorite
 * finale : chaque endpoint verifie lui-meme le role (PermissionMatrixTest).
 */
public final class Permissions {

    /** Pages et actions de l'interface. Les noms sont stables : ils font partie du contrat (SessionUser.permissions). */
    public static final String OVERVIEW_VIEW = "overview:view";
    public static final String WORKSPACE_USE = "workspace:use";
    public static final String EVENTS_VIEW = "events:view";
    public static final String INCIDENTS_VIEW = "incidents:view";
    public static final String INCIDENTS_MANAGE = "incidents:manage";
    public static final String APPROVALS_VIEW = "approvals:view";
    /** Consulter SES demandes et leur statut (tous les roles), sans pouvoir decider. */
    public static final String APPROVALS_OWN = "approvals:own";
    public static final String APPROVALS_DECIDE = "approvals:decide";
    public static final String AUDIT_VIEW = "audit:view";
    public static final String AUDIT_EXPORT = "audit:export";
    public static final String ANALYTICS_VIEW = "analytics:view";
    /** Parametres personnels du compte. */
    public static final String SETTINGS_VIEW = "settings:view";
    /** Etat des services, integrations, modeles IA, politiques et reponses automatiques (lecture). */
    public static final String PLATFORM_VIEW = "platform:view";
    public static final String INTEGRATIONS_CHECK = "integrations:check";
    /** Connecter / deconnecter le compte Google de l'agent (compte unique de l'instance) : administrateur seulement. */
    public static final String INTEGRATIONS_MANAGE = "integrations:manage";

    /** Communes aux comptes qui utilisent ou surveillent l'agent (ANALYST, ADMIN). */
    private static final List<String> COMMON = List.of(OVERVIEW_VIEW, WORKSPACE_USE, EVENTS_VIEW, INCIDENTS_VIEW,
            APPROVALS_OWN, ANALYTICS_VIEW, SETTINGS_VIEW, PLATFORM_VIEW);
    private static final Map<Role, List<String>> BY_ROLE = new EnumMap<>(Role.class);

    static {
        BY_ROLE.put(Role.ANALYST, concat(COMMON, INCIDENTS_MANAGE, AUDIT_VIEW, INTEGRATIONS_CHECK));
        // Moindre privilege : l'approbateur examine et decide. Ni agent, ni surveillance, ni configuration ; son journal d'audit est
        // limite par le serveur aux demandes d'approbation (AuditLogController).
        BY_ROLE.put(Role.APPROVER, List.of(OVERVIEW_VIEW, APPROVALS_VIEW, APPROVALS_DECIDE, AUDIT_VIEW, SETTINGS_VIEW));
        BY_ROLE.put(Role.ADMIN, concat(COMMON, INCIDENTS_MANAGE, APPROVALS_VIEW, APPROVALS_DECIDE, AUDIT_VIEW, AUDIT_EXPORT,
                INTEGRATIONS_CHECK, INTEGRATIONS_MANAGE));
    }

    private Permissions() {
    }

    public static List<String> of(Role role) {
        return role == null ? List.of() : BY_ROLE.getOrDefault(role, List.of());
    }

    private static List<String> concat(List<String> base, String... more) {
        return java.util.stream.Stream.concat(base.stream(), java.util.Arrays.stream(more)).toList();
    }
}
