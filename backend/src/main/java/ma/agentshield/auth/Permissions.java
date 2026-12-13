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
    public static final String APPROVALS_DECIDE = "approvals:decide";
    public static final String AUDIT_VIEW = "audit:view";
    public static final String AUDIT_EXPORT = "audit:export";
    public static final String ANALYTICS_VIEW = "analytics:view";
    public static final String SETTINGS_VIEW = "settings:view";
    public static final String INTEGRATIONS_CHECK = "integrations:check";

    private static final List<String> COMMON = List.of(OVERVIEW_VIEW, WORKSPACE_USE, EVENTS_VIEW, INCIDENTS_VIEW,
            ANALYTICS_VIEW, SETTINGS_VIEW);
    private static final Map<Role, List<String>> BY_ROLE = new EnumMap<>(Role.class);

    static {
        BY_ROLE.put(Role.ANALYST, concat(COMMON, INCIDENTS_MANAGE, AUDIT_VIEW, INTEGRATIONS_CHECK));
        BY_ROLE.put(Role.APPROVER, concat(COMMON, APPROVALS_VIEW, APPROVALS_DECIDE));
        BY_ROLE.put(Role.ADMIN, concat(COMMON, INCIDENTS_MANAGE, APPROVALS_VIEW, APPROVALS_DECIDE, AUDIT_VIEW, AUDIT_EXPORT,
                INTEGRATIONS_CHECK));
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
