package ma.agentshield.workspace;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Titre automatique d'une conversation, déduit du premier message de l'utilisateur.
 * Le texte reçu est TOUJOURS la version déjà filtrée par le DLP (Guard D, stockage) : aucune donnée brute.
 * Déterministe, sans appel au LLM : formules de politesse retirées, espaces normalisés, coupe propre à 60 caractères.
 */
public final class ConversationTitles {
    public static final String DEFAULT = "New conversation";
    static final String NOT_RETAINED = "[Message not retained]";
    private static final int MAX = 60;
    private static final Pattern SPACES = Pattern.compile("\\s+");
    private static final Pattern MARKUP = Pattern.compile("[*_`#>]+");
    private static final List<String> PREFIXES = List.of(
            "bonjour", "salut", "hello", "hi", "stp", "s'il te plaît", "s'il te plait", "s'il vous plaît", "s'il vous plait", "svp", "please",
            "est-ce que tu peux", "est ce que tu peux", "est-ce que vous pouvez", "pourrais-tu", "pourriez-vous", "peux-tu", "peux tu",
            "pouvez-vous", "tu peux", "je voudrais que tu", "j'aimerais que tu", "merci de", "can you", "could you");

    private ConversationTitles() {}

    /** Titre lisible, ou {@code null} si le message n'a pas été conservé ou est vide (le titre par défaut reste alors). */
    public static String fromMessage(String safeText) {
        if (safeText == null || safeText.isBlank() || NOT_RETAINED.equals(safeText.strip())) return null;
        String t = SPACES.matcher(MARKUP.matcher(safeText).replaceAll(" ")).replaceAll(" ").strip();
        boolean changed = true;
        while (changed) {
            changed = false;
            String lower = t.toLowerCase(Locale.ROOT);
            for (String p : PREFIXES) {
                if (lower.startsWith(p) && (lower.length() == p.length() || !Character.isLetterOrDigit(lower.charAt(p.length())))) {
                    t = t.substring(p.length()).replaceFirst("^[\\s,;:!.-]+", "");
                    changed = true;
                    break;
                }
            }
        }
        t = t.replaceFirst("[\\s?!.,;:]+$", "");
        if (t.isBlank()) return null;
        if (t.length() > MAX) {
            int cut = t.lastIndexOf(' ', MAX);
            t = (cut >= MAX / 2 ? t.substring(0, cut) : t.substring(0, MAX)).replaceFirst("[\\s,;:.-]+$", "") + "…";
        }
        return Character.toUpperCase(t.charAt(0)) + t.substring(1);
    }
}
