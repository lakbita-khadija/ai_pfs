package ma.agentshield.audit;

/**
 * Ecriture CSV sure (AS-S4-028) : une cellule qui commence par {@code = + - @} (ou tabulation / retour chariot) serait
 * interpretee comme une formule par un tableur ; elle est neutralisee par un prefixe {@code '}. Les separateurs, guillemets
 * et sauts de ligne sont echappes (RFC 4180).
 */
public final class CsvSanitizer {

    private CsvSanitizer() {
    }

    static String cell(String value) {
        String v = value == null ? "" : value;
        if (!v.isEmpty() && "=+-@\t\r".indexOf(v.charAt(0)) >= 0) {
            v = "'" + v;
        }
        if (v.indexOf('"') >= 0 || v.indexOf(',') >= 0 || v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0) {
            v = "\"" + v.replace("\"", "\"\"") + "\"";
        }
        return v;
    }

    public static String row(String... cells) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < cells.length; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(cell(cells[i]));
        }
        return sb.append("\r\n").toString();
    }
}
