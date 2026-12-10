package ma.agentshield.integration;

/** Document refuse par le service IA (format, contenu reel, macro, fichier malformé) : message lisible par l'utilisateur. */
public class DocumentRejectedException extends RuntimeException {
    public DocumentRejectedException(String message) {
        super(message);
    }
}
