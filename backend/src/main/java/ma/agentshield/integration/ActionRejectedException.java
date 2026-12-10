package ma.agentshield.integration;

/** Parametres d'action refuses par le service IA (destinataire invalide ou masque, objet ou contenu vide) : rien n'est suspendu. */
public class ActionRejectedException extends RuntimeException {
    public ActionRejectedException(String message) {
        super(message);
    }
}
