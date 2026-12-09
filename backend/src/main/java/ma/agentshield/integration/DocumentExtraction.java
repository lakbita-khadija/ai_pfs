package ma.agentshield.integration;

/** Reponse de POST /internal/documents/extract : texte extrait (donnee non fiable) et indicateurs. */
public record DocumentExtraction(String text, int characters, boolean truncated, boolean sensitive) {
}
