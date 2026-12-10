package ma.agentshield.workspace;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Documents importes dans le chat : texte EXTRAIT (jamais le fichier d'origine), garde en memoire seulement, isole par
 * utilisateur ET par conversation, avec une duree de vie bornee.
 *
 * <p>Politique de conservation : aucun fichier n'est ecrit sur disque ni en base ; le texte expire apres
 * {@code agentshield.workspace.documents.ttl-minutes} (60 min par defaut), est purge chaque minute, supprime quand l'utilisateur
 * retire le document ou archive la conversation, et perdu au redemarrage du backend. Ni contenu ni nom de fichier dans les journaux.
 */
@Component
public class WorkspaceDocumentStore {

    public static final int MAX_PER_CONVERSATION = 3;
    public static final int MAX_PER_USER = 10;

    public record Document(UUID id, UUID ownerId, UUID conversationId, String name, String mimeType, long sizeBytes,
            int characters, boolean truncated, boolean sensitive, String text, Instant createdAt, Instant expiresAt) {

        /** Vue exposee au navigateur : jamais le texte extrait. */
        public Map<String, Object> view() {
            return Map.of("id", id, "name", name, "mimeType", mimeType, "sizeBytes", sizeBytes, "characters", characters,
                    "truncated", truncated, "sensitive", sensitive, "createdAt", createdAt.toString(), "expiresAt", expiresAt.toString());
        }
    }

    public static class LimitExceeded extends RuntimeException {
        public LimitExceeded(String message) {
            super(message);
        }
    }

    private final Map<UUID, Document> documents = new ConcurrentHashMap<>();
    private final Clock clock;
    private final Duration ttl;

    public WorkspaceDocumentStore(Clock clock, @Value("${agentshield.workspace.documents.ttl-minutes:60}") long ttlMinutes) {
        this.clock = clock;
        this.ttl = Duration.ofMinutes(Math.max(1, ttlMinutes));
    }

    public synchronized Document add(UUID owner, UUID conversation, String name, String mimeType, long size, int characters,
            boolean truncated, boolean sensitive, String text) {
        purge();
        if (list(owner, conversation).size() >= MAX_PER_CONVERSATION) {
            throw new LimitExceeded("Trois documents au plus par conversation. Retirez-en un avant d'en importer un autre.");
        }
        if (documents.values().stream().filter(d -> d.ownerId().equals(owner)).count() >= MAX_PER_USER) {
            throw new LimitExceeded("Trop de documents importes. Retirez des documents d'autres conversations.");
        }
        Instant now = clock.instant();
        Document doc = new Document(UUID.randomUUID(), owner, conversation, name, mimeType, size, characters, truncated, sensitive,
                text, now, now.plus(ttl));
        documents.put(doc.id(), doc);
        return doc;
    }

    /** Documents actifs d'une conversation, du plus ancien au plus recent (controle de propriete inclus). */
    public List<Document> list(UUID owner, UUID conversation) {
        Instant now = clock.instant();
        return documents.values().stream()
                .filter(d -> d.ownerId().equals(owner) && d.conversationId().equals(conversation) && d.expiresAt().isAfter(now))
                .sorted(Comparator.comparing(Document::createdAt))
                .toList();
    }

    public Optional<Document> find(UUID owner, UUID conversation, UUID id) {
        return list(owner, conversation).stream().filter(d -> d.id().equals(id)).findFirst();
    }

    public boolean remove(UUID owner, UUID conversation, UUID id) {
        Document doc = documents.get(id);
        if (doc == null || !doc.ownerId().equals(owner) || !doc.conversationId().equals(conversation)) {
            return false;
        }
        return documents.remove(id, doc);
    }

    public void removeConversation(UUID owner, UUID conversation) {
        documents.values().removeIf(d -> d.ownerId().equals(owner) && d.conversationId().equals(conversation));
    }

    @Scheduled(fixedDelay = 60_000)
    public void purge() {
        Instant now = clock.instant();
        documents.values().removeIf(d -> !d.expiresAt().isAfter(now));
    }
}
