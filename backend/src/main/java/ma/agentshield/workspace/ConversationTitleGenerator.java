package ma.agentshield.workspace;

import jakarta.annotation.PreDestroy;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.LinkedBlockingQueue;
import ma.agentshield.integration.AiServiceClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Titre de conversation genere par le LLM, EN ARRIERE-PLAN : la reponse principale n'attend jamais ce titre.
 * Entree : texte deja filtre par le DLP de stockage. Le titre n'est ecrit que si la conversation porte encore un titre
 * par defaut ou deduit automatiquement ({@code title_source} default/auto) : un titre renomme n'est jamais ecrase, et un
 * titre deja genere n'est pas regenere. File bornee : en cas d'afflux, la demande est abandonnee (le titre deterministe reste).
 */
@Component
public class ConversationTitleGenerator {

    private static final Logger log = LoggerFactory.getLogger(ConversationTitleGenerator.class);
    private final AiServiceClient ai;
    private final JdbcTemplate db;
    private final ExecutorService executor = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(32),
            r -> { Thread t = new Thread(r, "conversation-titles"); t.setDaemon(true); return t; }, new ThreadPoolExecutor.AbortPolicy());

    public ConversationTitleGenerator(AiServiceClient ai, JdbcTemplate db) {
        this.ai = ai;
        this.db = db;
    }

    public void request(UUID conversationId, String safeText, String correlationId) {
        if (safeText == null || safeText.isBlank() || ConversationTitles.NOT_RETAINED.equals(safeText.strip())) return;
        try {
            executor.execute(() -> generate(conversationId, safeText, correlationId));
        } catch (RejectedExecutionException e) {
            log.info("Titre IA abandonne (file pleine) correlationId={}", correlationId);
        }
    }

    void generate(UUID conversationId, String safeText, String correlationId) {
        try {
            String title = ai.generateTitle(safeText, correlationId);
            if (title == null) return;
            db.update("UPDATE workspace_conversations SET title=left(?,100), title_source='ai' WHERE id=? AND title_source IN ('default','auto')",
                    title, conversationId);
        } catch (RuntimeException e) {
            // LLM indisponible, service IA en echec : le titre deterministe reste (aucune nouvelle tentative en boucle).
            log.info("Titre IA indisponible correlationId={} erreur={}", correlationId, e.getClass().getSimpleName());
        }
    }

    @PreDestroy
    void stop() {
        executor.shutdownNow();
    }
}
