package ma.agentshield.workspace;

import java.io.IOException;
import java.security.Principal;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.integration.AiServiceException;
import ma.agentshield.integration.CorrelationIds;
import ma.agentshield.integration.DocumentExtraction;
import ma.agentshield.integration.DocumentRejectedException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

/**
 * Import de documents dans une conversation du Workspace (bouton trombone du chat).
 *
 * <p>Controles : proprietaire de la conversation, extension autorisee, taille (5 Mo) et nombre (3 par conversation), type reel
 * et extraction par le service IA (signature, structure Office, macros refusees, PDF chiffre refuse). Seul le texte extrait est
 * conserve, en memoire et pour une duree limitee ({@link WorkspaceDocumentStore}). Il n'atteint le modele qu'apres le Guard B,
 * et chaque reponse passe par le Guard D. Le navigateur ne recoit jamais le texte extrait.
 */
@RestController
@RequestMapping("/api/workspace/conversations/{conversationId}/documents")
public class WorkspaceDocumentController {

    static final long MAX_BYTES = 5L * 1024 * 1024;
    static final Set<String> EXTENSIONS = Set.of(".pdf", ".docx", ".xlsx", ".txt", ".md", ".csv");
    private static final Logger log = LoggerFactory.getLogger(WorkspaceDocumentController.class);

    private final JdbcTemplate db;
    private final AiServiceClient ai;
    private final WorkspaceDocumentStore store;

    public WorkspaceDocumentController(JdbcTemplate db, AiServiceClient ai, WorkspaceDocumentStore store) {
        this.db = db;
        this.ai = ai;
        this.store = store;
    }

    private UUID owner(Principal p) {
        return db.queryForObject("SELECT id FROM users WHERE username=? AND enabled", UUID.class, p.getName());
    }

    private UUID ownedConversation(UUID conversation, Principal p) {
        UUID user = owner(p);
        if (!Boolean.TRUE.equals(db.queryForObject(
                "SELECT EXISTS(SELECT 1 FROM workspace_conversations WHERE id=? AND owner_id=? AND NOT archived)", Boolean.class,
                conversation, user))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return user;
    }

    /** Nom affichable : sans chemin ni caractere de controle, borne a 120 caracteres. */
    static String safeName(String original) {
        String name = original == null ? "" : original.replace('\\', '/');
        name = name.substring(name.lastIndexOf('/') + 1).replaceAll("[\\p{Cntrl}\\u202A-\\u202E\\u2066-\\u2069]", "").strip();
        if (name.length() > 120) {
            int dot = name.lastIndexOf('.');
            String ext = dot > 0 && name.length() - dot <= 6 ? name.substring(dot) : "";
            name = name.substring(0, 120 - ext.length()) + ext;
        }
        return name;
    }

    static String extension(String name) {
        int dot = name.lastIndexOf('.');
        return dot < 0 ? "" : name.substring(dot).toLowerCase(Locale.ROOT);
    }

    @GetMapping
    public List<Map<String, Object>> list(@PathVariable UUID conversationId, Principal p) {
        UUID user = ownedConversation(conversationId, p);
        return store.list(user, conversationId).stream().map(WorkspaceDocumentStore.Document::view).toList();
    }

    @PostMapping(consumes = "multipart/form-data")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, Object> upload(@PathVariable UUID conversationId, @RequestParam("file") MultipartFile file, Principal p) {
        UUID user = ownedConversation(conversationId, p);
        String name = safeName(file.getOriginalFilename());
        if (name.isBlank() || !EXTENSIONS.contains(extension(name))) {
            throw new ResponseStatusException(HttpStatus.UNSUPPORTED_MEDIA_TYPE,
                    "Format non pris en charge. Formats acceptes : PDF, DOCX, XLSX, TXT, MD et CSV.");
        }
        if (file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Le fichier est vide.");
        }
        if (file.getSize() > MAX_BYTES) {
            throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE, "Le fichier depasse la taille maximale de 5 Mo.");
        }
        if (store.list(user, conversationId).size() >= WorkspaceDocumentStore.MAX_PER_CONVERSATION) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Trois documents au plus par conversation. Retirez-en un avant d'en importer un autre.");
        }
        byte[] content;
        try {
            content = file.getBytes();
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Le fichier n'a pas pu etre lu.");
        }
        String mime = file.getContentType() == null ? "" : file.getContentType();
        String correlation = CorrelationIds.newId();
        DocumentExtraction extracted;
        try {
            extracted = ai.extractDocument(name, mime.length() > 200 ? "" : mime, content, correlation);
        } catch (DocumentRejectedException e) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, e.getMessage());
        } catch (AiServiceException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Le document n'a pas pu etre analyse pour le moment. Reessayez dans quelques instants.");
        }
        if (extracted.text() == null || extracted.text().isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Aucun texte exploitable n'a ete trouve dans le document.");
        }
        try {
            var doc = store.add(user, conversationId, name, mime.isBlank() ? "application/octet-stream" : mime, file.getSize(),
                    extracted.characters(), extracted.truncated(), extracted.sensitive(), extracted.text());
            log.info("Document importe conversation={} taille={} caracteres={} correlationId={}", conversationId, file.getSize(),
                    extracted.characters(), correlation);
            return doc.view();
        } catch (WorkspaceDocumentStore.LimitExceeded e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, e.getMessage());
        }
    }

    @DeleteMapping("/{documentId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void remove(@PathVariable UUID conversationId, @PathVariable UUID documentId, Principal p) {
        UUID user = ownedConversation(conversationId, p);
        if (!store.remove(user, conversationId, documentId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }
}
