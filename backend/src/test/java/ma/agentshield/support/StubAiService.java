package ma.agentshield.support;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Faux service IA pour les tests des endpoints relais (policy, metrics, health). Reponse par chemin, modifiable entre
 * deux appels ; {@link #cut()} simule un service coupe (connexion fermee sans reponse).
 */
public final class StubAiService {

    private final HttpServer server;
    private final Map<String, String[]> replies = new ConcurrentHashMap<>(); // chemin -> {statut, json}
    private final Map<String, java.util.function.Function<String, String[]>> handlers = new ConcurrentHashMap<>();
    private final Map<String, java.util.List<String>> bodies = new ConcurrentHashMap<>(); // chemin -> corps recus
    private volatile boolean cut;

    public StubAiService() {
        try {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        server.createContext("/", exchange -> {
            String received = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String path = exchange.getRequestURI().getPath();
            bodies.computeIfAbsent(path, k -> new java.util.concurrent.CopyOnWriteArrayList<>()).add(received);
            if (cut) {
                exchange.close();
                return;
            }
            var handler = handlers.get(path);
            String[] reply = handler != null ? handler.apply(received) : replies.get(path);
            int status = reply == null ? 404 : Integer.parseInt(reply[0]);
            byte[] bytes = (reply == null ? "{\"detail\":\"absent\"}" : reply[1]).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
    }

    public String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public void respond(String path, int status, String json) {
        replies.put(path, new String[] {String.valueOf(status), json});
        cut = false;
    }

    /** Reponse calculee a partir du corps recu : {statut, json}. */
    public void respondWith(String path, java.util.function.Function<String, String[]> handler) {
        handlers.put(path, handler);
        cut = false;
    }

    /** Corps recus sur un chemin, dans l'ordre. */
    public java.util.List<String> received(String path) {
        return bodies.getOrDefault(path, java.util.List.of());
    }

    /** Le service ne repond plus du tout. */
    public void cut() {
        cut = true;
    }

    public void stop() {
        server.stop(0);
    }
}
