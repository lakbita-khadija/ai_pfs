package ma.agentshield.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import ma.agentshield.auditlog.AuditLogService;
import org.springframework.boot.actuate.autoconfigure.security.servlet.EndpointRequest;
import org.springframework.boot.actuate.health.HealthEndpoint;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;

/**
 * Regles d'acces (AS-S3-010) : tout /api exige une session, sauf le login et le health ; les roles de chaque endpoint
 * suivent l'extension {@code x-roles} du contrat (@PreAuthorize, plus un garde-fou par URL sur /api/approvals) ;
 * protection CSRF par double soumission (cookie XSRF-TOKEN lisible par le frontend + en-tete X-XSRF-TOKEN).
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http, ObjectMapper mapper,
            SecurityContextRepository securityContextRepository, AuditLogService audit) throws Exception {
        http
                // Le login n'a pas encore de session a proteger ; le jeton est emis des la reponse (CsrfCookieFilter).
                .csrf(csrf -> csrf
                        .csrfTokenRepository(CSRF_REPOSITORY)
                        .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler())
                        .ignoringRequestMatchers("/api/auth/login"))
                .addFilterAfter(new CsrfCookieFilter(CSRF_REPOSITORY), BasicAuthenticationFilter.class)
                .cors(Customizer.withDefaults())
                // L'API ne sert que du JSON/CSV : aucune ressource active ne doit pouvoir etre chargee depuis une reponse.
                .headers(headers -> headers
                        .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'none'; frame-ancestors 'none'"))
                        .referrerPolicy(referrer -> referrer.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                        .addHeaderWriter((request, response) -> response.setHeader("Permissions-Policy",
                                "camera=(), microphone=(), geolocation=()")))
                .securityContext(sc -> sc.securityContextRepository(securityContextRepository))
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.POST, "/api/auth/login").permitAll()
                        .requestMatchers(EndpointRequest.to(HealthEndpoint.class)).permitAll()
                        .requestMatchers("/error").permitAll()
                        // Un APPROVER decide, il n'ecrit pas le contenu (role controle avant la validation du corps).
                        .requestMatchers("/api/approvals/*/revise").hasRole("ADMIN")
                        // Garde-fou en profondeur : la validation humaine n'est jamais ouverte a un ANALYST.
                        .requestMatchers("/api/approvals/**").hasAnyRole("APPROVER", "ADMIN")
                        // Separation des taches : l'approbateur n'utilise pas l'agent (conversations, documents, brouillons).
                        .requestMatchers("/api/workspace/**").hasAnyRole("ANALYST", "ADMIN")
                        // Le role est controle avant la validation du corps (sinon un role interdit obtiendrait un 400).
                        .requestMatchers(HttpMethod.POST, "/api/simulations/run").hasAnyRole("ANALYST", "ADMIN")
                        // Compte Google de l'agent (unique pour l'instance) : connexion et deconnexion reservees a l'ADMIN.
                        .requestMatchers("/api/system/integrations/google/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint((req, res, e) ->
                                writeError(mapper, res, 401, "UNAUTHENTICATED", "Authentification requise."))
                        .accessDeniedHandler((req, res, e) -> {
                            auditDeniedDecision(audit, req, e);
                            writeError(mapper, res, 403, "FORBIDDEN", "Acces refuse.");
                        }));
        return http.build();
    }

    private static final Pattern DECISION_PATH = Pattern.compile("/api/approvals/([0-9a-fA-F-]{36})/(approve|reject|revise)");

    /** Un compte sans droit (ANALYST) ou une requete sans jeton CSRF a vise une decision d'approbation : refus trace. */
    private static void auditDeniedDecision(AuditLogService audit, HttpServletRequest request, AccessDeniedException cause) {
        Matcher path = DECISION_PATH.matcher(request.getRequestURI());
        if (request.getUserPrincipal() != null && path.matches()) {
            audit.record(AuditLogService.Entry.of(request.getUserPrincipal().getName(), "APPROVAL_UNAUTHORIZED", "DENIED")
                    .resource("approval", path.group(1)).details(Map.of("attempt", path.group(2),
                            "reason", cause instanceof CsrfException ? "CSRF" : "ROLE")));
        }
    }

    private static final CookieCsrfTokenRepository CSRF_REPOSITORY = csrfTokenRepository();

    /** Cookie XSRF-TOKEN lisible par le frontend (HttpOnly=false), SameSite=Strict, valable sur tout le site. */
    private static CookieCsrfTokenRepository csrfTokenRepository() {
        CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repository.setCookiePath("/");
        repository.setCookieCustomizer(cookie -> cookie.sameSite("Strict"));
        return repository;
    }

    /**
     * Emet le cookie XSRF-TOKEN des la premiere reponse : si la requete n'en porte pas, un jeton est genere et ecrit
     * directement (SameSite=Strict, lisible par le frontend), sans dependre de l'ecriture paresseuse du jeton differe.
     */
    static final class CsrfCookieFilter extends OncePerRequestFilter {
        private final CookieCsrfTokenRepository repository;

        CsrfCookieFilter(CookieCsrfTokenRepository repository) {
            this.repository = repository;
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            if (repository.loadToken(request) == null) {
                String value = repository.generateToken(request).getToken();
                response.addHeader("Set-Cookie", "XSRF-TOKEN=" + value + "; Path=/; SameSite=Strict"
                        + (request.isSecure() ? "; Secure" : ""));
            }
            chain.doFilter(request, response);
        }
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityContextRepository securityContextRepository() {
        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }

    private static void writeError(ObjectMapper mapper, HttpServletResponse response, int status, String code,
            String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        mapper.writeValue(response.getWriter(), new ApiError(status, code, message));
    }
}
