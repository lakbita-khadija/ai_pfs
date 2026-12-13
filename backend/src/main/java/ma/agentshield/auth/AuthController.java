package ma.agentshield.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import ma.agentshield.auditlog.AuditLogService;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Authentification par session : le navigateur ne recoit qu'un cookie {@code HttpOnly} + {@code SameSite=Strict},
 * aucun jeton lisible par JavaScript. Un compte inconnu et un mauvais mot de passe produisent EXACTEMENT la meme
 * reponse (voir {@code GlobalExceptionHandler}).
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final SecurityContextRepository securityContextRepository;
    private final UserAccountRepository users;
    private final SecurityContextLogoutHandler logoutHandler = new SecurityContextLogoutHandler();
    private final AuditLogService audit;

    public AuthController(AuthenticationManager authenticationManager,
            SecurityContextRepository securityContextRepository, UserAccountRepository users, AuditLogService audit) {
        this.authenticationManager = authenticationManager;
        this.securityContextRepository = securityContextRepository;
        this.users = users;
        this.audit = audit;
    }

    @PostMapping("/login")
    public SessionUser login(@Valid @RequestBody LoginRequest body, HttpServletRequest request,
            HttpServletResponse response) {
        Authentication authentication;
        try {
            authentication = authenticationManager.authenticate(
                    UsernamePasswordAuthenticationToken.unauthenticated(body.username(), body.password()));
        } catch (AuthenticationException e) {
            // Echec : le compte vise n'est journalise que s'il existe (jamais la saisie brute, qui peut etre un mot de passe).
            audit.record(AuditLogService.Entry.of(body.username(), "AUTH_LOGIN", "FAILURE").resource("session", null));
            throw e;
        }

        // Nouvelle session apres authentification : empeche la fixation de session.
        HttpSession previous = request.getSession(false);
        if (previous != null) {
            previous.invalidate();
        }
        request.getSession(true);

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, request, response);
        audit.record(AuditLogService.Entry.of(authentication.getName(), "AUTH_LOGIN", "SUCCESS").resource("session", null));
        return toSessionUser(authentication.getName());
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(Authentication authentication, HttpServletRequest request, HttpServletResponse response) {
        if (authentication != null) {
            audit.record(AuditLogService.Entry.of(authentication.getName(), "AUTH_LOGOUT", "SUCCESS").resource("session", null));
        }
        logoutHandler.logout(request, response, authentication);
    }

    @GetMapping("/me")
    public SessionUser me(Authentication authentication) {
        return toSessionUser(authentication.getName());
    }

    private SessionUser toSessionUser(String username) {
        return users.findByUsername(username)
                .map(u -> new SessionUser(u.getUsername(), u.getRole(), u.getEmail()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
    }
}
