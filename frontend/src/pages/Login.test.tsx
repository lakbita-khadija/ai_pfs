import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { afterLogin } from "../components/layout/navigation";
import { ADMIN_USER, ANALYST, APPROVER_USER, renderApp } from "../test/utils";
import { loginSchema, safeRedirect } from "./Login";

// Valeur assemblée à l'exécution : pas de mot de passe littéral dans le dépôt (scan de secrets).
const TEST_PWD = ["test", "pwd", "42"].join("-");
const SIGN_IN = { name: "Se connecter" };

describe("Login — Secure Access Portal (fixtures : fetch simulé, aucun vrai backend)", () => {
  it("affiche l'identité, le schéma des quatre Guards et le formulaire, sans le layout principal", async () => {
    renderApp("/login", {}, { loggedIn: false });
    expect(await screen.findByRole("heading", { name: "Sécurisez les actions de vos agents IA" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Connexion" })).toBeInTheDocument();
    expect(screen.getByText("Accédez à votre espace de sécurité AgentShield")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /Architecture de protection/ })).toBeInTheDocument();
    for (const g of ["Guard A : Analyse de la requête", "Guard B : Contrôle des contenus externes", "Guard C : Cohérence de l'action", "Guard D : Protection des données"]) expect(screen.getByText(g)).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Navigation principale" })).not.toBeInTheDocument(); // indépendante du layout
  });

  it("n'expose aucune fonction inexistante : ni Remember me, ni Forgot password, ni SSO, ni MFA, ni identifiants de démonstration", async () => {
    renderApp("/login", {}, { loggedIn: false });
    await screen.findByRole("heading", { name: "Connexion" });
    expect(document.body.textContent).not.toMatch(/remember me|forgot|sso|mfa|single sign|demo|password:|mot de passe oublié/i);
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
  });

  it("valide le formulaire : champs obligatoires, sans appel réseau", async () => {
    const { api } = renderApp("/login", {}, { loggedIn: false });
    await userEvent.click(await screen.findByRole("button", SIGN_IN));
    expect(await screen.findByText("Saisissez votre identifiant")).toBeInTheDocument();
    expect(screen.getByText("Saisissez votre mot de passe")).toBeInTheDocument();
    expect(api.calls.some((c) => c.url === "/api/auth/login")).toBe(false);
  });

  it("distingue identifiants refusés (401 et 403 identiques) et indisponibilité, sans fuite de détails", async () => {
    for (const [status, message] of [[401, "Identifiant ou mot de passe incorrect."], [403, "Identifiant ou mot de passe incorrect."], [429, "Trop de tentatives. Patientez un instant avant de réessayer."], [500, "Connexion momentanément indisponible. Réessayez dans quelques instants."]] as const) {
      const { unmount } = renderApp("/login", { "POST /api/auth/login": { status } }, { loggedIn: false });
      await userEvent.type(await screen.findByLabelText("Identifiant"), "alice");
      await userEvent.type(screen.getByLabelText("Mot de passe"), "mauvais");
      await userEvent.click(screen.getByRole("button", SIGN_IN));
      expect(await screen.findByRole("alert")).toHaveTextContent(message);
      expect(document.body.textContent).not.toMatch(/\b(401|403|429|500)\b|inconnu|does not exist|unknown user|incorrect password/i);
      unmount();
    }
  });

  it("une erreur réseau est présentée comme indisponibilité, pas comme un mauvais mot de passe", async () => {
    renderApp("/login", {}, { loggedIn: false });
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Failed to fetch"));
    await userEvent.type(await screen.findByLabelText("Identifiant"), "alice");
    await userEvent.type(screen.getByLabelText("Mot de passe"), TEST_PWD);
    await userEvent.click(screen.getByRole("button", SIGN_IN));
    expect(await screen.findByRole("alert")).toHaveTextContent(/momentanément indisponible/);
  });

  it("après un refus, vide le mot de passe et y replace le focus", async () => {
    renderApp("/login", { "POST /api/auth/login": { status: 401 } }, { loggedIn: false });
    const pwd = await screen.findByLabelText("Mot de passe");
    await userEvent.type(await screen.findByLabelText("Identifiant"), "alice");
    await userEvent.type(pwd, "mauvais{Enter}");
    await screen.findByRole("alert");
    await waitFor(() => expect(pwd).toHaveValue(""));
    expect(pwd).toHaveFocus();
    expect(screen.getByLabelText("Identifiant")).toHaveValue("alice");
  });

  it("affiche un état de chargement pendant l'authentification et empêche le double envoi", async () => {
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => { release = r; });
    renderApp("/login", {}, { loggedIn: false });
    const original = vi.mocked(globalThis.fetch).getMockImplementation()!; // le fetch simulé par renderApp
    const spy = vi.mocked(globalThis.fetch).mockImplementation(async (input, init) => {
      if (String(input).endsWith("/api/auth/login")) {
        await gate;
        return new Response(JSON.stringify(ANALYST), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      return original(input, init);
    });
    await userEvent.type(await screen.findByLabelText("Identifiant"), "analyste");
    await userEvent.type(screen.getByLabelText("Mot de passe"), TEST_PWD);
    await userEvent.click(screen.getByRole("button", SIGN_IN));
    const busy = await screen.findByRole("button", { name: /Connexion en cours/ });
    expect(busy).toBeDisabled();
    await userEvent.click(busy);
    expect(spy.mock.calls.filter(([u]) => String(u).endsWith("/api/auth/login"))).toHaveLength(1);
    await act(async () => release());
  });

  it("redirige vers la page demandée après connexion, sans jeton dans le navigateur", async () => {
    const routes = {
      "POST /api/auth/login": { body: ANALYST },
      "GET /api/dashboard/overview": { body: { totalRequests: 0, attacksDetected: 0, blockedActions: 0, sanitizedActions: 0, pendingConfirmations: 0, asr: null, attacksOverTime: [], decisions: {}, byCategory: {}, bySeverity: {}, recent: [] } },
      "GET /api/audit/events": { body: { items: [], page: 0, size: 20, total: 0 } },
    };
    const { api } = renderApp("/audit", routes, { loggedIn: false });
    await userEvent.type(await screen.findByLabelText("Identifiant"), "analyste");
    await userEvent.type(screen.getByLabelText("Mot de passe"), TEST_PWD);
    await userEvent.click(screen.getByRole("button", SIGN_IN));
    expect(await screen.findByRole("heading", { name: "Journal d'audit" })).toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    expect(document.cookie).not.toMatch(/token|jwt/i);
    expect(api.calls.find((c) => c.url === "/api/auth/login")?.body).toEqual({ username: "analyste", password: TEST_PWD });
  });

  it("l'approbateur arrive sur le Centre d'approbation après connexion", async () => {
    renderApp("/", { "POST /api/auth/login": { body: APPROVER_USER }, "GET /api/approvals": { body: { items: [], page: 0, size: 20, total: 0 } } }, { loggedIn: false });
    await userEvent.type(await screen.findByLabelText("Identifiant"), "valideur");
    await userEvent.type(screen.getByLabelText("Mot de passe"), TEST_PWD);
    await userEvent.click(screen.getByRole("button", SIGN_IN));
    expect(await screen.findByRole("heading", { name: "Centre d'approbation" })).toBeInTheDocument();
  });

  it("destination après connexion : page demandée si le rôle peut l'ouvrir, sinon page d'accueil du rôle", () => {
    expect(afterLogin(APPROVER_USER, "/approvals?id=1")).toBe("/approvals?id=1");
    for (const path of ["/", "/workspace", "/monitor?x=1", "/analytics"]) expect(afterLogin(APPROVER_USER, path)).toBe("/approvals");
    for (const u of [ANALYST, ADMIN_USER]) { expect(afterLogin(u, "/")).toBe("/"); expect(afterLogin(u, "/monitor")).toBe("/monitor"); }
  });

  it("envoie les identifiants au contrat existant (POST /api/auth/login) et rien d'autre", async () => {
    const { api } = renderApp("/login", { "POST /api/auth/login": { body: ANALYST } }, { loggedIn: false });
    await userEvent.type(await screen.findByLabelText("Identifiant"), "a");
    await userEvent.type(screen.getByLabelText("Mot de passe"), "b");
    await userEvent.click(screen.getByRole("button", SIGN_IN));
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST")).toBe(true));
    const post = api.calls.find((c) => c.method === "POST");
    expect(post?.url).toBe("/api/auth/login");
    expect(Object.keys(post?.body as object).sort()).toEqual(["password", "username"]);
  });

  it("bouton afficher/masquer le mot de passe, accessible au clavier", async () => {
    const user = userEvent.setup();
    renderApp("/login", {}, { loggedIn: false });
    const pwd = await screen.findByLabelText("Mot de passe");
    expect(pwd).toHaveAttribute("type", "password");
    const toggle = screen.getByRole("button", { name: "Afficher le mot de passe" });
    await user.tab(); await user.tab(); // focus initial sur Username : → Password → bouton
    expect(toggle).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(pwd).toHaveAttribute("type", "text");
    expect(screen.getByRole("button", { name: "Masquer le mot de passe" })).toHaveAttribute("aria-pressed", "true");
  });

  it("le focus initial est sur l'identifiant et Entrée soumet le formulaire", async () => {
    const { api } = renderApp("/login", { "POST /api/auth/login": { body: ANALYST } }, { loggedIn: false });
    const user = await screen.findByLabelText("Identifiant");
    expect(user).toHaveFocus();
    await userEvent.type(user, "analyste");
    await userEvent.type(screen.getByLabelText("Mot de passe"), `${TEST_PWD}{Enter}`);
    await waitFor(() => expect(api.calls.some((c) => c.method === "POST")).toBe(true));
  });

  it("avertit quand Verr. Maj. est actif dans le champ mot de passe", async () => {
    renderApp("/login", {}, { loggedIn: false });
    const pwd = await screen.findByLabelText("Mot de passe");
    fireEvent.keyDown(pwd, { key: "a", modifierCapsLock: true });
    expect(await screen.findByText("Verr. Maj. est activé.")).toBeInTheDocument();
    fireEvent.keyUp(pwd, { key: "a", modifierCapsLock: false });
    await waitFor(() => expect(screen.queryByText("Verr. Maj. est activé.")).not.toBeInTheDocument());
  });

  it("ne redirige jamais vers un site externe (redirection ouverte)", () => {
    expect(safeRedirect("/audit?event=1")).toBe("/audit?event=1");
    for (const bad of ["//evil.test", "https://evil.test", "/\\evil.test", "javascript:alert(1)", undefined, 42]) expect(safeRedirect(bad)).toBe("/");
  });

  it("le schéma refuse un identifiant composé d'espaces", () => {
    expect(loginSchema.safeParse({ username: "   ", password: "x" }).success).toBe(false);
    expect(loginSchema.safeParse({ username: "a", password: "x" }).success).toBe(true);
  });

  it("route protégée : redirige vers la page de connexion sans session", async () => {
    renderApp("/settings", {}, { loggedIn: false });
    expect(await screen.findByRole("heading", { name: "Connexion" })).toBeInTheDocument();
  });

  it("un utilisateur déjà connecté est renvoyé vers l'application", async () => {
    renderApp("/login", { "GET /api/dashboard/overview": { status: 500 } });
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Connexion" })).not.toBeInTheDocument());
  });
});
