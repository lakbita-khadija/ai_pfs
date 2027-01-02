import { useState } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { LoginBrandPanel } from "../components/auth/LoginBrandPanel";
import { LoginForm, type LoginFailure } from "../components/auth/LoginForm";
import { loginSchema, safeRedirect, type LoginValues } from "../components/auth/loginSchema";
import { afterLogin } from "../components/layout/navigation";
import { ApiError } from "../services/http";
import "./Login.css";

// Exportés ici pour rester compatibles avec les imports existants (tests, autres modules).
export { loginSchema, safeRedirect };

function classify(error: unknown): LoginFailure {
  if (error instanceof ApiError) {
    if (error.status === 429) return "rate_limited";
    if (error.status === 401 || error.status === 403) return "invalid"; // même message : pas d'énumération de comptes
  }
  return "unavailable"; // réseau, 5xx, réponse illisible
}

/** Secure Access Portal : page indépendante du layout principal. */
export default function Login() {
  const { user, login } = useAuth();
  const location = useLocation();
  const [failure, setFailure] = useState<LoginFailure | null>(null);
  const destination = safeRedirect((location.state as { from?: string } | null)?.from);
  // Connexion réussie ou session déjà ouverte : la page d'arrivée dépend du rôle renvoyé par le serveur.
  if (user) return <Navigate to={afterLogin(user, destination)} replace />;

  async function onSubmit(values: LoginValues) {
    setFailure(null);
    try {
      await login(values.username, values.password); // AuthContext → POST /api/auth/login (cookie de session HttpOnly)
    } catch (error) {
      setFailure(classify(error));
    }
  }

  return (
    <main className="lg">
      <LoginBrandPanel />
      <section className="lg-access" aria-label="Authentification">
        <LoginForm onSubmit={onSubmit} failure={failure} />
      </section>
    </main>
  );
}
