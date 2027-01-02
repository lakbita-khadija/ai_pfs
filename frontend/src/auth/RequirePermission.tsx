import { ShieldOff } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { EmptyState } from "../components/ds";
import { canAny, type Permission } from "../permissions";
import { landingPath } from "../components/layout/navigation";
import { useAuth } from "./AuthContext";

/**
 * Confort d'affichage : une page non autorisée pour le rôle n'est pas rendue (et n'appelle donc aucune API).
 * Ce n'est pas une barrière de sécurité : chaque endpoint du backend vérifie lui-même le rôle.
 */
export function RequirePermission({ permission, children }: { permission: Permission | Permission[]; children: ReactNode }) {
  const { user } = useAuth();
  if (canAny(user, [permission].flat())) return <>{children}</>;
  return (
    <div className="ds-page">
      <div className="ds-card">
        <EmptyState icon={ShieldOff} title="Accès non autorisé pour votre rôle" action={<Link className="ds-btn" to={landingPath(user)}>Retour à l'accueil</Link>}>
          Cette page n'est pas disponible pour votre profil. Contactez un administrateur si vous pensez qu'il s'agit d'une erreur.
        </EmptyState>
      </div>
    </div>
  );
}

export function NotFound() {
  return (
    <div className="ds-page">
      <div className="ds-card">
        <EmptyState title="Page introuvable" action={<Link className="ds-btn" to="/">Retour à la vue d'ensemble</Link>}>
          L'adresse demandée n'existe pas ou n'est plus disponible.
        </EmptyState>
      </div>
    </div>
  );
}
