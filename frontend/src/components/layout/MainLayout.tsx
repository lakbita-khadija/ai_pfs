import { useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { loadSidebarCollapsed, saveSidebarCollapsed } from "../../preferences";
import { ToastProvider } from "../ds";
import { Header } from "./Header";
import { Sidebar } from "./Sidebar";

export function MainLayout() {
  // Préférence d'affichage uniquement (aucune donnée sensible) : la barre réduite est mémorisée localement.
  const [collapsed, setCollapsed] = useState(loadSidebarCollapsed);
  const [navOpen, setNavOpen] = useState(false);
  const { pathname } = useLocation();
  // Le Workspace occupe toute la hauteur : pas de défilement global, chaque panneau défile séparément.
  const full = pathname.startsWith("/workspace");

  return (
    <ToastProvider>
      <div className={["ds-shell", full && "as-full", navOpen && "nav-open"].filter(Boolean).join(" ")}>
        <a className="skip" href="#main">
          Aller au contenu
        </a>
        <Sidebar collapsed={collapsed} onToggle={() => setCollapsed((c) => { saveSidebarCollapsed(!c); return !c; })} onNavigate={() => setNavOpen(false)} />
        <div className="ds-scrim" onClick={() => setNavOpen(false)} aria-hidden="true" />
        <div className="ds-main-col">
          <Header onOpenNav={() => setNavOpen(true)} />
          <main id="main" tabIndex={-1}>
            <Outlet />
          </main>
        </div>
      </div>
    </ToastProvider>
  );
}
