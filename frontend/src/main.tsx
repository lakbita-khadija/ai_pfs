import "./zod-csp";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import { AuthProvider } from "./auth/AuthContext";
import { applyTheme, loadTheme } from "./preferences";
import "@fontsource-variable/inter";
import "@fontsource-variable/fraunces";
import "./styles.css";
import "./theme.css";
import "./styles/ds.css";
import "./styles/approvals.css";


applyTheme(loadTheme());

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <App />
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>,
);
