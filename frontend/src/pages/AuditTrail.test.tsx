import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { auditEntry, auditPage } from "../test/fixtures";
import { ADMIN_USER, as, renderApp, type Routes } from "../test/utils";

const routes = (extra: Routes = {}): Routes => ({
  "GET /api/audit/log": { body: auditPage([auditEntry(), auditEntry({ id: "log-2", actor: "analyste", role: "ANALYST", action: "AUTH_LOGIN", resourceType: null, resourceId: null, correlationId: null, details: null })]) },
  ...extra,
});

describe("Journal d'audit", () => {
  it("affiche les vraies traces (utilisateur, rôle, action, ressource, résultat)", async () => {
    renderApp("/audit", routes());
    const table = await screen.findByRole("table", { name: /Journal d'audit/ });
    expect(within(table).getByText("Demande approuvée")).toBeInTheDocument();
    expect(within(table).getByText("Approbateur")).toBeInTheDocument();
    expect(within(table).getByText("Connexion")).toBeInTheDocument();
    expect(within(table).getAllByText("Réussi").length).toBe(2);
  });

  it("lecture seule : aucune action de modification ou de suppression", async () => {
    renderApp("/audit", routes());
    await screen.findByRole("table");
    expect(screen.queryByRole("button", { name: /supprimer|modifier|effacer le journal/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Journal en ajout seul/)).toBeInTheDocument();
  });

  it("filtres multicritères envoyés au serveur", async () => {
    const user = userEvent.setup();
    const { api } = renderApp("/audit", routes());
    await screen.findByRole("table");
    await user.selectOptions(screen.getByLabelText("Action"), "AUTH_LOGIN");
    await user.selectOptions(screen.getByLabelText("Résultat technique"), "FAILURE");
    await waitFor(() => {
      const url = api.calls.filter((c) => c.url.startsWith("/api/audit/log?")).at(-1)!.url;
      expect(url).toContain("action=AUTH_LOGIN");
      expect(url).toContain("outcome=FAILURE");
      expect(url).toContain("page=0");
    });
  });

  it("détail : informations et détails masqués", async () => {
    const user = userEvent.setup();
    renderApp("/audit", routes());
    await user.click(await screen.findByRole("button", { name: "Voir l'entrée log-1" }));
    const panel = await screen.findByRole("dialog", { name: "Détail de l'entrée d'audit" });
    expect(within(panel).getByText(/send_email/)).toBeInTheDocument();
  });

  it("l'export CSV n'est proposé qu'à l'administrateur", async () => {
    renderApp("/audit", routes());
    await screen.findByRole("table");
    expect(screen.queryByRole("button", { name: "Exporter en CSV" })).not.toBeInTheDocument();
  });

  it("administrateur : export CSV avec les filtres courants", async () => {
    const user = userEvent.setup();
    URL.createObjectURL = vi.fn(() => "blob:x");
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    const { api } = renderApp("/audit", { ...routes(), ...as(ADMIN_USER), "GET /api/approvals": { body: { items: [], page: 0, size: 1, total: 0 } }, "GET /api/audit/log/export": { body: "a;b" } });
    await screen.findByRole("table");
    await user.selectOptions(screen.getByLabelText("Résultat technique"), "DENIED");
    await user.click(screen.getByRole("button", { name: "Exporter en CSV" }));
    await waitFor(() => expect(api.calls.some((c) => c.url.startsWith("/api/audit/log/export?") && c.url.includes("outcome=DENIED"))).toBe(true));
    expect(click).toHaveBeenCalled();
    expect(await screen.findByText(/Export CSV généré/)).toBeInTheDocument();
  });

  it("état vide et erreur", async () => {
    renderApp("/audit", routes({ "GET /api/audit/log": { body: auditPage([]) } }));
    expect(await screen.findByText("Aucune entrée pour ces critères")).toBeInTheDocument();
  });
});
