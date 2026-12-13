import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { TableWrap } from "../components/ds";
import { render } from "@testing-library/react";
import { renderApp } from "./utils";

describe("Accessibilité et responsive (AS-S4-026)", () => {
  it("TableWrap expose une région nommée, focusable au clavier, qui contient la table", () => {
    render(
      <TableWrap label="Exemple">
        <table>
          <tbody>
            <tr>
              <td>x</td>
            </tr>
          </tbody>
        </table>
      </TableWrap>,
    );
    const region = screen.getByRole("region", { name: "Exemple" });
    expect(region).toHaveAttribute("tabindex", "0");
    expect(within(region).getByRole("table")).toBeInTheDocument();
  });

  it("le lien d'évitement et le contenu principal sont présents sur les pages authentifiées", async () => {
    renderApp("/overview", {});
    expect(await screen.findByRole("link", { name: /aller au contenu/i })).toHaveAttribute("href", "#main");
    expect(document.querySelector("main#main")).toHaveAttribute("tabindex", "-1");
    expect(screen.getByRole("navigation", { name: /navigation principale/i })).toBeInTheDocument();
  });
});
