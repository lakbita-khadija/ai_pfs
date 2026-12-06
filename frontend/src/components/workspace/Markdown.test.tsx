import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Markdown } from "./Markdown";

describe("Markdown sûr", () => {
  it("rend listes, gras, code en ligne et tableaux", () => {
    const { container } = render(<Markdown text={"1. **Réunion** — jeudi\n2. Facture `T3`\n\n| a | b |\n|---|---|\n| 1 | 2 |"} />);
    expect(container.querySelectorAll("ol li")).toHaveLength(2);
    expect(container.querySelector("strong")?.textContent).toBe("Réunion");
    expect(container.querySelector("code")?.textContent).toBe("T3");
    expect(container.querySelectorAll("table tbody td")).toHaveLength(2);
  });

  it("n'interprète jamais le HTML brut", () => {
    const { container } = render(<Markdown text={'<img src=x onerror="alert(1)"> <script>alert(1)</script>'} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(container.textContent).toContain("<script>alert(1)</script>");
  });

  it("ne rend cliquables que les liens http(s)", () => {
    const { container } = render(<Markdown text={"[ok](https://example.com) [mal](javascript:alert(1)) [data](data:text/html,x)"} />);
    const links = container.querySelectorAll("a");
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute("href", "https://example.com");
    expect(links[0]).toHaveAttribute("rel", expect.stringContaining("noopener"));
    expect(container.textContent).toContain("[mal](javascript:alert(1))");
  });

  it("garde le contenu d'un bloc de code littéral et gère un bloc non fermé", () => {
    render(<Markdown text={"```js\nconst a = **x**;\n<b>no</b>"} />);
    expect(screen.getByText(/const a = \*\*x\*\*;/)).toBeInTheDocument();
  });

  // Non-régression : la numérotation « 1. 1. 1. » observée dans le Workspace.
  const numbers = (ol: Element) => {
    const start = Number(ol.getAttribute("start") ?? "1");
    return [...ol.children].map((_, j) => start + j);
  };

  it("garde une seule liste numérotée quand les éléments ont des lignes de continuation indentées", () => {
    const text = "Voici les e-mails :\n\n1. **Facture T3**\n   De : compta@exemple.test\n2. **Réunion**\n   Jeudi 10 h\n3. **Newsletter**\n   À lire";
    const { container } = render(<Markdown text={text} />);
    const lists = container.querySelectorAll("ol");
    expect(lists).toHaveLength(1);
    expect(numbers(lists[0])).toEqual([1, 2, 3]);
    expect(lists[0].children[0].textContent).toContain("compta@exemple.test");
  });

  it("garde une seule liste quand les éléments sont séparés par des lignes vides", () => {
    const { container } = render(<Markdown text={"1. Premier\n\n2. Deuxième\n\n3. Troisième"} />);
    expect(container.querySelectorAll("ol")).toHaveLength(1);
    expect(container.querySelectorAll("ol > li")).toHaveLength(3);
  });

  it("numérote correctement une liste écrite « 1. 1. 1. » et une liste « 1) »", () => {
    const { container } = render(<Markdown text={"1. a\n1. b\n1. c\n\nTexte\n\n1) x\n2) y"} />);
    const lists = container.querySelectorAll("ol");
    expect(lists).toHaveLength(2);
    expect(numbers(lists[0])).toEqual([1, 2, 3]);
    expect(numbers(lists[1])).toEqual([1, 2]);
  });

  it("reprend la numérotation d'une liste interrompue par un paragraphe (attribut start)", () => {
    const { container } = render(<Markdown text={"1. un\n2. deux\n\nUne remarque.\n\n3. trois\n4. quatre"} />);
    const lists = container.querySelectorAll("ol");
    expect(lists).toHaveLength(2);
    expect(lists[1]).toHaveAttribute("start", "3");
    expect(numbers(lists[1])).toEqual([3, 4]);
  });

  it("respecte deux listes réellement indépendantes", () => {
    const { container } = render(<Markdown text={"## Courriels\n1. a\n2. b\n\n## Fichiers\n1. c\n2. d"} />);
    const lists = container.querySelectorAll("ol");
    expect(lists).toHaveLength(2);
    expect(numbers(lists[0])).toEqual([1, 2]);
    expect(numbers(lists[1])).toEqual([1, 2]);
    expect(container.querySelectorAll(".md-heading")).toHaveLength(2);
  });

  it("gère les listes imbriquées et les puces", () => {
    const { container } = render(<Markdown text={"1. Gmail\n   - lire\n   - envoyer\n2. Drive\n   * lister\n\n- puce A\n- puce B"} />);
    const top = container.querySelector(".md > ol")!;
    expect(top.children).toHaveLength(2);
    expect(top.querySelectorAll(":scope > li > ul")).toHaveLength(2);
    expect(top.querySelectorAll("ul li")).toHaveLength(3);
    expect(container.querySelectorAll(".md > ul > li")).toHaveLength(2);
  });

  it("rend un bloc de code dans un élément de liste sans interpréter son contenu", () => {
    const { container } = render(<Markdown text={"1. Étape :\n\n   ```\n   <script>x</script>\n   ```\n2. Fin"} />);
    expect(container.querySelectorAll("ol")).toHaveLength(1);
    expect(container.querySelector("ol pre code")?.textContent).toBe("<script>x</script>");
    expect(container.querySelector("script")).toBeNull();
  });

  it("préserve l'Unicode, l'italique et les liens sûrs dans une liste", () => {
    const { container } = render(<Markdown text={"- *café* — 東京 — مرحبا 👋\n- [doc](https://example.com/a) et [x](javascript:alert(1))"} />);
    expect(container.querySelector("em")?.textContent).toBe("café");
    expect(container.textContent).toContain("東京 — مرحبا 👋");
    expect(container.querySelectorAll("a")).toHaveLength(1);
  });

  it("n'interprète pas le HTML dans une liste, un titre ou un tableau", () => {
    const { container } = render(<Markdown text={"# <b>t</b>\n1. <img src=x onerror=alert(1)>\n\n| <i>a</i> |\n|---|\n| <svg onload=alert(1)> |"} />);
    expect(container.querySelector("img, svg, b, i, script")).toBeNull();
    expect(container.textContent).toContain("<img src=x onerror=alert(1)>");
  });

  it("ne confond pas une règle horizontale ou un nombre en milieu de phrase avec une liste", () => {
    const { container } = render(<Markdown text={"Total : 2. Pas une liste\n\n---"} />);
    expect(container.querySelector("ol, ul")).toBeNull();
  });
});

