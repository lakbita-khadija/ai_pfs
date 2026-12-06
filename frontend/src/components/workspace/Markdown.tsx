import { Fragment, type ReactNode } from "react";

/**
 * Rendu Markdown sûr : le texte est converti en éléments React (jamais en HTML brut : aucune injection
 * de HTML dans le DOM), les balises HTML saisies par un modèle ou un contenu externe restent du texte,
 * et seuls les liens http(s) sont cliquables.
 *
 * Prise en charge : titres, paragraphes, listes à puces et numérotées (« 1. » et « 1) »), listes imbriquées,
 * listes « aérées » (éléments séparés par une ligne vide), lignes de continuation indentées, numéro de départ
 * (« 3. » → <ol start=3>), tableaux, citations, blocs de code, gras, italique, code en ligne, liens.
 *
 * Défaut corrigé : l'ancien analyseur arrêtait la liste à la première ligne vide ou indentée ; chaque élément
 * devenait alors une liste <ol> distincte qui recommençait à « 1. ».
 */
const SAFE_URL = /^https?:\/\/[^\s<>"']+$/i;
const MAX_DEPTH = 8; // garde-fou contre une imbrication pathologique

function inline(text: string, keyPrefix: string): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(__[^_\n]+__)|(\*[^*\n]+\*)|(\[[^\]\n]+\]\([^)\s]+\))/g;
  let last = 0;
  let n = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const token = m[0];
    const key = `${keyPrefix}-${n++}`;
    if (m[1]) out.push(<code key={key}>{token.slice(1, -1)}</code>);
    else if (m[2] || m[3]) out.push(<strong key={key}>{inline(token.slice(2, -2), key)}</strong>);
    else if (m[4]) out.push(<em key={key}>{inline(token.slice(1, -1), key)}</em>);
    else {
      const [, label, url] = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(token) ?? [];
      out.push(SAFE_URL.test(url ?? "") ? <a key={key} href={url} target="_blank" rel="noopener noreferrer nofollow">{label}</a> : token);
    }
    last = m.index + token.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

const splitRow = (line: string) => line.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
const isTableSeparator = (line: string) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(line) && line.includes("-");
const indentOf = (line: string) => line.length - line.trimStart().length;
const blank = (line: string) => !line.trim();
const tableStart = (lines: string[], i: number) => lines[i].includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]);

interface Marker { indent: number; kind: "ul" | "ol"; delim: string; start: number; offset: number; text: string }
/** Marqueur de liste : « - », « * », « + », « 12. » ou « 12) » suivi d'un espace (ou fin de ligne). */
function marker(line: string): Marker | null {
  if (/^ *([-*_])( *\1){2,} *$/.test(line)) return null; // règle horizontale « --- », « *** »
  const m = /^( *)([-*+]|(\d{1,9})([.)]))( +|$)(.*)$/.exec(line);
  if (!m) return null;
  const ordered = m[3] !== undefined;
  return {
    indent: m[1].length,
    kind: ordered ? "ol" : "ul",
    delim: ordered ? m[4] : m[2],
    start: ordered ? Number(m[3]) : 1,
    offset: m[1].length + m[2].length + Math.min(m[5].length || 1, 4),
    text: m[6],
  };
}
/** « 1. » et « 1) » forment deux listes distinctes (règle CommonMark) ; toutes les puces vont ensemble. */
const sameList = (a: Marker, b: Marker) => a.kind === b.kind && (a.kind === "ul" || a.delim === b.delim);
const startsBlock = (line: string) => /^ {0,3}(```|#{1,6}\s|>)/.test(line) || marker(line) !== null;
/** Retire au plus `n` espaces en tête : le contenu d'un élément est réanalysé comme un document. */
const dedent = (line: string, n: number) => line.slice(Math.min(indentOf(line), n));

function blocks(lines: string[], prefix: string, depth: number): ReactNode[] {
  const out: ReactNode[] = [];
  let i = 0;
  let k = 0;
  while (i < lines.length) {
    const line = lines[i];
    const key = `${prefix}b${k++}`;
    if (blank(line)) { i++; continue; }

    const fence = /^ {0,3}```\s*([\w+-]*)\s*$/.exec(line);
    if (fence) {
      const code: string[] = [];
      i++;
      while (i < lines.length && !/^ {0,3}```\s*$/.test(lines[i])) code.push(lines[i++]);
      i++; // ferme le bloc (ou fin de texte)
      out.push(<pre key={key} className="md-code" data-lang={fence[1] || undefined}><code>{code.join("\n")}</code></pre>);
      continue;
    }
    const heading = /^ {0,3}(#{1,6})\s+(.+?)(\s+#+)?\s*$/.exec(line);
    if (heading) {
      const level = Math.min(heading[1].length, 4);
      out.push(<p key={key} className="md-heading" role="heading" aria-level={level + 2} data-level={level}>{inline(heading[2], key)}</p>);
      i++;
      continue;
    }
    if (tableStart(lines, i)) {
      const head = splitRow(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim()) rows.push(splitRow(lines[i++]));
      out.push(
        <div key={key} className="md-table-wrap">
          <table>
            <thead><tr>{head.map((c, j) => <th key={j}>{inline(c, `${key}h${j}`)}</th>)}</tr></thead>
            <tbody>{rows.map((r, ri) => <tr key={ri}>{head.map((_, j) => <td key={j}>{inline(r[j] ?? "", `${key}r${ri}c${j}`)}</td>)}</tr>)}</tbody>
          </table>
        </div>,
      );
      continue;
    }
    const first = marker(line);
    if (first && depth < MAX_DEPTH) {
      const items: string[][] = [];
      let loose = false;
      while (i < lines.length) {
        const m = marker(lines[i]);
        if (!m || m.indent !== first.indent || !sameList(first, m)) break;
        const body = [m.text];
        i++;
        let gap = false;
        // Lignes de l'élément : indentées au-delà du marqueur, ou continuation « paresseuse » de son paragraphe.
        while (i < lines.length) {
          const l = lines[i];
          if (blank(l)) {
            let j = i;
            while (j < lines.length && blank(lines[j])) j++;
            if (j < lines.length && indentOf(lines[j]) > first.indent && !(marker(lines[j]) && indentOf(lines[j]) <= first.indent)) {
              for (; i < j; i++) body.push("");
              gap = true;
              continue;
            }
            break;
          }
          if (indentOf(l) > first.indent) { body.push(dedent(l, m.offset)); i++; continue; }
          if (!gap && !startsBlock(l) && !tableStart(lines, i)) { body.push(l.trim()); i++; continue; }
          break;
        }
        if (gap) loose = true;
        items.push(body);
        // Une ligne vide entre deux éléments de la même liste ne la coupe pas (liste « aérée »).
        let j = i;
        while (j < lines.length && blank(lines[j])) j++;
        const next = j < lines.length ? marker(lines[j]) : null;
        if (j > i && next && next.indent === first.indent && sameList(first, next)) { loose = true; i = j; }
      }
      const Tag = first.kind;
      const start = first.kind === "ol" && first.start !== 1 ? first.start : undefined;
      out.push(
        <Tag key={key} start={start}>
          {items.map((body, j) => {
            const itemKey = `${key}i${j}`;
            // Élément d'une liste compacte sans sous-bloc : texte en ligne, sans <p> superflu.
            const simple = !loose && !body.slice(1).some((l) => blank(l) || startsBlock(l));
            return <li key={j}>{simple ? inlineLines(body, itemKey) : blocks(body, itemKey, depth + 1)}</li>;
          })}
        </Tag>,
      );
      continue;
    }
    if (/^ {0,3}>/.test(line)) {
      const quote: string[] = [];
      while (i < lines.length && /^ {0,3}>/.test(lines[i])) quote.push(lines[i++].replace(/^ {0,3}> ?/, ""));
      out.push(<blockquote key={key}>{depth < MAX_DEPTH ? blocks(quote, key, depth + 1) : inline(quote.join(" "), key)}</blockquote>);
      continue;
    }
    const para: string[] = [line];
    i++;
    while (i < lines.length && !blank(lines[i]) && !startsBlock(lines[i]) && !tableStart(lines, i)) para.push(lines[i++]);
    out.push(<p key={key}>{inlineLines(para, key)}</p>);
  }
  return out;
}

function inlineLines(lines: string[], key: string): ReactNode[] {
  return lines.map((t, j) => <Fragment key={j}>{j > 0 && <br />}{inline(t.trim(), `${key}p${j}`)}</Fragment>);
}

export function Markdown({ text }: { text: string }) {
  const lines = text.replace(/\r\n?/g, "\n").replace(/^\t+/gm, (t) => "    ".repeat(t.length)).split("\n");
  return <div className="md">{blocks(lines, "", 0)}</div>;
}
