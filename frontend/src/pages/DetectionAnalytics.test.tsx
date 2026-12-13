import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { summary } from "../test/fixtures";
import { renderApp, type Routes } from "../test/utils";
import type { AnalyticsMetrics, MeasuredResult } from "../types";
import { checkConsistency, indicatorsOf } from "./DetectionAnalytics";

const res = (name: string, over: Partial<MeasuredResult> = {}): MeasuredResult & { file: string } => ({
  name, kind: "detection", split: "validation", status: "preliminary", generatedAt: "2026-11-28T12:52:19Z", commit: "abcdef0123456789", dirty: false, seed: 42,
  config: { classifier: "tfidf-logreg" }, file: `${name}_validation.json`,
  metrics: { n: 30, precision: 0.9375, recall: 1, f1: 0.9677, fpr: 0.0667, confusion: { tp: 15, fp: 1, tn: 14, fn: 0 }, latencyMs: { n: 30, mean: 1, p50: 1.5, p95: 3.25, max: 4 } },
  ...over,
});
const metrics = (over: Partial<AnalyticsMetrics> = {}): AnalyticsMetrics => ({
  status: "ok", results: [res("guard_a"), res("guard_b"), res("guard_d")],
  reports: {
    phishing: { file: "phishing/sel.json", generatedAt: "2026-12-05T13:37:27Z", runs: 6, best: "tfidf-logreg", nTrain: 17064, nReport: 1610,
      rows: { "tfidf-logreg": { n: 1610, tp: 680, fp: 5, tn: 887, fn: 38, precision: 0.9927, recall: 0.9471, f1: 0.9694, fpr: 0.0056 } }, history: [] },
  },
  rejected: [], ...over,
});
const routes = (m = metrics(), extra: Routes = {}): Routes => ({ "GET /api/analytics/metrics": { body: m }, "GET /api/dashboard/summary": { body: summary() }, ...extra });

describe("Detection Analytics", () => {
  it("sépare clairement statistiques opérationnelles et résultats expérimentaux", async () => {
    renderApp("/analytics", routes());
    expect(await screen.findByRole("heading", { name: "Statistiques opérationnelles (trafic réel)" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Résultats expérimentaux (jeux de données)" })).toBeInTheDocument();
    expect(screen.getByText(/ne mesurent ni précision, ni rappel, ni F1/)).toBeInTheDocument();
  });

  it("la section opérationnelle n'affiche aucun score de précision calculé sur le trafic", async () => {
    renderApp("/analytics", routes());
    const op = (await screen.findByRole("heading", { name: "Statistiques opérationnelles (trafic réel)" })).closest("section") as HTMLElement;
    await within(op).findByText("Verdicts par Guard");
    expect(within(op).queryByText(/^(Précision|Rappel|F1)$/)).not.toBeInTheDocument();
  });

  it("résultats du Guard A lus dans l'artefact, avec provenance et contrôle de cohérence", async () => {
    renderApp("/analytics", routes());
    const block = await screen.findByRole("region", { name: "Validation du Guard A" });
    expect(within(block).getByText("0,938")).toBeInTheDocument();
    expect(within(block).getByText("Cohérent avec la matrice")).toBeInTheDocument();
    expect(within(block).getByText("guard_a_validation.json")).toBeInTheDocument();
    expect(within(block).getByText(/abcdef01/)).toBeInTheDocument();
    expect(within(block).getByText("30 exemples")).toBeInTheDocument();
  });

  it("une incohérence entre les scores et la matrice publiée est signalée", async () => {
    renderApp("/analytics", routes(metrics({ results: [res("guard_a", { metrics: { ...res("guard_a").metrics, precision: 0.5 } })] })));
    const block = await screen.findByRole("region", { name: "Validation du Guard A" });
    expect(within(block).getByText("Incohérence détectée")).toBeInTheDocument();
  });

  it("Guard C : aucun score affiché faute de campagne mesurée", async () => {
    const user = userEvent.setup();
    renderApp("/analytics", routes());
    await user.click(await screen.findByRole("tab", { name: "Guard C · Outils" }));
    expect(screen.getByText("Aucun résultat mesuré pour le Guard C")).toBeInTheDocument();
  });

  it("phishing : métriques du modèle retenu et taille du corpus", async () => {
    const user = userEvent.setup();
    renderApp("/analytics", routes());
    await user.click(await screen.findByRole("tab", { name: "Phishing" }));
    const block = screen.getByRole("region", { name: "Détecteur de phishing" });
    expect(within(block).getByText("0,969")).toBeInTheDocument();
    expect(within(block).getByText(/1 610 emails/)).toBeInTheDocument();
  });

  it("aucun résultat publié : état vide, aucun chiffre inventé", async () => {
    renderApp("/analytics", routes({ status: "not_available", message: "Aucun résultat.", results: [] }));
    expect(await screen.findByText("Aucun résultat.")).toBeInTheDocument();
    expect(screen.getByText("Validation du Guard A : aucun résultat publié")).toBeInTheDocument();
  });

  it("fichiers invalides listés plutôt qu'ignorés silencieusement", async () => {
    renderApp("/analytics", routes(metrics({ rejected: [{ file: "broken.json", reason: "schema" }] })));
    expect(await screen.findByText(/broken.json/)).toBeInTheDocument();
  });

  it("indicatorsOf et checkConsistency lisent les valeurs sans les inventer", () => {
    expect(indicatorsOf(res("guard_a")).precision).toBe(0.9375);
    expect(checkConsistency({ tp: 15, fp: 1, tn: 14, fn: 0 }, { precision: 0.9375, recall: 1, fpr: 0.0667 })).toBe(true);
    expect(checkConsistency(undefined, { precision: 1 })).toBeNull();
  });
});
