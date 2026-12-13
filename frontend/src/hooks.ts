import { useCallback, useEffect, useState } from "react";

export type AsyncState<T> = { status: "loading" } | { status: "error"; error: unknown } | { status: "ready"; data: T };

/**
 * Charge une ressource, annule la requête au démontage et à chaque changement de dépendance, expose `reload`.
 * L'état « chargement » est dérivé (le résultat mémorisé ne vaut que pour la clé courante) : aucun setState synchrone.
 * Les dépendances doivent être sérialisables en JSON.
 */
export function useAsync<T>(load: (signal: AbortSignal) => Promise<T>, deps: readonly unknown[] = []): { state: AsyncState<T>; reload: () => void } {
  const [tick, setTick] = useState(0);
  const key = JSON.stringify([tick, ...deps]);
  const [result, setResult] = useState<{ key: string; value: AsyncState<T> } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal).then(
      (data) => !controller.signal.aborted && setResult({ key, value: { status: "ready", data } }),
      (error: unknown) => !controller.signal.aborted && setResult({ key, value: { status: "error", error } }),
    );
    return () => controller.abort();
    // `load` change à chaque rendu : seule la clé (tick + dépendances) déclenche un rechargement.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  const state: AsyncState<T> = result && result.key === key ? result.value : { status: "loading" };
  return { state, reload };
}

export type PollStatus = "connecting" | "live" | "paused" | "error";

/**
 * Actualisation périodique contrôlée (polling, PAS du streaming) : une requête à la fois, intervalle fixe, pause possible,
 * arrêt quand l'onglet est masqué. Les dernières données valides restent affichées pendant un rechargement ou une erreur.
 */
export function usePolling<T>(load: (signal: AbortSignal) => Promise<T>, deps: readonly unknown[], { intervalMs, paused }: { intervalMs: number; paused: boolean }) {
  const key = JSON.stringify(deps);
  const [state, setState] = useState<{ key: string; data: T | null; error: unknown; lastUpdate: number | null; failures: number }>(
    { key, data: null, error: null, lastUpdate: null, failures: 0 });
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    let failures = 0;
    const run = () => {
      if (document.visibilityState === "hidden") {
        timer = window.setTimeout(run, intervalMs);
        return;
      }
      load(controller.signal).then(
        (data) => {
          if (controller.signal.aborted) return;
          failures = 0;
          setState({ key, data, error: null, lastUpdate: Date.now(), failures: 0 });
          if (!paused) timer = window.setTimeout(run, intervalMs);
        },
        (error: unknown) => {
          if (controller.signal.aborted) return;
          failures += 1;
          setState((s) => ({ ...s, key, error, failures: s.failures + 1, data: s.key === key ? s.data : null }));
          // Recul progressif après des échecs successifs (au plus 60 s) : pas de rafale de requêtes vers un serveur en panne.
          if (!paused) timer = window.setTimeout(run, Math.min(60000, intervalMs * 2 ** Math.min(4, failures)));
        },
      );
    };
    run();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, paused, intervalMs, tick]);

  const current = state.key === key ? state : { ...state, data: null, error: null };
  const status: PollStatus = current.error ? "error" : current.data === null ? "connecting" : paused ? "paused" : "live";
  return { data: current.data, error: current.error, lastUpdate: current.lastUpdate, status, refresh: useCallback(() => setTick((t) => t + 1), []) };
}
