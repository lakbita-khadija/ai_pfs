/**
 * Client HTTP. L'authentification repose sur un cookie de session HttpOnly posé par le backend :
 * l'interface ne lit, ne stocke ni ne transmet aucun jeton (pas de localStorage).
 * La protection CSRF est assurée par un en-tête dérivé du cookie `XSRF-TOKEN` (à confirmer avec É3, AS-S3-008).
 */
export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "";

function csrfHeader(): Record<string, string> {
  const match = /(?:^|;\s*)XSRF-TOKEN=([^;]+)/.exec(document.cookie);
  return match ? { "X-XSRF-TOKEN": decodeURIComponent(match[1]) } : {};
}

export async function request<T>(path: string, init: RequestInit & { json?: unknown } = {}, signal?: AbortSignal): Promise<T> {
  const { json, headers, ...rest } = init;
  const method = (rest.method ?? "GET").toUpperCase();
  const response = await fetch(`${BASE}${path}`, {
    ...rest,
    method,
    signal,
    credentials: "include",
    headers: {
      Accept: "application/json",
      ...(json !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(method !== "GET" ? csrfHeader() : {}),
      ...headers,
    },
    body: json !== undefined ? JSON.stringify(json) : rest.body,
  });
  if (!response.ok) throw new ApiError(response.status, `HTTP ${response.status}`);
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

/** Téléchargement d'un fichier (ex. export CSV) : même règles d'authentification et de CSRF que `request`. */
export async function requestBlob(path: string, signal?: AbortSignal): Promise<Blob> {
  const response = await fetch(`${BASE}${path}`, { method: "GET", signal, credentials: "include", headers: { Accept: "text/csv" } });
  if (!response.ok) throw new ApiError(response.status, `HTTP ${response.status}`);
  return response.blob();
}

/**
 * Envoi d'un fichier (multipart/form-data) : mêmes règles d'authentification et de CSRF que `request`. En cas de refus, le
 * message lisible renvoyé par le backend (format ApiError) est conservé pour être affiché tel quel à l'utilisateur.
 */
export async function upload<T>(path: string, form: FormData, signal?: AbortSignal): Promise<T> {
  const response = await fetch(`${BASE}${path}`, {
    method: "POST", signal, credentials: "include", body: form, headers: { Accept: "application/json", ...csrfHeader() },
  });
  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    try {
      const body = (await response.json()) as { message?: unknown };
      if (typeof body.message === "string" && body.message.trim()) message = body.message;
    } catch {
      /* corps non JSON : message générique */
    }
    throw new ApiError(response.status, message);
  }
  return (await response.json()) as T;
}
