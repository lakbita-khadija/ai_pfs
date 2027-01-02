import { z } from "zod";

export const loginSchema = z.object({
  username: z.string().trim().min(1, "Saisissez votre identifiant"),
  password: z.string().min(1, "Saisissez votre mot de passe"),
});
export type LoginValues = z.infer<typeof loginSchema>;

/** N'accepte qu'un chemin interne : jamais d'URL externe (redirection ouverte). */
export function safeRedirect(target: unknown): string {
  return typeof target === "string" && /^\/(?![/\\])/.test(target) ? target : "/";
}
