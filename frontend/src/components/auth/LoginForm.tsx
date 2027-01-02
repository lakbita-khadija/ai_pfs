import { zodResolver } from "@hookform/resolvers/zod";
import { Eye, EyeOff, LoaderCircle, LockKeyhole, TriangleAlert } from "lucide-react";
import { useEffect, useId, useState, type KeyboardEvent } from "react";
import { useForm } from "react-hook-form";
import { BrandMark } from "./BrandMark";
import { loginSchema, type LoginValues } from "./loginSchema";

export type LoginFailure = "invalid" | "rate_limited" | "unavailable";
const MESSAGE: Record<LoginFailure, string> = {
  invalid: "Identifiant ou mot de passe incorrect.",
  rate_limited: "Trop de tentatives. Patientez un instant avant de réessayer.",
  unavailable: "Connexion momentanément indisponible. Réessayez dans quelques instants.",
};

interface Props {
  /** Doit rejeter avec un `LoginFailure` ; l'authentification réelle reste dans AuthContext. */
  onSubmit: (values: LoginValues) => Promise<void>;
  failure: LoginFailure | null;
}

export function LoginForm({ onSubmit, failure }: Props) {
  const [visible, setVisible] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const uid = useId();
  const { register, handleSubmit, setValue, setFocus, formState: { errors, isSubmitting } } = useForm<LoginValues>({ resolver: zodResolver(loginSchema) });
  useEffect(() => {
    if (failure === "invalid") {
      setValue("password", ""); // ne jamais conserver un mot de passe refusé
      setFocus("password");
    }
  }, [failure, setValue, setFocus]);
  const trackCaps = (e: KeyboardEvent<HTMLInputElement>) => setCapsLock(e.getModifierState("CapsLock"));

  return (
    <form className="lg-form" onSubmit={handleSubmit(onSubmit)} noValidate aria-label="Connexion" aria-busy={isSubmitting}>
      <span className="lg-formlogo"><BrandMark size={40} /></span>
      <h2 id={`${uid}-h`}>Connexion</h2>
      <p className="lg-sub">Accédez à votre espace de sécurité AgentShield</p>

      {failure && (
        <div role="alert" className="lg-alert"><TriangleAlert aria-hidden="true" size={16} /><span>{MESSAGE[failure]}</span></div>
      )}

      <div className="lg-field">
        <label htmlFor={`${uid}-u`}>Identifiant</label>
        <input id={`${uid}-u`} autoFocus autoComplete="username" autoCapitalize="none" spellCheck={false} disabled={isSubmitting} aria-invalid={!!errors.username} aria-describedby={errors.username ? `${uid}-ue` : undefined} {...register("username")} />
        {errors.username && <p id={`${uid}-ue`} role="alert" className="lg-error">{errors.username.message}</p>}
      </div>

      <div className="lg-field">
        <label htmlFor={`${uid}-p`}>Mot de passe</label>
        <div className="lg-pw">
          <input id={`${uid}-p`} type={visible ? "text" : "password"} autoComplete="current-password" disabled={isSubmitting} aria-invalid={!!errors.password} aria-describedby={[errors.password ? `${uid}-pe` : "", capsLock ? `${uid}-caps` : ""].filter(Boolean).join(" ") || undefined} onKeyDown={trackCaps} onKeyUp={trackCaps} {...register("password", { onBlur: () => setCapsLock(false) })} />
          <button type="button" className="lg-eye" aria-label={visible ? "Masquer le mot de passe" : "Afficher le mot de passe"} aria-pressed={visible} onClick={() => setVisible((v) => !v)}>
            {visible ? <EyeOff aria-hidden="true" size={18} /> : <Eye aria-hidden="true" size={18} />}
          </button>
        </div>
        {capsLock && <p id={`${uid}-caps`} className="lg-hint">Verr. Maj. est activé.</p>}
        {errors.password && <p id={`${uid}-pe`} role="alert" className="lg-error">{errors.password.message}</p>}
      </div>

      <button className="lg-submit" type="submit" disabled={isSubmitting}>
        {isSubmitting ? <><LoaderCircle aria-hidden="true" size={17} className="ws-spin" /> Connexion en cours…</> : "Se connecter"}
      </button>
      <p className="lg-secure"><LockKeyhole aria-hidden="true" size={13} /> Accès réservé aux comptes autorisés, selon leur rôle.</p>
    </form>
  );
}
