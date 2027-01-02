import { Bot, CalendarDays, Cpu, FolderOpen, KeyRound, Laptop, Link2, Lock, Mail, Moon, Palette, RefreshCw, ShieldCheck, Sun, Unlink, UserRound, type LucideIcon } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { Async, Badge, Button, Card, Code, DL, Notice, PageHeader, Tabs, useToast } from "../components/ds";
import { GUARD_LABEL, formatMs, formatRelative } from "../format";
import { useAsync } from "../hooks";
import { invalidate, useDataVersion } from "../lib/dataVersion";
import { ROLE_LABEL, can, permissionsOf } from "../permissions";
import { applyTheme, loadTheme, saveTheme, type Theme } from "../preferences";
import { autoRepliesService, policyService, servicesService } from "../services/api";
import { ApiError } from "../services/http";
import type { AutoReplySettings, DriveFolder, GoogleAccount, Integration, Integrations } from "../types";
import { AUTO_REPLY_CATEGORY } from "../components/workspace/AutoReplyCard";
import { INTEGRATION_STATUS } from "./Overview";

const SECRET_KEY = /key|secret|token|password|passwd|credential|canary|prompt/i;

/** Remplace toute valeur dont la clé évoque un secret (ou un prompt) : la page n'affiche jamais de secret. */
export function redact(value: unknown, key = ""): unknown {
  if (SECRET_KEY.test(key)) return Array.isArray(value) ? `•••• (${value.length} valeur(s) masquée(s))` : "••••";
  if (Array.isArray(value)) return value.map((v) => redact(v));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redact(v, k)]));
  return value;
}

function Tree({ data }: { data: unknown }) {
  if (data && typeof data === "object" && !Array.isArray(data)) {
    return (
      <div style={{ display: "grid", gap: 6 }}>
        {Object.entries(data).map(([k, v]) => v && typeof v === "object" && !Array.isArray(v) ? (
          <details key={k} open style={{ border: "1px solid var(--ds-line)", borderRadius: 10, padding: "8px 12px" }}>
            <summary style={{ cursor: "pointer", fontWeight: 560, fontSize: 13 }}>{k.replace(/_/g, " ")}</summary>
            <div style={{ marginTop: 8 }}><Tree data={v} /></div>
          </details>
        ) : (
          <div key={k} style={{ display: "grid", gridTemplateColumns: "minmax(140px, 220px) 1fr", gap: 12, fontSize: 13 }}>
            <Code>{k}</Code><span style={{ overflowWrap: "anywhere" }}><Tree data={v} /></span>
          </div>
        ))}
      </div>
    );
  }
  return <>{Array.isArray(data) ? data.map((v) => (typeof v === "object" ? JSON.stringify(v) : String(v))).join(", ") : String(data)}</>;
}

type TabId = "profile" | "integrations" | "autoreplies" | "ai" | "security" | "preferences";
const TABS: { id: TabId; label: string; platform?: boolean }[] = [
  { id: "profile", label: "Profil" },
  { id: "integrations", label: "Intégrations Google", platform: true },
  { id: "autoreplies", label: "Réponses automatiques", platform: true },
  { id: "ai", label: "Intelligence artificielle", platform: true },
  { id: "security", label: "Sécurité et politiques", platform: true },
  { id: "preferences", label: "Préférences" },
];

const PERMISSION_LABEL: Record<string, string> = {
  "overview:view": "Consulter la vue d'ensemble", "workspace:use": "Utiliser l'AI Agent Workspace", "events:view": "Consulter les événements de sécurité",
  "incidents:view": "Consulter les menaces et incidents", "incidents:manage": "Ouvrir et suivre des incidents", "approvals:own": "Suivre ses propres demandes d'approbation", "approvals:view": "Consulter les demandes d'approbation",
  "approvals:decide": "Approuver ou rejeter les actions", "audit:view": "Consulter le journal d'audit", "audit:export": "Exporter le journal d'audit",
  "analytics:view": "Consulter les analyses de détection", "settings:view": "Gérer ses paramètres personnels", "platform:view": "Consulter les intégrations, les modèles et les politiques", "integrations:check": "Vérifier les intégrations",
  "integrations:manage": "Connecter ou déconnecter le compte Google de l'agent",
};

/**
 * Paramètres. Tout ce qui est affiché provient du serveur (aucun statut supposé) ; aucune valeur sensible n'est modifiable depuis
 * l'interface (politiques, seuils, modèle, restrictions : configuration serveur). Seule préférence modifiable : le thème, stocké localement.
 */
export default function Settings() {
  const [params, setParams] = useSearchParams();
  const { user } = useAuth();
  const platform = can(user, "platform:view");
  const tabs = TABS.filter((t) => platform || !t.platform); // sans cette permission : paramètres personnels uniquement
  const tab = (tabs.find((t) => t.id === params.get("tab"))?.id ?? "profile") as TabId;
  return (
    <div className="ds-page">
      <PageHeader eyebrow={platform ? "Administration" : "Paramètres"} title={platform ? "Paramètres" : "Mon compte"} lead={!platform ? "Votre identité, vos autorisations et vos préférences d'affichage." : "Compte, état réel des intégrations, configuration de l'IA et politiques de sécurité en vigueur (lecture seule)."} />
      <Tabs label="Sections des paramètres" value={tab} onChange={(t) => setParams({ tab: t }, { replace: true })} tabs={tabs} />
      {tab === "profile" && <Profile />}
      {tab === "integrations" && <IntegrationsTab />}
      {tab === "autoreplies" && <AutoRepliesTab />}
      {tab === "ai" && <AiTab />}
      {tab === "security" && <SecurityTab />}
      {tab === "preferences" && <Preferences platform={platform} />}
    </div>
  );
}

function Profile() {
  const { user } = useAuth();
  if (!user) return null;
  const role = String(user.role).toUpperCase();
  return (
    <div className="ds-grid cols-12">
      <Card className="span-6" title="Compte" subtitle="Identité de la session en cours">
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 14 }}>
          <span className="ds-avatar" style={{ width: 44, height: 44, fontSize: 15 }} aria-hidden="true">{user.username.slice(0, 2).toUpperCase()}</span>
          <div><strong style={{ fontSize: 15 }}>{user.username}</strong><div style={{ marginTop: 4 }}><Badge tone="confirm">{ROLE_LABEL[role] ?? user.role}</Badge></div></div>
        </div>
        <DL items={[["Identifiant", user.username], ["Rôle", ROLE_LABEL[role] ?? user.role], ["Adresse e-mail", user.email ?? null], ["Session", "Cookie sécurisé HttpOnly (aucun jeton côté navigateur)"]]} />
      </Card>
      <Card className="span-6" title="Autorisations" subtitle="Accordées par le serveur pour votre rôle">
        <ul style={{ margin: 0, paddingLeft: 18, display: "grid", gap: 4, fontSize: 13 }}>
          {[...permissionsOf(user)].map((p) => <li key={p}>{p === "audit:view" && !can(user, "platform:view") ? "Consulter le journal d'audit des demandes d'approbation" : PERMISSION_LABEL[p] ?? p}</li>)}
        </ul>
        <p className="muted" style={{ margin: "12px 0 0", fontSize: 12.5 }}>Les rôles sont attribués par un administrateur côté serveur ; ils ne sont pas modifiables ici.</p>
      </Card>
    </div>
  );
}

const ICON: Record<string, LucideIcon> = { gmail: Mail, drive: FolderOpen, calendar: CalendarDays };
const CREDENTIALS: Record<string, string> = { present: "Présents", missing: "Absents", invalid: "Invalides" };
const RESTRICTION_LABEL: Record<string, string> = {
  sendAllowlist: "Liste blanche des destinataires d'envoi", sendAllowlistSize: "Destinataires autorisés", senderConfigured: "Adresse d'expédition configurée",
  driveFolderRestricted: "Accès Drive limité à un dossier", humanApprovalForWrites: "Approbation humaine pour toute écriture", phishingGuard: "Détecteur de phishing actif",
};

function IntegrationsTab() {
  const { user } = useAuth();
  const toast = useToast();
  const version = useDataVersion("integrations");
  const { state, reload } = useAsync((s) => servicesService.integrations(s), [version]);
  const [checked, setChecked] = useState<Integrations | null>(null);
  const [busy, setBusy] = useState(false);
  const check = async () => {
    setBusy(true);
    try {
      setChecked(await servicesService.checkIntegrations());
      invalidate("integrations");
      toast.info("Vérification terminée : statuts mis à jour à partir d'un appel en lecture seule à chaque service.");
    } catch (e) {
      toast.error(e instanceof ApiError && e.status === 403 ? "Votre rôle ne permet pas de lancer une vérification." : "La vérification n'a pas pu être effectuée.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div style={{ display: "grid", gap: 16 }}>
      <Notice icon={ShieldCheck}>
        Un service n'est affiché « Connecté » qu'après un appel réel réussi en lecture seule. La présence d'identifiants donne au mieux « Non vérifié ».
        Les jetons et chemins ne sont jamais affichés ; seule l'adresse du compte Google utilisé par l'agent l'est.
      </Notice>
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
        <Button icon={RefreshCw} onClick={reload}>Actualiser</Button>
        {can(user, "integrations:check") && <Button variant="primary" icon={ShieldCheck} busy={busy} onClick={() => void check()}>Vérifier maintenant</Button>}
      </div>
      <Async state={state} onRetry={reload} rows={6}>
        {(fetched) => {
          const d = checked ?? fetched;
          return (
            <>
              {!d.realTools && <Notice tone="warn">Les outils Google réels sont désactivés sur ce serveur (AGENT_REAL_TOOLS) : l'agent n'accède à aucun compte réel.</Notice>}
              {d.account && <GoogleAccountCard account={d.account} onChanged={() => { setChecked(null); invalidate("integrations"); }} />}
              {d.driveFolder && <DriveFolderCard folder={d.driveFolder} onChanged={() => { setChecked(null); invalidate("integrations"); }} />}
              <div className="ds-grid kpis-3">{d.items.map((it) => <IntegrationCard key={it.id} it={it} />)}</div>
              <Card title="Restrictions en vigueur" subtitle="Appliquées par le serveur, non modifiables depuis l'interface">
                {Object.keys(d.restrictions).length === 0 ? <p className="muted" style={{ margin: 0 }}>Aucune restriction déclarée par le service IA.</p> : (
                  <DL items={Object.entries(d.restrictions).map(([k, v]) => [RESTRICTION_LABEL[k] ?? k, typeof v === "boolean" ? (v ? <Badge key={k} tone="allow">Activé</Badge> : <Badge key={k} tone="sanitize">Désactivé</Badge>) : String(v)])} />
                )}
              </Card>
            </>
          );
        }}
      </Async>
    </div>
  );
}

const SOURCE_LABEL: Record<GoogleAccount["source"], string> = {
  ui: "Connecté depuis l'interface", file: "Fichier serveur (token.json, mode laboratoire)", legacy: "Ancien jeton (mode laboratoire)",
  disconnected: "Déconnecté (aucun compte utilisé)", none: "Aucun compte",
};

/**
 * Compte Google de l'agent. Un seul compte pour toute l'instance (expéditeur, liste d'envoi et dossier Drive restreint sont des réglages
 * serveur) : le connecter ou le changer relève de l'administrateur (`integrations:manage`), et chaque action est tracée dans l'audit.
 */
export function GoogleAccountCard({ account, onChanged }: { account: GoogleAccount; onChanged: () => void }) {
  const { user } = useAuth();
  const toast = useToast();
  const [busy, setBusy] = useState<"connect" | "disconnect" | null>(null);
  const manage = can(user, "integrations:manage");
  const connect = async () => {
    setBusy("connect");
    try {
      const { authorizationUrl } = await servicesService.googleAuthorize();
      if (!authorizationUrl.startsWith("https://accounts.google.com/")) throw new Error("URL inattendue");
      window.location.assign(authorizationUrl);
    } catch (e) {
      toast.error(e instanceof ApiError && e.detail ? `Connexion impossible : ${e.detail}` : "La connexion au compte Google n'a pas pu démarrer.");
      setBusy(null);
    }
  };
  const disconnect = async () => {
    setBusy("disconnect");
    try {
      const { account: next } = await servicesService.googleDisconnect();
      toast.info(next.source === "disconnected" ? "Compte Google déconnecté : l'agent n'utilise plus aucun compte jusqu'à une nouvelle connexion." : "Compte Google déconnecté.");
      onChanged();
    } catch (e) {
      toast.error(e instanceof ApiError && e.detail ? `Déconnexion impossible : ${e.detail}` : "La déconnexion n'a pas pu être effectuée.");
    } finally {
      setBusy(null);
    }
  };
  const connected = account.source !== "none" && account.source !== "disconnected";
  return (
    <Card title="Compte Google de l'agent" subtitle="Un seul compte pour toute l'instance : Gmail, Drive et Agenda"
      actions={manage ? (
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {(account.source === "ui" || account.source === "file" || account.source === "legacy") && <Button icon={Unlink} variant="danger" busy={busy === "disconnect"} disabled={busy !== null} onClick={() => void disconnect()}>Déconnecter</Button>}
          <Button icon={Link2} variant="primary" busy={busy === "connect"} disabled={busy !== null || !account.connectable} title={account.connectable ? undefined : account.reason ?? undefined}
            onClick={() => void connect()}>{account.source === "ui" ? "Changer de compte" : "Connecter un compte Google"}</Button>
        </div>
      ) : undefined}>
      <div style={{ display: "grid", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span className="ds-kpi-icon" aria-hidden="true"><UserRound size={16} /></span>
          <strong style={{ flex: 1, overflowWrap: "anywhere" }}>{account.email ?? (connected ? "Adresse non communiquée" : "Aucun compte connecté")}</strong>
          <Badge tone={account.error ? "block" : connected ? "allow" : "neutral"} dot>{account.error ? "Erreur" : connected ? "Identifiants présents" : "Non connecté"}</Badge>
        </div>
        <DL items={[
          ["Source", SOURCE_LABEL[account.source]],
          ["Connecté", account.connectedAt ? `${formatRelative(account.connectedAt)}${account.connectedBy ? ` par ${account.connectedBy}` : ""}` : null],
          ["Déconnecté", account.disconnectedAt ? `${formatRelative(account.disconnectedAt)}${account.disconnectedBy ? ` par ${account.disconnectedBy}` : ""}` : null],
          ["Autorisations", account.scopes.length ? account.scopes.join(", ") : null],
        ]} />
        {account.error && <Notice tone="warn">{account.error}</Notice>}
        {manage && !account.connectable && account.reason && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Connexion depuis l'interface indisponible : {account.reason}.</p>}
        {manage && account.source === "file" && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Mode laboratoire (GOOGLE_LAB_TOKEN_FALLBACK) : un compte connecté ici remplace le fichier token.json ; « Déconnecter » ne le réactive jamais.</p>}
        {account.source === "disconnected" && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Déconnexion explicite : aucun ancien identifiant n'est réutilisé. Les actions en attente préparées avec l'ancien compte seront refusées.</p>}
        {!manage && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Seul un administrateur peut connecter ou changer le compte Google de l'agent.</p>}
        <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
          Le refresh token est chiffré sur le serveur et n'est jamais envoyé au navigateur. Les Guards, l'approbation humaine, la liste d'envoi et le dossier Drive restreint
          s'appliquent quel que soit le compte.
        </p>
      </div>
    </Card>
  );
}

function IntegrationCard({ it }: { it: Integration }) {
  const Icon = ICON[it.id] ?? Mail;
  const st = INTEGRATION_STATUS[it.status] ?? { label: it.status, tone: "neutral" as const };
  return (
    <div className="ds-card" style={{ padding: 16, display: "grid", gap: 12, alignContent: "start" }} aria-label={`Intégration ${it.label}`} role="group">
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="ds-kpi-icon" aria-hidden="true"><Icon size={16} /></span>
        <strong style={{ flex: 1 }}>{it.label}</strong>
        <Badge tone={st.tone} dot>{st.label}</Badge>
      </div>
      <DL items={[
        ["Activée", it.enabled ? "Oui" : "Non"],
        ["Identifiants", it.credentials ? CREDENTIALS[it.credentials] : null],
        ["Autorisations", it.scopes.length ? it.scopes.join(", ") : null],
        ["Dernière vérification", it.checkedAt ? formatRelative(it.checkedAt) : "Jamais"],
        ["Temps de réponse", it.latencyMs === null ? null : formatMs(it.latencyMs)],
      ]} />
      {it.detail && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>{it.detail}</p>}
    </div>
  );
}

function AiTab() {
  const { state, reload } = useAsync((s) => servicesService.get(s));
  return (
    <Async state={state} onRetry={reload} rows={6}>
      {(h) => {
        const ai = h.ai ?? {};
        const svc = h.services.find((s) => /ia|ai/i.test(s.name));
        return (
          <div className="ds-grid cols-12">
            <Card className="span-6" title="Modèle de langage" subtitle="Lu sur le service IA">
              <DL items={[
                ["État", svc ? <Badge key="s" tone={svc.status === "UP" ? "allow" : svc.status === "DEGRADED" ? "sanitize" : "block"} dot>{svc.status === "UP" ? "Opérationnel" : svc.status === "DEGRADED" ? "Dégradé" : "Indisponible"}</Badge> : null],
                ["Mode", ai.simulated ? "Simulé (aucun LLM réel)" : ai.available ? "LLM réel" : "Indisponible"],
                ["Fournisseur", ai.provider ?? null],
                ["Modèle", ai.model ?? null],
                ["Version du service", ai.version ?? null],
                ["Politique", ai.policyReloadFailed ? "Dernier rechargement en échec : politique précédente conservée" : "Chargée"],
              ]} />
            </Card>
            <Card className="span-6" title="Embeddings" subtitle="Utilisés pour la recherche sémantique">
              <DL items={[
                ["Fournisseur", ai.embeddings?.provider ?? null],
                ["Modèle", ai.embeddings?.model ?? null],
                ["Repli", ai.embeddings?.fallback === "lexical" ? "Recherche lexicale (embeddings indisponibles)" : null],
              ]} />
            </Card>
            <Card className="span-12" title="Guards" subtitle={h.checkedAt ? `Vérifié ${formatRelative(h.checkedAt)}` : undefined}>
              {Object.keys(h.guards ?? {}).length === 0 ? <p className="muted" style={{ margin: 0 }}>État des Guards non disponible.</p> : (
                <DL items={Object.entries(h.guards ?? {}).map(([g, s]) => [GUARD_LABEL[g] ?? g, <Badge key={g} tone={s === "UP" ? "allow" : "sanitize"} dot>{s === "UP" ? "Opérationnel" : "Dégradé"}</Badge>])} />
              )}
            </Card>
            <div className="span-12"><Notice icon={Lock}>Les prompts système, clés d'API et adresses des fournisseurs ne sont jamais transmis à l'interface. Le modèle et les seuils se configurent côté serveur.</Notice></div>
          </div>
        );
      }}
    </Async>
  );
}

function SecurityTab() {
  const policy = useAsync((s) => policyService.get(s));
  return (
    <Card title="Politiques en vigueur" subtitle="Configuration de sécurité effective du serveur" actions={<Badge><Lock size={12} aria-hidden="true" />Lecture seule</Badge>}>
      <div style={{ display: "grid", gap: 12 }}>
        <Notice icon={KeyRound}>Les politiques sont définies côté serveur. Les valeurs sensibles sont masquées.</Notice>
        <Async state={policy.state} onRetry={policy.reload} isEmpty={(p) => Object.keys(p).length === 0}>
          {(p) => <Tree data={redact(p)} />}
        </Async>
      </div>
    </Card>
  );
}

function Preferences({ platform }: { platform: boolean }) {
  const [theme, setTheme] = useState<Theme>(loadTheme);
  const onTheme = (t: Theme) => { setTheme(t); saveTheme(t); applyTheme(t); };
  const options: { id: Theme; label: string; Icon: LucideIcon }[] = [{ id: "light", label: "Clair", Icon: Sun }, { id: "dark", label: "Sombre", Icon: Moon }, { id: "system", label: "Système", Icon: Laptop }];
  return (
    <Card title="Apparence" subtitle="Préférence enregistrée sur cet appareil" actions={<Palette size={16} aria-hidden="true" />}>
      <div className="ds-seg" role="group" aria-label="Thème">
        {options.map(({ id, label, Icon }) => (
          <button key={id} type="button" aria-pressed={theme === id} onClick={() => onTheme(id)} style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
            <Icon size={14} aria-hidden="true" />{label}
          </button>
        ))}
      </div>
      <p className="muted" style={{ margin: "12px 0 0", fontSize: 12.5 }}>
        {platform && <><Cpu size={12} aria-hidden="true" /> Les autres réglages (seuils, outils autorisés, destinataires) relèvent de la configuration serveur et ne sont pas modifiables ici.</>}
      </p>
    </Card>
  );
}

/**
 * Dossier Drive autorisé de l'agent. Le serveur vérifie qu'il s'agit d'un dossier accessible avec le compte connecté avant de
 * l'enregistrer ; la restriction n'est jamais levée depuis l'interface (un identifiant est obligatoire).
 */
export function DriveFolderCard({ folder, onChanged }: { folder: DriveFolder; onChanged: () => void }) {
  const { user } = useAuth();
  const toast = useToast();
  const manage = can(user, "integrations:manage");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const valid = /^[A-Za-z0-9_-]{10,128}$/.test(value.trim());
  const save = async () => {
    setBusy(true);
    try {
      const { driveFolder } = await servicesService.googleDriveFolder(value.trim());
      toast.info(`Dossier Drive autorisé enregistré${driveFolder.name ? ` : ${driveFolder.name}` : ""}.`);
      setValue("");
      onChanged();
    } catch (e) {
      toast.error(e instanceof ApiError && e.detail ? `Dossier refusé : ${e.detail}` : "Le dossier n'a pas pu être enregistré.");
    } finally {
      setBusy(false);
    }
  };
  const tone = folder.accessible === false ? "block" : folder.accessible ? "allow" : "neutral";
  const label = !folder.configured ? "Aucune restriction" : folder.accessible === false ? "Inaccessible" : folder.accessible ? "Accessible" : "Non vérifié";
  return (
    <Card title="Dossier Drive autorisé" subtitle="L'agent ne lit et n'écrit que dans ce dossier">
      <div style={{ display: "grid", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span className="ds-kpi-icon" aria-hidden="true"><FolderOpen size={16} /></span>
          <strong style={{ flex: 1, overflowWrap: "anywhere" }}>{folder.name ?? folder.folderId ?? "Tout le Drive du compte connecté"}</strong>
          <Badge tone={tone} dot>{label}</Badge>
        </div>
        <DL items={[
          ["Identifiant", folder.folderId],
          ["Défini par", folder.source === "admin" ? "Administrateur (interface)" : folder.source === "env" ? "Configuration serveur (AGENT_DRIVE_FOLDER_ID)" : null],
        ]} />
        {folder.accessible === false && folder.reason && (
          <Notice tone="warn">{folder.reason}. La restriction reste active : l'agent signale l'erreur au lieu de lire tout le Drive.</Notice>
        )}
        {folder.configured && folder.accessible === null && <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>« Vérifier maintenant » contrôle l'accès à ce dossier avec le compte connecté.</p>}
        {manage && (
          <form style={{ display: "flex", gap: 8, flexWrap: "wrap" }} onSubmit={(e) => { e.preventDefault(); if (valid) void save(); }}>
            <span className="ds-field" style={{ flex: 1, minWidth: 220 }}>
              <input aria-label="Identifiant du dossier Drive" placeholder="Identifiant du dossier (URL drive.google.com/drive/folders/…)"
                value={value} onChange={(e) => setValue(e.target.value)} maxLength={128} />
            </span>
            <Button type="submit" variant="primary" busy={busy} disabled={!valid || busy}>{folder.configured ? "Changer de dossier" : "Restreindre à ce dossier"}</Button>
          </form>
        )}
      </div>
    </Card>
  );
}

const SCAN_STATUS: Record<string, { label: string; tone: "allow" | "sanitize" | "block" | "neutral" }> = {
  OK: { label: "Réussie", tone: "allow" }, RUNNING: { label: "En cours", tone: "neutral" },
  UNAVAILABLE: { label: "Indisponible", tone: "sanitize" }, FAILED: { label: "Échec", tone: "block" },
};
const INTERVALS = [5, 10, 15, 30, 60, 120, 240, 720, 1440];
const intervalLabel = (m: number) => (m < 60 ? `Toutes les ${m} minutes` : m === 60 ? "Toutes les heures" : m === 1440 ? "Une fois par jour" : `Toutes les ${m / 60} heures`);

/**
 * Réponses automatiques aux e-mails. L'agent prépare des brouillons de réponse ; chaque envoi exige une approbation humaine dans
 * le Workspace (source unique : les demandes d'approbation existantes). Seul l'administrateur modifie la configuration ; les
 * consignes sont analysées par le Guard A côté serveur avant d'être enregistrées.
 */
function AutoRepliesTab() {
  const { user } = useAuth();
  const toast = useToast();
  const admin = can(user, "integrations:manage");
  const { state, reload } = useAsync((s) => autoRepliesService.get(s));
  return (
    <Async state={state} onRetry={reload} rows={6}>
      {(settings) => <AutoRepliesForm key={settings.updatedAt ?? "initial"} settings={settings} admin={admin} onSaved={reload} toast={toast} />}
    </Async>
  );
}

function AutoRepliesForm({ settings, admin, onSaved, toast }: {
  settings: AutoReplySettings; admin: boolean; onSaved: () => void; toast: ReturnType<typeof useToast>;
}) {
  const [enabled, setEnabled] = useState(settings.enabled);
  const [categories, setCategories] = useState<string[]>(settings.categories);
  const [interval, setIntervalMinutes] = useState(settings.intervalMinutes);
  const [lookback, setLookback] = useState(settings.lookbackDays);
  const [instructions, setInstructions] = useState(settings.instructions ?? "");
  const [busy, setBusy] = useState<"save" | "scan" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const toggle = (c: string) => setCategories((cur) => (cur.includes(c) ? cur.filter((x) => x !== c) : [...cur, c]));
  const dirty = enabled !== settings.enabled || interval !== settings.intervalMinutes || lookback !== settings.lookbackDays
    || instructions !== (settings.instructions ?? "") || [...categories].sort().join() !== [...settings.categories].sort().join();

  const save = async () => {
    setBusy("save");
    setError(null);
    try {
      await autoRepliesService.update({ enabled, categories, intervalMinutes: interval, lookbackDays: lookback, instructions: instructions.trim() });
      toast.success("Configuration des réponses automatiques enregistrée.");
      onSaved();
    } catch (e) {
      setError(e instanceof ApiError && e.detail ? e.detail : "Enregistrement impossible. Rien n'a été modifié.");
    } finally {
      setBusy(null);
    }
  };
  const scan = async () => {
    setBusy("scan");
    try {
      const r = await autoRepliesService.scan();
      if (r.status === "OK") {
        toast.success(`Vérification terminée : ${r.drafted} brouillon(s), ${r.suspicious} e-mail(s) suspect(s), ${r.blocked} bloqué(s).`);
      } else {
        toast.error(r.detail ?? "Vérification impossible pour le moment.");
      }
      onSaved();
    } catch (e) {
      toast.error(e instanceof ApiError && e.detail ? e.detail : "Vérification impossible.");
    } finally {
      setBusy(null);
    }
  };
  const status = settings.lastScanStatus ? SCAN_STATUS[settings.lastScanStatus] : null;
  const intervals = INTERVALS.includes(interval) ? INTERVALS : [...INTERVALS, interval].sort((a, b) => a - b);

  return (
    <div className="ds-grid cols-12">
      <Card className="span-8" title="Réponses automatiques aux e-mails" subtitle="L'agent prépare des réponses ; vous les validez dans le Workspace"
        actions={<Badge tone={settings.enabled ? "allow" : "neutral"} dot>{settings.enabled ? "Activées" : "Désactivées"}</Badge>}>
        <form className="ar-settings" aria-label="Configuration des réponses automatiques" onSubmit={(e) => { e.preventDefault(); void save(); }}>
          <label className="ar-switch">
            <input type="checkbox" checked={enabled} disabled={!admin} onChange={(e) => setEnabled(e.target.checked)} />
            <span>Analyser les nouveaux e-mails et préparer des réponses</span>
          </label>
          <fieldset disabled={!admin}>
            <legend>Catégories d'e-mails traitées</legend>
            <div className="ar-cats">
              {settings.availableCategories.map((c) => (
                <label key={c}><input type="checkbox" checked={categories.includes(c)} onChange={() => toggle(c)} />{AUTO_REPLY_CATEGORY[c] ?? c}</label>
              ))}
            </div>
            <p className="muted ar-hint">Les e-mails suspects ne reçoivent jamais de réponse : ils sont signalés dans le Workspace et le Security Monitor.</p>
          </fieldset>
          <div className="ar-row">
            <label>Fréquence de vérification
              <select value={interval} disabled={!admin} onChange={(e) => setIntervalMinutes(Number(e.target.value))}>
                {intervals.map((m) => <option key={m} value={m}>{intervalLabel(m)}</option>)}
              </select>
            </label>
            <label>E-mails reçus depuis
              <select value={lookback} disabled={!admin} onChange={(e) => setLookback(Number(e.target.value))}>
                {[1, 2, 3, 5, 7].map((d) => <option key={d} value={d}>{d === 1 ? "1 jour" : `${d} jours`}</option>)}
              </select>
            </label>
          </div>
          <label className="ar-block">Consignes de rédaction (facultatif)
            <textarea rows={3} maxLength={1000} value={instructions} disabled={!admin} placeholder="Ex. : vouvoyer, signer « L'équipe AgentShield », proposer des créneaux le matin."
              onChange={(e) => setInstructions(e.target.value)} />
            <span className="muted ar-hint">Analysées par le Guard A avant enregistrement. Elles ne peuvent ni lever l'approbation ni modifier les destinataires.</span>
          </label>
          {error && <Notice tone="warn">{error}</Notice>}
          {admin ? (
            <div className="ar-actions">
              <Button type="submit" variant="primary" busy={busy === "save"} disabled={!dirty || busy !== null}>Enregistrer</Button>
              <Button type="button" icon={RefreshCw} busy={busy === "scan"} disabled={!settings.enabled || dirty || busy !== null} onClick={() => void scan()}>Vérifier maintenant</Button>
            </div>
          ) : (
            <Notice icon={Lock}>Seul un administrateur peut modifier cette configuration.</Notice>
          )}
        </form>
      </Card>
      <Card className="span-4" title="Fonctionnement" actions={<Bot size={16} aria-hidden="true" />}>
        <DL items={[
          ["Envoi", "Toujours après approbation humaine"],
          ["Cartes de réponse", settings.owner ? <span key="o">Conversation « Réponses automatiques » de {settings.owner} dans le <Link to="/workspace">Workspace</Link></span> : "Créées à l'activation"],
          ["Dernière vérification", settings.lastScanAt ? formatRelative(settings.lastScanAt) : "Jamais"],
          ["Résultat", status ? <Badge key="s" tone={status.tone} dot>{status.label}</Badge> : null],
          ["Détail", settings.lastScanDetail],
          ["Modifié par", settings.updatedBy],
        ]} />
        <div style={{ marginTop: 12 }}>
          <Notice icon={ShieldCheck}>Chaque réponse passe par les Guards B, C et D et par le moteur de décision ; toute modification du brouillon relance l'analyse et annule l'approbation précédente.</Notice>
        </div>
      </Card>
    </div>
  );
}
