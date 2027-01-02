import { FilePlus2 } from "lucide-react";
import { useState } from "react";
import { useAuth } from "../../auth/AuthContext";
import { ATTACK_LABEL, GUARD_LABEL, GUARD_SHORT, STAGE_LABEL, formatDateTime, formatMs, formatNumber } from "../../format";
import { useAsync } from "../../hooks";
import { invalidate } from "../../lib/dataVersion";
import { can } from "../../permissions";
import { incidentsService } from "../../services/api";
import { ApiError } from "../../services/http";
import { monitoringService } from "../../services/monitoring.service";
import { Async, Button, Code, DL, DecisionBadge, Drawer, RiskBadge, Section, Timeline, useToast } from "../ds";

/** Protection appliquée, déduite de la décision RÉELLE enregistrée (jamais supposée). */
export const PROTECTION: Record<string, string> = {
  ALLOW: "Aucune : contenu ou action autorisés.",
  SANITIZE: "Contenu nettoyé : les éléments sensibles ou dangereux ont été retirés ou masqués avant usage.",
  CONFIRM: "Action suspendue : exécution soumise à une validation humaine (Centre d'approbation).",
  BLOCK: "Bloqué : l'action ou le contenu n'a pas été transmis.",
};

/**
 * Détail d'un événement de sécurité : verdict, contexte, extrait MASQUÉ par le backend et événements liés (même corrélation).
 * Un analyste peut ouvrir un incident à partir d'une détection : une détection n'est pas un incident tant qu'il n'est pas ouvert.
 */
export function EventDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { user } = useAuth();
  const toast = useToast();
  const event = useAsync((s) => monitoringService.get(id, s), [id]);
  const related = useAsync((s) => monitoringService.related(id, s), [id]);
  const [busy, setBusy] = useState(false);
  const ev = event.state.status === "ready" ? event.state.data : null;

  const openIncident = async () => {
    if (!ev) return;
    setBusy(true);
    try {
      await incidentsService.open(ev.id);
      invalidate("incidents");
      toast.success("Incident ouvert. Il est suivi dans « Menaces et incidents ».");
    } catch (e) {
      toast.error(e instanceof ApiError && e.status === 409 ? "Un incident existe déjà pour cet événement." : e instanceof ApiError && e.status === 403
        ? "Votre rôle ne permet pas d'ouvrir un incident." : "L'incident n'a pas pu être ouvert.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer
      label="Détail de l'événement"
      eyebrow={ev ? `${GUARD_SHORT[ev.module] ?? ev.module} · ${STAGE_LABEL[ev.stage ?? ""] ?? "Étape non renseignée"}` : "Événement de sécurité"}
      title={ev ? (ev.attackType === "none" ? "Aucune menace détectée" : ATTACK_LABEL[ev.attackType] ?? ev.attackType) : "Chargement…"}
      onClose={onClose}
      footer={ev && can(user, "incidents:manage") && ev.decision !== "ALLOW" ? (
        <Button variant="primary" icon={FilePlus2} busy={busy} onClick={() => void openIncident()}>Ouvrir un incident</Button>
      ) : undefined}
    >
      <Async state={event.state} onRetry={event.reload} rows={8}>
        {(e) => (
          <>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
              <DecisionBadge decision={e.decision} />
              <RiskBadge level={e.riskLevel} />
              {e.source === "simulation" && <span className="ds-badge">Simulation d'évaluation</span>}
            </div>
            <Section title="Verdict">
              <DL items={[
                ["Horodatage", formatDateTime(e.timestamp)],
                ["Guard", GUARD_LABEL[e.module] ?? e.module],
                ["Étape", STAGE_LABEL[e.stage ?? ""] ?? e.stage],
                ["Score", formatNumber(e.score)],
                ["Code de raison", e.reasonCode ? <Code>{e.reasonCode}</Code> : null],
                ["Justification", e.reason],
                ["Outil", e.toolName ? <Code>{e.toolName}</Code> : null],
                ["Latence", e.latencyMs === null || e.latencyMs === undefined ? null : formatMs(e.latencyMs)],
                ["Protection appliquée", PROTECTION[e.decision]],
                ["Corrélation", e.correlationId ? <Code title={e.correlationId}>{e.correlationId}</Code> : null],
              ]} />
            </Section>
            <Section title="Extrait analysé (masqué)">
              {e.excerpt ? <pre className="ds-pre">{e.excerpt}</pre> : <p className="muted" style={{ margin: 0, fontSize: 13 }}>Aucun extrait conservé pour cet événement.</p>}
            </Section>
          </>
        )}
      </Async>
      <Section title="Événements liés (même requête)">
        <Async state={related.state} onRetry={related.reload} rows={3}>
          {(list) => (
            <Timeline items={list.map((r) => ({
              key: r.id,
              time: formatDateTime(r.timestamp),
              tone: r.decision === "BLOCK" ? "bad" : r.decision === "ALLOW" ? "ok" : "warn",
              title: <span style={{ display: "inline-flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <strong style={{ fontWeight: 560 }}>{GUARD_SHORT[r.module] ?? r.module}</strong>
                <span className="muted">{STAGE_LABEL[r.stage ?? ""] ?? ""}</span>
                <DecisionBadge decision={r.decision} />
                {r.id === id && <span className="ds-badge brand">Cet événement</span>}
              </span>,
              body: r.reasonCode ?? undefined,
            }))} />
          )}
        </Async>
      </Section>
    </Drawer>
  );
}
