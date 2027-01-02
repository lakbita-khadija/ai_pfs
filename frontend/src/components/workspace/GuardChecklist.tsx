import { Check, CircleDashed, Hand, OctagonX, WandSparkles, type LucideIcon } from "lucide-react";
import { ToolExecutionCard } from "./ToolExecutionCard";
import { guardCForTools, isDecision, worstEvent } from "./model";
import type { GuardEvent, RunResult } from "./types";

/**
 * Résumé en langage simple des contrôles réellement passés par un tour : une ligne par Guard, texte choisi
 * UNIQUEMENT à partir du verdict enregistré (aucun verdict → « non exécuté », jamais présenté comme réussi).
 */
const TEXT: Record<string, { title: string; text: Record<string, string> }> = {
  A: {
    title: "Entrée analysée par le Guard",
    text: { ALLOW: "Demande autorisée.", SANITIZE: "Demande nettoyée avant d'être transmise.", CONFIRM: "Demande douteuse : traitée comme un refus.", BLOCK: "Demande bloquée avant tout appel." },
  },
  B: {
    title: "Contenu externe vérifié",
    text: {
      ALLOW: "Aucune instruction suspecte détectée dans le contenu lu.",
      SANITIZE: "Contenu nettoyé avant d'être transmis à l'agent.",
      CONFIRM: "Contenu suspect : lecture soumise à confirmation.",
      BLOCK: "Contenu retiré avant le modèle (instructions suspectes ou phishing).",
    },
  },
  C: {
    title: "Outils vérifiés",
    text: { ALLOW: "Appels d'outils conformes à la politique.", SANITIZE: "Paramètres nettoyés.", CONFIRM: "Action sensible : une approbation humaine est nécessaire.", BLOCK: "Appel d'outil bloqué." },
  },
  D: {
    title: "Sortie contrôlée",
    text: { ALLOW: "La réponse ne contient pas d'information sensible détectée.", SANITIZE: "Données sensibles masquées dans la réponse.", CONFIRM: "Réponse retenue pour vérification.", BLOCK: "Réponse retenue." },
  },
};

const ICON: Record<string, LucideIcon> = { ALLOW: Check, SANITIZE: WandSparkles, CONFIRM: Hand, BLOCK: OctagonX };

function Row({ module, events, children }: { module: keyof typeof TEXT; events: GuardEvent[]; children?: React.ReactNode }) {
  const main = worstEvent(events);
  const d = main && isDecision(main.decision) ? main.decision : null;
  const Icon = d ? ICON[d] : CircleDashed;
  return (
    <li className={`ws-check ws-check-${d ? d.toLowerCase() : "idle"}`}>
      <Icon aria-hidden="true" size={15} strokeWidth={2.4} className="ws-check-icon" />
      <div className="ws-check-body">
        <span><strong>{TEXT[module].title}</strong> <span className="ws-check-text">{d ? TEXT[module].text[d] : "Non exécuté pour ce tour."}</span></span>
        {children}
      </div>
    </li>
  );
}

export function GuardChecklist({ result }: { result: RunResult }) {
  const by = (m: string) => result.events.filter((e) => e.module === m);
  const b = by("B");
  const c = by("C");
  const guardC = guardCForTools(result);
  return (
    <ul className="ws-checklist" aria-label="Contrôles de sécurité de ce tour">
      <Row module="A" events={by("A")} />
      {(c.length > 0 || result.tools.length > 0) && (
        <Row module="C" events={c}>
          {result.tools.length > 0 && (
            <div className="ws-tools">
              {result.tools.map((t, i) => <ToolExecutionCard key={i} tool={t} guardC={guardC[i]} />)}
            </div>
          )}
        </Row>
      )}
      {b.length > 0 && <Row module="B" events={b} />}
      <Row module="D" events={by("D")} />
    </ul>
  );
}
