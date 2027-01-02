/**
 * Schéma de principe : un agent IA entouré des quatre Guards, sous le périmètre du moteur de décision.
 * Illustration conceptuelle : aucun chiffre, aucun indicateur de sécurité mesuré.
 */
const CHIP_DEFS = [
  { label: "Autorisé", w: 92, dot: "#4ade80" },
  { label: "Nettoyé", w: 90, dot: "#fbbf24" },
  { label: "À confirmer", w: 112, dot: "#93b4ff" },
  { label: "Bloqué", w: 84, dot: "#f98a8a" },
];
const CHIP_GAP = 10;
const CHIPS_START = 340 - (CHIP_DEFS.reduce((n, c) => n + c.w, 0) + 3 * CHIP_GAP) / 2; // centrées sur l'axe du schéma
const CHIPS = CHIP_DEFS.map((c, i) => ({ ...c, x: CHIPS_START + CHIP_DEFS.slice(0, i).reduce((n, d) => n + d.w + CHIP_GAP, 0) }));

function Guard({ x, y, letter }: { x: number; y: number; letter: string }) {
  return (
    <g>
      <rect x={x - 26} y={y - 26} width="52" height="52" rx="13" className="sa-guard" />
      <text x={x} y={y + 7} textAnchor="middle" className="sa-letter">{letter}</text>
    </g>
  );
}

export function SecurityArchitecture() {
  return (
    <svg className="sa" viewBox="0 0 680 470" role="img" aria-labelledby="sa-title sa-desc" preserveAspectRatio="xMidYMid meet">
      <title id="sa-title">Architecture de protection AgentShield AI</title>
      <desc id="sa-desc">Un agent IA est entouré de quatre Guards : A protège l'entrée, B le contenu externe, C les outils et actions, D la sortie. Le moteur de décision rassemble leurs verdicts et décide : autoriser, nettoyer, demander une confirmation ou bloquer.</desc>
      <defs>
        <marker id="sa-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 1 L9 5 L0 9 z" className="sa-arrowhead" /></marker>
      </defs>

      {/* périmètre du moteur de décision */}
      <rect x="120" y="56" width="440" height="344" rx="24" className="sa-perimeter" />
      <text x="146" y="86" className="sa-kicker">Moteur de décision</text>
      <text x="146" y="104" className="sa-small">Synthèse des contrôles</text>

      {/* sources et destinations externes */}
      <rect x="6" y="190" width="98" height="32" rx="16" className="sa-ext" /><text x="55" y="210" textAnchor="middle" className="sa-ext-text">Requête</text>
      <rect x="262" y="4" width="156" height="34" rx="17" className="sa-ext" /><text x="340" y="25" textAnchor="middle" className="sa-ext-text">Contenus externes</text>
      <rect x="576" y="190" width="98" height="32" rx="16" className="sa-ext" /><text x="625" y="210" textAnchor="middle" className="sa-ext-text">Outils</text>
      <rect x="576" y="300" width="98" height="32" rx="16" className="sa-ext" /><text x="625" y="320" textAnchor="middle" className="sa-ext-text">Réponse</text>

      {/* flux */}
      <g className="sa-flow" markerEnd="url(#sa-arrow)">
        <path d="M104 206 H162" /><path d="M216 206 H268" />
        <path d="M340 38 V74" /><path d="M340 126 V168" />
        <path d="M410 206 H462" /><path d="M516 206 H576" />
        <path d="M340 272 V290" /><path d="M366 316 H576" />
      </g>

      {/* agent */}
      <rect x="270" y="170" width="140" height="102" rx="18" className="sa-agent" />
      <text x="340" y="214" textAnchor="middle" className="sa-agent-title">Agent IA</text>
      <text x="340" y="236" textAnchor="middle" className="sa-small">Modèle et outils</text>

      {/* Guards */}
      <Guard x={190} y={206} letter="A" />
      <Guard x={340} y={100} letter="B" />
      <Guard x={490} y={206} letter="C" />
      <Guard x={340} y={316} letter="D" />
      <g className="sa-label">
        <text x="190" y="254" textAnchor="middle" className="sa-name">Guard A</text><text x="190" y="271" textAnchor="middle" className="sa-small">Analyse de la requête</text>
        <text x="372" y="96" className="sa-name">Guard B</text><text x="372" y="113" className="sa-small">Contenus externes</text>
        <text x="490" y="254" textAnchor="middle" className="sa-name">Guard C</text><text x="490" y="271" textAnchor="middle" className="sa-small">Cohérence de l'action</text>
        <text x="308" y="312" textAnchor="end" className="sa-name">Guard D</text><text x="308" y="329" textAnchor="end" className="sa-small">Protection des données</text>
      </g>

      {/* décisions possibles */}
      <g>
        {CHIPS.map((c) => (
          <g key={c.label}>
            <rect x={c.x} y="360" width={c.w} height="26" rx="13" className="sa-chip" />
            <circle cx={c.x + 14} cy="373" r="4" fill={c.dot} />
            <text x={c.x + 24} y="377" className="sa-chip-text">{c.label}</text>
          </g>
        ))}
      </g>
    </svg>
  );
}
