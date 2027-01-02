import { BrandMark } from "./BrandMark";
import { SecurityArchitecture } from "./SecurityArchitecture";

const GUARDS = [
  ["A", "Analyse de la requête", "détecte les tentatives de manipulation directe"],
  ["B", "Contrôle des contenus externes", "inspecte e-mails, fichiers et pages avant lecture"],
  ["C", "Cohérence de l'action", "compare chaque action à la demande et à la politique"],
  ["D", "Protection des données", "repère les fuites de données sensibles"],
] as const;

export function LoginBrandPanel() {
  return (
    <section className="lg-brand" aria-labelledby="lg-title">
      <div className="lg-brand-inner">
        <div className="lg-logo"><span><BrandMark size={26} tone="light" /></span>AgentShield AI</div>
        <div className="lg-pitch">
          <h1 id="lg-title">Sécurisez les actions de vos agents IA</h1>
          <p>Chaque requête, contenu lu, action et réponse est contrôlé avant de produire un effet. Les actions sensibles attendent une décision humaine.</p>
        </div>
        <div className="lg-figure"><SecurityArchitecture /></div>
        <ul className="lg-guards" aria-label="Les quatre Guards">
          {GUARDS.map(([letter, name, text]) => (
            <li key={letter}><b aria-hidden="true">{letter}</b><span><strong>Guard {letter} : {name}</strong><small>{text}</small></span></li>
          ))}
        </ul>
      </div>
    </section>
  );
}
