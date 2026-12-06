import { BrandScene } from "../brand/BrandScene";
import { BrandMark } from "./BrandMark";
import { SecurityArchitecture } from "./SecurityArchitecture";

const GUARDS = [
  ["A", "Input Protection", "user requests screened for direct prompt injection"],
  ["B", "Context Protection", "external content (emails, files, web) screened before use"],
  ["C", "Tool & Action Security", "tool calls checked against the request and the policy"],
  ["D", "Output Protection", "responses checked for sensitive-data leakage"],
] as const;

export function LoginBrandPanel() {
  return (
    <section className="lg-brand" aria-labelledby="lg-title">
      <BrandScene className="lg-scene" />
      <div className="lg-brand-inner">
        <div className="lg-logo"><BrandMark size={34} tone="light" /><span>AgentShield AI</span></div>
        <div className="lg-pitch">
          <h1 id="lg-title">Secure AI. Trusted Actions.</h1>
          <p>Protect your AI agents against prompt injection, tool abuse and data leakage — every request, tool call and response is checked before it takes effect.</p>
        </div>
        <div className="lg-figure"><SecurityArchitecture /></div>
        <ul className="lg-guards" aria-label="Les quatre Guards">
          {GUARDS.map(([letter, name, text]) => (
            <li key={letter}><b>{letter}</b><span><strong>Guard {letter} — {name}</strong><small>{text}</small></span></li>
          ))}
        </ul>
      </div>
    </section>
  );
}
