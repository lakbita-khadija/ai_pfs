import { useId } from "react";

/**
 * Scène décorative AgentShield (bouclier, agent, courriers filtrés).
 * Purement visuelle : aria-hidden, aucun état, aucune donnée. Emplacement prévu pour une vraie photo.
 */
export function BrandScene({ className = "", variant = "full" }: { className?: string; variant?: "full" | "banner" }) {
  const uid = useId().replace(/[^a-zA-Z0-9]/g, "");
  const banner = variant === "banner";
  const id = (n: string) => `bs${uid}${n}`;
  return (
    <svg className={`brand-scene ${className}`.trim()} viewBox={banner ? "0 150 1280 330" : "0 0 1280 700"} preserveAspectRatio="xMidYMid slice" aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id={id("sky")} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#150a33"/><stop offset=".5" stopColor="#4c1d95"/><stop offset=".8" stopColor="#c026d3"/><stop offset="1" stopColor="#fdba74"/></linearGradient>
        <radialGradient id={id("sun")} cx=".5" cy=".5" r=".5"><stop offset="0" stopColor="#fff7ed"/><stop offset=".3" stopColor="#fbcfe8" stopOpacity=".85"/><stop offset="1" stopColor="#e879f9" stopOpacity="0"/></radialGradient>
        <linearGradient id={id("sh")} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#f5d0fe" stopOpacity=".95"/><stop offset="1" stopColor="#a855f7" stopOpacity=".55"/></linearGradient>
        <linearGradient id={id("sh2")} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#fff" stopOpacity=".28"/><stop offset="1" stopColor="#7c3aed" stopOpacity=".22"/></linearGradient>
        <linearGradient id={id("m1")} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#7e22ce"/><stop offset="1" stopColor="#a21caf"/></linearGradient>
        <linearGradient id={id("m2")} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#581c87"/><stop offset="1" stopColor="#701a75"/></linearGradient>
        <symbol id={id("env")} viewBox="-30 -22 60 44"><rect x="-28" y="-20" width="56" height="40" rx="6" fill="#fff" fillOpacity=".92"/><path d="M-28 -16 L0 4 L28 -16" fill="none" stroke="#7c3aed" strokeWidth="3" strokeLinejoin="round"/></symbol>
      </defs>
      <rect width="1280" height="700" fill={`url(#${id("sky")})`} />
      <circle cx={banner ? 1080 : 930} cy="470" r="330" fill={`url(#${id("sun")})`} />
      <g fill="#fff" opacity=".8"><circle cx="110" cy="80" r="1.6"/><circle cx="290" cy="140" r="1.2"/><circle cx="520" cy="50" r="1.8"/><circle cx="740" cy="100" r="1.2"/><circle cx="1130" cy="60" r="1.6"/><circle cx="1220" cy="190" r="1.2"/><circle cx="60" cy="220" r="1.2"/><circle cx="640" cy="190" r="1.2"/></g>
      <path d="M0 520 L140 450 L260 500 L420 400 L560 490 L700 430 L860 510 L1010 420 L1160 490 L1280 440 V700 H0Z" fill={`url(#${id("m1")})`} opacity=".85" />
      <path d="M0 600 L120 540 L280 585 L430 520 L600 595 L760 535 L920 600 L1080 540 L1280 600 V700 H0Z" fill={`url(#${id("m2")})`} />
      <g transform={`translate(${banner ? 990 : 940} 300)`}>
        <circle r="250" fill="none" stroke="#fff" strokeOpacity=".14" strokeWidth="1.5"/>
        <circle r="320" fill="none" stroke="#fff" strokeOpacity=".08" strokeWidth="1.5" strokeDasharray="4 10"/>
        <path d="M0 -190 L150 -135 V15 C150 125 85 200 0 238 C-85 200 -150 125 -150 15 V-135 Z" fill={`url(#${id("sh2")})`} stroke={`url(#${id("sh")})`} strokeWidth="4"/>
        <path d="M0 -150 L112 -108 V12 C112 98 64 156 0 186 C-64 156 -112 98 -112 12 V-108 Z" fill="none" stroke="#fff" strokeOpacity=".35" strokeWidth="1.5"/>
        <use href={`#${id("env")}`} x="-62" y="-52" width="124" height="90"/>
        <circle cx="58" cy="52" r="26" fill="#22c55e"/><path d="M46 52 L55 61 L72 42" fill="none" stroke="#fff" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round"/>
        <g className="bs-mail" opacity=".95"><use href={`#${id("env")}`} x="-340" y="-130" width="64" height="48" transform="rotate(-14 -308 -106)"/><path d="M-270 -100 H-170" stroke="#fff" strokeOpacity=".5" strokeWidth="2" strokeDasharray="3 7"/></g>
        <g className="bs-mail"><use href={`#${id("env")}`} x="-360" y="40" width="64" height="48" transform="rotate(8 -328 64)"/><path d="M-290 66 H-170" stroke="#fb7185" strokeOpacity=".8" strokeWidth="2" strokeDasharray="3 7"/><circle cx="-160" cy="66" r="15" fill="#e11d48"/><path d="M-166 60 L-154 72 M-154 60 L-166 72" stroke="#fff" strokeWidth="3.5" strokeLinecap="round"/></g>
        <g className="bs-mail"><use href={`#${id("env")}`} x="270" y="150" width="64" height="48" transform="rotate(-6 302 174)"/><path d="M170 150 H260" stroke="#fff" strokeOpacity=".5" strokeWidth="2" strokeDasharray="3 7"/></g>
      </g>
      <g className="bs-agent" transform={`translate(${banner ? 800 : 560} 430)`}>
        <ellipse cx="0" cy="62" rx="40" ry="8" fill="#12072a" opacity=".35"/>
        <line x1="0" y1="-52" x2="0" y2="-34" stroke="#f5d0fe" strokeWidth="3"/><circle cx="0" cy="-56" r="6" fill="#f0abfc"/><circle cx="0" cy="-56" r="14" fill="#f0abfc" opacity=".3"/>
        <rect x="-38" y="-34" width="76" height="60" rx="22" fill="#f5d0fe"/>
        <rect x="-28" y="-24" width="56" height="38" rx="14" fill="#2e1065"/>
        <circle cx="-11" cy="-5" r="6" fill="#e879f9"/><circle cx="11" cy="-5" r="6" fill="#e879f9"/>
        <rect x="-24" y="30" width="48" height="26" rx="12" fill="#c084fc"/>
      </g>
    </svg>
  );
}
