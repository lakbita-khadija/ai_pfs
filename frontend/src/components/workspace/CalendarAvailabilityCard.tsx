import { useState } from "react";
import { ExternalLink, Clock } from "lucide-react";
import { AppIcon } from "../ds/identity";
import type { RunResult } from "./types";
import "./CalendarAvailabilityCard.css";

const hour = (m: number) => `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
const duration = (m: number) => `${Math.floor(m / 60)} h ${m % 60 ? `${m % 60} min` : ""}`;
export function CalendarAvailabilityCard({ calendar, onPrepare }: { calendar: NonNullable<RunResult["calendar"]>; onPrepare?: (message: string) => void }) {
  const [day, setDay] = useState(calendar.days[0]?.date ?? "");
  const [title, setTitle] = useState("");
  const [kind, setKind] = useState("Événement");
  const [start, setStart] = useState("09:00");
  const [end, setEnd] = useState("10:00");
  const [open, setOpen] = useState(false);
  const valid = title.trim().length > 0 && !!day && !!start && !!end && start < end;

  return <section className="smart-agenda" aria-label="Disponibilités de l’agenda">
    <header><AppIcon app="Agenda" size={36} /><div><h3>Disponibilités</h3><small>Google Agenda · Agenda principal{calendar.timezone ? ` · ${calendar.timezone}` : ""}</small></div>
      <a href="https://calendar.google.com/" target="_blank" rel="noopener noreferrer" aria-label="Ouvrir Google Agenda"><ExternalLink size={18}/></a></header>
    {calendar.days.map(day => {
      const span = day.end - day.start;
      if (span <= 0) return null;
      const free = day.free.reduce((n, s) => n + s.end - s.start, 0);
      const date = new Date(`${day.date}T12:00:00Z`);
      return <div className="smart-agenda-day" key={day.date}>
        <h4>{date.toLocaleDateString("fr-FR", {weekday:"long", day:"numeric", month:"long", year:"numeric", timeZone:"UTC"})}</h4>
        <div className="smart-agenda-metrics"><div><small>Temps libre affiché</small><strong>{duration(free)}</strong></div><div><small>Temps non libre affiché</small><strong>{duration(span-free)}</strong></div><div><small>Disponibilité affichée</small><strong>{Math.round(100*free/span)} %</strong></div></div>
        <div className="smart-agenda-axis">{Array.from({length:5},(_,i)=>Math.round(day.start+span*i/4)).map((m,i)=><span key={i}>{hour(m)}</span>)}</div>
        <div className="smart-agenda-track" role="img" aria-label={day.free.map(s=>`${hour(s.start)} à ${hour(s.end)} libre`).join(", ") || "Aucun créneau libre affiché"}>
          {day.free.map(s=><span key={s.start} style={{left:`${100*(s.start-day.start)/span}%`,width:`${100*(s.end-s.start)/span}%`}} />)}
        </div>
        <div className="smart-agenda-slots">{day.free.map(s=><span key={s.start}><Clock size={14}/>{hour(s.start)} – {hour(s.end)}</span>)}{!day.free.length && <small>Aucun créneau libre affiché</small>}</div>
      </div>;
    })}
    {onPrepare && <div className="smart-agenda-form">
      <button type="button" onClick={()=>setOpen(!open)}>{open ? "Fermer le formulaire" : "+ Ajouter un engagement"}</button>
      {open && <form onSubmit={e=>{e.preventDefault(); if(valid) onPrepare(`Crée un événement dans mon agenda Google principal : ${kind} — ${title.trim()}, le ${day}, de ${start} à ${end}${calendar.timezone ? ` (${calendar.timezone})` : ""}. Vérifie les conflits avant toute création.`);}}>
        <label>Type<select value={kind} onChange={e=>setKind(e.target.value)}>{["Événement","Réunion","Rendez-vous","Formation","Travail personnel","Échéance"].map(k=><option key={k}>{k}</option>)}</select></label>
        <label>Titre<input required maxLength={150} value={title} onChange={e=>setTitle(e.target.value)}/></label>
        <label>Date<input required type="date" value={day} onChange={e=>setDay(e.target.value)}/></label>
        <label>Début<input required type="time" value={start} onChange={e=>setStart(e.target.value)}/></label>
        <label>Fin<input required type="time" value={end} onChange={e=>setEnd(e.target.value)}/></label>
        <button type="submit" disabled={!valid}>Préparer la demande</button>
        <small>La demande est placée dans le chat. Aucun événement n’est créé à cette étape.</small>
      </form>}
    </div>}
    <footer>Agenda principal uniquement. Toute création nécessite une approbation.</footer>
  </section>;
}
