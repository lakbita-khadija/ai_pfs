import { LayoutDashboard, Bot, Radar, TriangleAlert, ClipboardCheck, ScrollText, ChartColumn, FlaskConical, Settings, type LucideIcon } from "lucide-react";
export interface NavItem { to:string; label:string; icon:LucideIcon; end?:boolean; group:string }
export const NAV_ITEMS: NavItem[] = [
  {to:"/",label:"Vue d'ensemble",icon:LayoutDashboard,group:"OVERVIEW",end:true},
  {to:"/workspace",label:"AI Agent Workspace",icon:Bot,group:"AI WORKSPACE"},
  {to:"/monitor",label:"Live Security Monitor",icon:Radar,group:"SECURITY OPERATIONS"},
  {to:"/threats",label:"Threats & Incidents",icon:TriangleAlert,group:"SECURITY OPERATIONS"},
  {to:"/approvals",label:"Approval Center",icon:ClipboardCheck,group:"SECURITY OPERATIONS"},
  {to:"/audit",label:"Journal d'audit",icon:ScrollText,group:"SECURITY OPERATIONS"},
  {to:"/analytics",label:"Detection Analytics",icon:ChartColumn,group:"AI GOVERNANCE"},
  {to:"/lab",label:"Attack Simulation Lab",icon:FlaskConical,group:"DEVELOPER"},
  {to:"/settings",label:"Paramètres",icon:Settings,group:"ADMINISTRATION"},
];
