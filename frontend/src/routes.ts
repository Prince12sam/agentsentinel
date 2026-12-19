import {
  Bot,
  Briefcase,
  ChartColumn,
  Crosshair,
  LayoutGrid,
  ShieldCheck,
  SlidersHorizontal,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";

export interface Screen {
  path: string;
  label: string;
  title: string;
  subtitle: string;
  icon: LucideIcon;
  /** Delivery milestone that brings the screen to life (docs/delivery-plan.md). */
  milestone: number;
  figmaFrame: string;
}

// Nav order matches the Figma sidebar.
export const SCREENS: Screen[] = [
  { path: "/", label: "Dashboard", title: "Dashboard", subtitle: "AI coding-agent security posture", icon: LayoutGrid, milestone: 1, figmaFrame: "4-2" },
  { path: "/alerts", label: "Alerts", title: "Alerts", subtitle: "Triage queue across all agents", icon: TriangleAlert, milestone: 4, figmaFrame: "10-183" },
  { path: "/investigations", label: "Investigations", title: "Investigations", subtitle: "Cases grouping related alerts", icon: Briefcase, milestone: 4, figmaFrame: "18-1107" },
  { path: "/hunting", label: "Hunting", title: "Threat Hunting", subtitle: "Search raw agent telemetry", icon: Crosshair, milestone: 4, figmaFrame: "17-854" },
  { path: "/rules", label: "Rules", title: "Detection Rules", subtitle: "AS-001 … AS-006 and their signals", icon: ShieldCheck, milestone: 4, figmaFrame: "17-1451" },
  { path: "/agents", label: "Agents", title: "Agents", subtitle: "Inventory and risk per coding agent", icon: Bot, milestone: 4, figmaFrame: "18-1589" },
  { path: "/reports", label: "Reports", title: "Reports", subtitle: "SOC metrics and exports", icon: ChartColumn, milestone: 4, figmaFrame: "21-1345" },
  { path: "/settings", label: "Settings", title: "Settings", subtitle: "Thresholds, SLAs, allowlists and response policy", icon: SlidersHorizontal, milestone: 5, figmaFrame: "21-1952" },
];

export const FIGMA_FILE = "https://www.figma.com/design/8aAjdDEDZQOiwi88eFV9he";

