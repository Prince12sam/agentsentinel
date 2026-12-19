import { ExternalLink } from "lucide-react";

import { FIGMA_FILE, type Screen } from "@/routes";

/** Routed shell for screens that are designed in Figma but not built yet. Shows no fake data. */
export function PlaceholderPage({ screen }: { screen: Screen }) {
  const Icon = screen.icon;
  return (
    <div className="flex h-full items-center justify-center">
      <div className="flex max-w-md flex-col items-center gap-3 rounded-card border border-border-subtle bg-bg-surface px-10 py-8 text-center">
        <Icon className="h-8 w-8 text-accent-teal" strokeWidth={1.5} aria-hidden />
        <h2 className="text-title text-text-primary">
          {screen.title}
        </h2>
        <p className="text-body text-text-secondary">
          This screen is designed and ships in milestone {screen.milestone} of the delivery plan.
        </p>
        <a
          href={`${FIGMA_FILE}?node-id=${screen.figmaFrame}`}
          target="_blank"
          rel="noreferrer"
          className="flex items-center gap-1.5 text-label text-accent-teal hover:underline"
        >
          View the design in Figma <ExternalLink className="h-3.5 w-3.5" aria-hidden />
        </a>
      </div>
    </div>
  );
}
