import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

interface CardProps {
  title: string;
  icon: LucideIcon;
  children: ReactNode;
  className?: string;
  footer?: ReactNode;
  actions?: ReactNode;
}

export function Card({ title, icon: Icon, children, className = "", footer, actions }: CardProps) {
  return (
    <section
      aria-label={title}
      className={`flex min-h-0 flex-col rounded-card border border-border-subtle bg-bg-surface p-4 ${className}`}
    >
      <header className="mb-3 flex items-center gap-2">
        <Icon className="h-4 w-4 text-accent-teal" strokeWidth={2} aria-hidden />
        <h2 className="flex-1 text-card-title text-text-primary">{title}</h2>
        {actions}
      </header>
      <div className="flex min-h-0 flex-1 flex-col">{children}</div>
      {footer && <footer className="mt-3">{footer}</footer>}
    </section>
  );
}
