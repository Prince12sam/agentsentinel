import { NavLink } from "react-router-dom";

import { BrandMark } from "@/components/ui/BrandMark";
import { SCREENS } from "@/routes";

export function Sidebar() {
  return (
    <nav
      aria-label="Primary"
      className="flex w-sidebar shrink-0 flex-col border-r border-border-subtle bg-bg-sidebar"
    >
      <div className="flex h-header items-center justify-center border-b border-border-subtle">
        <BrandMark className="h-8 w-8 text-accent-teal" />
        <span className="sr-only">AgentSentinel</span>
      </div>
      <ul className="flex flex-col pt-5">
        {SCREENS.map(({ path, label, icon: Icon }) => (
          <li key={path}>
            <NavLink
              to={path}
              end={path === "/"}
              className={({ isActive }) =>
                [
                  "relative flex h-[68px] flex-col items-center justify-center gap-1.5 text-caption transition-colors",
                  isActive
                    ? "bg-accent-teal-soft text-accent-teal before:absolute before:inset-y-0 before:left-0 before:w-0.5 before:bg-accent-teal"
                    : "text-text-secondary hover:bg-bg-raised hover:text-text-primary",
                ].join(" ")
              }
            >
              <Icon className="h-[22px] w-[22px]" strokeWidth={1.75} aria-hidden />
              {label}
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}
