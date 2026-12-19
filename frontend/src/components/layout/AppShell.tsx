import { Outlet, useLocation } from "react-router-dom";

import { SCREENS } from "@/routes";

import { Header } from "./Header";
import { Sidebar } from "./Sidebar";

export function AppShell() {
  const { pathname } = useLocation();
  const screen =
    SCREENS.find((s) => s.path !== "/" && pathname.startsWith(s.path)) ?? SCREENS[0];
  const detailId = pathname.match(/^\/alerts\/([^/]+)/)?.[1];

  return (
    <div className="flex h-full min-w-[1024px] print:block">
      <div className="contents print:hidden">
        <Sidebar />
      </div>
      <div className="flex min-w-0 flex-1 flex-col">
        <Header
          title={detailId ? `Alert ${decodeURIComponent(detailId)}` : screen.title}
          subtitle={detailId ? "Investigation · evidence, timeline and response" : screen.subtitle}
        />
        <main className="flex-1 overflow-auto p-5 print:overflow-visible">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
