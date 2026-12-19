import { Navigate, Route, Routes } from "react-router-dom";

import { AppShell } from "@/components/layout/AppShell";
import { PeriodProvider } from "@/hooks/usePeriod";
import Agents from "@/pages/Agents";
import AlertDetail from "@/pages/AlertDetail";
import Alerts from "@/pages/Alerts";
import Dashboard from "@/pages/Dashboard";
import Hunting from "@/pages/Hunting";
import Investigations from "@/pages/Investigations";
import Reports from "@/pages/Reports";
import Rules from "@/pages/Rules";
import Settings from "@/pages/Settings";

export default function App() {
  return (
    <PeriodProvider>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<Dashboard />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="alerts/:alertId" element={<AlertDetail />} />
          <Route path="investigations" element={<Investigations />} />
          <Route path="hunting" element={<Hunting />} />
          <Route path="rules" element={<Rules />} />
          <Route path="agents" element={<Agents />} />
          <Route path="reports" element={<Reports />} />
          <Route path="settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </PeriodProvider>
  );
}
