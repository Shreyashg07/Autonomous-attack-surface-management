import { useEffect, useState, type ReactNode } from "react";
import { FlaskConical, X } from "lucide-react";
import { useLocation } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import type { Summary } from "../lib/types";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

export function AppShell({ children }: { children: ReactNode }) {
  const location = useLocation();
  const { demo } = useAuth();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [demoBanner, setDemoBanner] = useState(true);
  const { data } = useApi<Summary>("/dashboard/summary", { pollMs: 60_000 });

  useEffect(() => {
    setSidebarOpen(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, [location.pathname]);

  return (
    <div className="app-shell">
      <Sidebar
        open={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
        openAlerts={data?.open_alerts ?? 0}
        domainCount={data?.domains ?? 0}
      />
      <div className="app-main">
        <Topbar onMenu={() => setSidebarOpen(true)} openAlerts={data?.open_alerts ?? 0} />
        {demo && demoBanner && (
          <div className="demo-banner">
            <FlaskConical size={14} />
            <span>
              <strong>Demo telemetry</strong> — synthetic attack surface. Connect the API for live operations.
            </span>
            <button type="button" onClick={() => setDemoBanner(false)} aria-label="Dismiss demo banner">
              <X size={13} />
            </button>
          </div>
        )}
        <main className="page-content" key={location.pathname}>
          {children}
        </main>
      </div>
    </div>
  );
}
