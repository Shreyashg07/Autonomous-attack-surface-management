import { useEffect, useRef, useState, type FormEvent } from "react";
import { Bell, Command, Menu, Search, Wifi } from "lucide-react";
import { useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { Kbd } from "./UI";

const pageNames: Record<string, string> = {
  "/": "Overview",
  "/attack-surface": "Attack Surface",
  "/threat-intel": "Threat Intelligence",
  "/scans": "Live Scans",
  "/history": "Historical Intelligence",
  "/assets": "Asset Inventory",
  "/alerts": "Alert Center",
};

export function Topbar({ onMenu, openAlerts }: { onMenu: () => void; openAlerts: number }) {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, demo } = useAuth();
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);
  const pageName = pageNames[location.pathname] ?? "Operations";
  const initials = (user?.full_name || user?.email || "OP")
    .split(/[\s@.]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase())
    .join("");

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const submitSearch = (event: FormEvent) => {
    event.preventDefault();
    const value = query.trim();
    navigate(value ? `/assets?q=${encodeURIComponent(value)}` : "/assets");
  };

  return (
    <header className="topbar">
      <div className="topbar-left">
        <button type="button" className="icon-btn mobile-menu" onClick={onMenu} aria-label="Open navigation">
          <Menu size={19} />
        </button>
        <div className="crumbs">
          <span>AEGIS</span>
          <i>/</i>
          <strong>{pageName}</strong>
        </div>
      </div>

      <form className="global-search" onSubmit={submitSearch}>
        <Search size={15} />
        <input
          ref={inputRef}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search assets, CVEs, hosts…"
          aria-label="Search assets"
        />
        <Kbd>
          <Command size={11} />K
        </Kbd>
      </form>

      <div className="topbar-right">
        <span className={`live-pill ${demo ? "live-pill--demo" : ""}`}>
          <span className="live-dot" />
          {demo ? "DEMO" : "LIVE"}
        </span>
        <span className="topbar-sync">
          <Wifi size={14} />
          synced
        </span>
        <button
          type="button"
          className="icon-btn notification-btn"
          onClick={() => navigate("/alerts")}
          aria-label="Open alerts"
        >
          <Bell size={18} />
          {openAlerts > 0 && <span className="notification-badge">{openAlerts}</span>}
        </button>
        <button
          type="button"
          className="topbar-user"
          onClick={() => navigate("/alerts")}
          aria-label="Operator profile"
        >
          <span className="avatar avatar--sm">{initials}</span>
          <span className="topbar-user-copy">
            <strong>{user?.full_name || "Operator"}</strong>
            <span>{user?.role}</span>
          </span>
        </button>
      </div>
    </header>
  );
}
