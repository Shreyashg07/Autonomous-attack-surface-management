import {
  Activity,
  BellRing,
  ChevronRight,
  History,
  LayoutDashboard,
  LogOut,
  Network,
  Radar,
  Server,
  ShieldCheck,
  X,
} from "lucide-react";
import { NavLink } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { Logo } from "./Logo";

const navItems = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/attack-surface", label: "Attack Surface", icon: Network },
  { to: "/threat-intel", label: "Threat Intel", icon: Radar },
  { to: "/scans", label: "Live Scans", icon: Activity },
  { to: "/history", label: "History", icon: History },
  { to: "/assets", label: "Assets", icon: Server },
  { to: "/alerts", label: "Alerts", icon: BellRing, badge: true },
];

export function Sidebar({
  open,
  onClose,
  openAlerts,
  domainCount,
}: {
  open: boolean;
  onClose: () => void;
  openAlerts: number;
  domainCount: number;
}) {
  const { user, demo, logout } = useAuth();
  const initials = (user?.full_name || user?.email || "OP")
    .split(/[\s@.]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase())
    .join("");

  return (
    <>
      <div className={`sidebar-scrim ${open ? "is-open" : ""}`} onClick={onClose} />
      <aside className={`sidebar ${open ? "is-open" : ""}`}>
        <div className="sidebar-head">
          <Logo />
          <button type="button" className="icon-btn sidebar-close" onClick={onClose} aria-label="Close navigation">
            <X size={18} />
          </button>
        </div>

        <div className="sidebar-section-label">OPERATIONS</div>
        <nav className="sidebar-nav">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) => `nav-item ${isActive ? "is-active" : ""}`}
              onClick={onClose}
            >
              <span className="nav-icon">
                <item.icon size={17} />
              </span>
              <span>{item.label}</span>
              {item.badge && openAlerts > 0 ? (
                <span className="nav-badge">{openAlerts}</span>
              ) : (
                <ChevronRight className="nav-chevron" size={14} />
              )}
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-spacer" />

        <div className={`sensor-card ${demo ? "sensor-card--demo" : ""}`}>
          <div className="sensor-head">
            <span className="sensor-pulse" />
            <span>{demo ? "DEMO TELEMETRY" : "SENSOR MESH ONLINE"}</span>
          </div>
          <div className="sensor-bars" aria-hidden="true">
            {Array.from({ length: 12 }).map((_, index) => (
              <span key={index} style={{ animationDelay: `${index * 110}ms` }} />
            ))}
          </div>
          <div className="sensor-meta">
            <span>{domainCount} {domainCount === 1 ? "domain" : "domains"}</span>
            <span className="sensor-sep">/</span>
            <span>tls 1.3</span>
          </div>
        </div>

        <div className="sidebar-user">
          <div className="avatar">{initials}</div>
          <div className="sidebar-user-copy">
            <strong>{user?.full_name || user?.email}</strong>
            <span>{demo ? "Simulated operator" : user?.role}</span>
          </div>
          <button type="button" className="icon-btn" onClick={logout} aria-label="Sign out">
            <LogOut size={16} />
          </button>
        </div>

        <div className="sidebar-foot">
          <ShieldCheck size={13} />
          <span>AUTHORIZED USE ONLY</span>
          <span className="version">v0.1</span>
        </div>
      </aside>
    </>
  );
}
