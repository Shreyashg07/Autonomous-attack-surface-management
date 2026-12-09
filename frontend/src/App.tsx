import type { ReactNode } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/AppShell";
import { Logo } from "./components/Logo";
import { ToastProvider } from "./components/Toast";
import { AuthProvider, useAuth } from "./lib/auth";
import { Alerts } from "./pages/Alerts";
import { Assets } from "./pages/Assets";
import { AttackSurfacePage as AttackSurface } from "./pages/AttackSurface";
import { History } from "./pages/History";
import { LiveScans } from "./pages/LiveScans";
import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { ThreatIntel } from "./pages/ThreatIntel";

function BootScreen() {
  return (
    <div className="boot-screen">
      <div className="boot-grid" />
      <div className="boot-mark">
        <Logo />
        <div className="boot-bar"><span /></div>
        <p className="mono">INITIALIZING ATTACK SURFACE GRAPH…</p>
      </div>
    </div>
  );
}

function Protected({ children }: { children: ReactNode }) {
  const { user, ready } = useAuth();
  if (!ready) return <BootScreen />;
  if (!user) return <Navigate to="/login" replace />;
  return <AppShell>{children}</AppShell>;
}

function LoginGate() {
  const { user, ready } = useAuth();
  if (!ready) return <BootScreen />;
  if (user) return <Navigate to="/" replace />;
  return <Login />;
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginGate />} />
      <Route path="/" element={<Protected><Overview /></Protected>} />
      <Route path="/attack-surface" element={<Protected><AttackSurface /></Protected>} />
      <Route path="/threat-intel" element={<Protected><ThreatIntel /></Protected>} />
      <Route path="/scans" element={<Protected><LiveScans /></Protected>} />
      <Route path="/history" element={<Protected><History /></Protected>} />
      <Route path="/assets" element={<Protected><Assets /></Protected>} />
      <Route path="/alerts" element={<Protected><Alerts /></Protected>} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <ToastProvider>
          <AppRoutes />
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
