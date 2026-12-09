import { useEffect, useState, type FormEvent } from "react";
import {
  ArrowRight,
  Fingerprint,
  FlaskConical,
  LockKeyhole,
  Radio,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Logo } from "../components/Logo";

export function Login() {
  const { login, enterDemo } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [backend, setBackend] = useState<"checking" | "online" | "offline">("checking");

  useEffect(() => {
    let active = true;
    api
      .health()
      .then(() => {
        if (active) setBackend("online");
      })
      .catch(() => {
        if (active) setBackend("offline");
      });
    return () => {
      active = false;
    };
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(email, password);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-page">
      <section className="login-visual">
        <div className="login-visual-top">
          <Logo />
          <span className="login-build">BUILD 0.1.0 / OPS</span>
        </div>

        <div className="login-copy">
          <div className="eyebrow">
            <span className="eyebrow-line" />
            ATTACK SURFACE INTELLIGENCE
          </div>
          <h1>
            See the surface
            <br />
            <em>before they do.</em>
          </h1>
          <p>
            Continuous discovery, exposure correlation and risk prioritization for the
            infrastructure you are authorized to defend.
          </p>
          <div className="login-features">
            <span>
              <Radio size={14} /> Live discovery
            </span>
            <span>
              <Fingerprint size={14} /> Risk correlation
            </span>
            <span>
              <ShieldCheck size={14} /> KEV-aware triage
            </span>
          </div>
        </div>

        <div className="radar" aria-hidden="true">
          <div className="radar-ring radar-ring--1" />
          <div className="radar-ring radar-ring--2" />
          <div className="radar-ring radar-ring--3" />
          <div className="radar-cross radar-cross--x" />
          <div className="radar-cross radar-cross--y" />
          <div className="radar-sweep" />
          <span className="radar-node radar-node--1" />
          <span className="radar-node radar-node--2" />
          <span className="radar-node radar-node--3" />
          <span className="radar-node radar-node--4" />
          <span className="radar-label radar-label--1">api / 443</span>
          <span className="radar-label radar-label--2">vpn / 8443</span>
          <span className="radar-label radar-label--3">cve-2024-3400</span>
        </div>

        <div className="login-terminal">
          <div className="terminal-head">
            <span />
            <span />
            <span />
            <small>sensor_mesh.log</small>
          </div>
          <div className="terminal-body">
            <p>
              <span>03:14:22</span> discovery cycle started <b>domain=aegis-dynamics.com</b>
            </p>
            <p>
              <span>03:14:29</span> 42 candidates → 11 resolved hosts
            </p>
            <p className="terminal-alert">
              <span>03:14:31</span> critical exposure matched <b>CVE-2024-3400</b>
            </p>
            <p>
              <span>03:14:32</span> risk recomputed <b>P0</b> <i className="cursor" />
            </p>
          </div>
        </div>

        <div className="login-visual-foot">
          <span>
            <Terminal size={13} /> AUTHORIZED SECURITY OPERATIONS ONLY
          </span>
          <span>UTC / {new Date().toISOString().slice(0, 10)}</span>
        </div>
      </section>

      <section className="login-panel">
        <div className="login-card">
          <div className="login-card-head">
            <div className="login-kicker">
              <span className={`status-light ${backend === "online" ? "is-online" : ""}`} />
              {backend === "online" ? "CONTROL PLANE REACHABLE" : backend === "offline" ? "CONTROL PLANE OFFLINE" : "CHECKING CONTROL PLANE"}
            </div>
            <h2>Operator access</h2>
            <p>Authenticate to enter the AegisASM command console.</p>
          </div>

          <form onSubmit={submit} className="login-form">
            <label>
              <span>Email address</span>
              <div className="input-shell">
                <LockKeyhole size={15} />
                <input
                  type="email"
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                  placeholder="operator@aegisasm.com"
                  autoComplete="email"
                  required
                />
              </div>
            </label>
            <label>
              <span>Password</span>
              <div className="input-shell">
                <LockKeyhole size={15} />
                <input
                  type="password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  placeholder="••••••••••••"
                  autoComplete="current-password"
                  required
                />
              </div>
            </label>

            {error && <div className="login-error">{error}</div>}

            <button type="submit" className="btn btn--primary btn--lg login-submit" disabled={submitting}>
              {submitting ? "Authenticating…" : "Enter console"}
              <ArrowRight size={16} />
            </button>
          </form>

          <div className="login-divider">
            <span>or</span>
          </div>

          <button type="button" className="btn btn--secondary btn--lg login-demo" onClick={enterDemo}>
            <FlaskConical size={16} />
            Explore demo environment
          </button>
          <p className="login-note">
            Demo mode loads synthetic telemetry so you can inspect every console view without a
            backend.
          </p>

          <div className="login-card-foot">
            <span>Default dev seed</span>
            <code>admin@aegisasm.com</code>
          </div>
        </div>

        <div className="login-panel-foot">
          <span>© 2026 AegisASM</span>
          <span>SECURE CONSOLE / TLS 1.3</span>
        </div>
      </section>
    </div>
  );
}
