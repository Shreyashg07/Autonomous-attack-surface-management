import {
  useEffect,
  type ButtonHTMLAttributes,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import {
  ArrowUpRight,
  LoaderCircle,
  ShieldAlert,
  X,
  type LucideIcon,
} from "lucide-react";
import { riskColor, severityColor, titleCase } from "../lib/format";

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
  meta,
}: {
  eyebrow: string;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  meta?: ReactNode;
}) {
  return (
    <header className="page-header reveal">
      <div className="page-header-copy">
        <div className="eyebrow">
          <span className="eyebrow-line" />
          {eyebrow}
        </div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
        {meta && <div className="page-meta">{meta}</div>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function Panel({
  children,
  className = "",
  accent = false,
  glow = false,
}: {
  children: ReactNode;
  className?: string;
  accent?: boolean;
  glow?: boolean;
}) {
  return (
    <section
      className={`panel ${accent ? "panel--accent" : ""} ${glow ? "panel--glow" : ""} ${className}`}
    >
      {children}
    </section>
  );
}

export function PanelHeader({
  eyebrow,
  title,
  subtitle,
  actions,
  icon: Icon,
}: {
  eyebrow?: string;
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  icon?: LucideIcon;
}) {
  return (
    <div className="panel-header">
      <div className="panel-heading">
        {Icon && (
          <span className="panel-icon">
            <Icon size={17} />
          </span>
        )}
        <div>
          {eyebrow && <span className="panel-eyebrow">{eyebrow}</span>}
          <h2>{title}</h2>
          {subtitle && <p>{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="panel-actions">{actions}</div>}
    </div>
  );
}

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "icon";

export function Button({
  children,
  variant = "secondary",
  size = "md",
  icon: Icon,
  loading = false,
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: "sm" | "md" | "lg";
  icon?: LucideIcon;
  loading?: boolean;
}) {
  return (
    <button
      {...props}
      type="button"
      className={`btn btn--${variant} btn--${size} ${className}`}
      disabled={loading || props.disabled}
    >
      {loading ? <LoaderCircle className="spin" size={16} /> : Icon && <Icon size={16} />}
      {children}
    </button>
  );
}

export function Badge({
  children,
  tone = "neutral",
  dot = false,
  className = "",
}: {
  children: ReactNode;
  tone?: string;
  dot?: boolean;
  className?: string;
}) {
  return (
    <span className={`badge badge--${tone} ${className}`}>
      {dot && <span className="badge-dot" />}
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span className={`severity severity--${severity}`}>
      <span className="severity-mark" style={{ background: severityColor(severity) }} />
      {titleCase(severity)}
    </span>
  );
}

export function PriorityBadge({ priority }: { priority: string | null | undefined }) {
  if (!priority) return <span className="muted">—</span>;
  return (
    <span
      className="priority"
      style={{
        color: riskColor(priority),
        borderColor: `color-mix(in srgb, ${riskColor(priority)} 35%, transparent)`,
      }}
    >
      {priority}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const tone =
    status === "active" || status === "completed" || status === "ok" || status === "resolved"
      ? "success"
      : status === "running" || status === "queued" || status === "acknowledged"
        ? "warning"
        : status === "failed" || status === "missing" || status === "cancelled"
          ? "danger"
          : "neutral";
  return (
    <Badge tone={tone} dot>
      {titleCase(status)}
    </Badge>
  );
}

export function RiskMeter({
  score,
  priority,
  compact = false,
}: {
  score: number;
  priority?: string | null;
  compact?: boolean;
}) {
  const color = riskColor(priority);
  return (
    <div className={`risk-meter ${compact ? "risk-meter--compact" : ""}`}>
      <div className="risk-meter-top">
        <span className="risk-score" style={{ color }}>
          {Math.round(score)}
        </span>
        {priority && (
          <span
            className="risk-priority"
            style={{ color, borderColor: `color-mix(in srgb, ${color} 35%, transparent)` }}
          >
            {priority}
          </span>
        )}
      </div>
      <div className="risk-track">
        <span style={{ width: `${Math.max(3, Math.min(100, score))}%`, background: color }} />
      </div>
    </div>
  );
}

export function ProgressBar({
  value,
  tone = "red",
  animated = false,
}: {
  value: number;
  tone?: "red" | "green" | "amber" | "muted";
  animated?: boolean;
}) {
  return (
    <div className={`progress progress--${tone} ${animated ? "progress--animated" : ""}`}>
      <span style={{ width: `${Math.max(0, Math.min(100, value))}%` }} />
    </div>
  );
}

export function EmptyState({
  icon: Icon = ShieldAlert,
  title,
  description,
  action,
}: {
  icon?: LucideIcon;
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <span className="empty-icon">
        <Icon size={22} />
      </span>
      <strong>{title}</strong>
      {description && <p>{description}</p>}
      {action}
    </div>
  );
}

export function LoadingState({ rows = 4 }: { rows?: number }) {
  return (
    <div className="loading-stack" aria-label="Loading">
      {Array.from({ length: rows }).map((_, index) => (
        <div key={index} className="skeleton" style={{ animationDelay: `${index * 90}ms` }} />
      ))}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="error-state">
      <span className="error-icon">
        <ShieldAlert size={20} />
      </span>
      <div>
        <strong>Telemetry unavailable</strong>
        <p>{message}</p>
      </div>
      {onRetry && (
        <Button size="sm" onClick={onRetry} icon={ArrowUpRight}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function Tabs<T extends string>({
  tabs,
  active,
  onChange,
}: {
  tabs: { id: T; label: string; count?: number }[];
  active: T;
  onChange: (id: T) => void;
}) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          aria-selected={active === tab.id}
          className={`tab ${active === tab.id ? "tab--active" : ""}`}
          onClick={() => onChange(tab.id)}
        >
          {tab.label}
          {tab.count !== undefined && <span className="tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  children,
  footer,
  width = 520,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    document.body.classList.add("modal-open");
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.classList.remove("modal-open");
      window.removeEventListener("keydown", onKey);
    };
  }, [open, onClose]);

  if (!open) return null;

  return createPortal(
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div
        className="modal"
        style={{ maxWidth: width }}
        onMouseDown={(event) => event.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-label={title}
      >
        <div className="modal-head">
          <div>
            <span className="panel-eyebrow">OPERATOR ACTION</span>
            <h2>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
            <X size={17} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-footer">{footer}</div>}
      </div>
    </div>,
    document.body,
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd>{children}</kbd>;
}
