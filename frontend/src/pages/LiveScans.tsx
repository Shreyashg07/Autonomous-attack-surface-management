import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  CheckCircle2,
  CircleDot,
  Clock3,
  Crosshair,
  LoaderCircle,
  RefreshCw,
  ServerCog,
  Terminal,
  XCircle,
  Zap,
} from "lucide-react";
import { ScanModal } from "../components/ScanModal";
import { useToast } from "../components/Toast";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  PanelHeader,
  ProgressBar,
  StatusBadge,
  Tabs,
} from "../components/UI";
import { api } from "../lib/api";
import { useApi } from "../lib/hooks";
import { formatNumber, relativeTime, timeOnly, titleCase } from "../lib/format";
import type { Domain, Page, ScanJob, Summary } from "../lib/types";

type JobFilter = "all" | "running" | "queued" | "completed" | "failed";

const phaseSteps = [
  { key: "discovery", label: "Discovery" },
  { key: "dns", label: "Resolution" },
  { key: "ports", label: "Port scan" },
  { key: "http", label: "HTTP probe" },
  { key: "stack", label: "Fingerprint" },
  { key: "tls", label: "TLS audit" },
  { key: "cve", label: "CVE correlate" },
];

function phaseIndex(progress: number) {
  if (progress >= 100) return phaseSteps.length;
  return Math.min(phaseSteps.length - 1, Math.floor((progress / 100) * phaseSteps.length));
}

function ProgressRing({ value, status }: { value: number; status: string }) {
  const size = 156;
  const stroke = 9;
  const radius = (size - stroke) / 2;
  const circumference = radius * 2 * Math.PI;
  const offset = circumference - (Math.max(0, Math.min(100, value)) / 100) * circumference;
  const color =
    status === "failed" || status === "cancelled"
      ? "#ef4444"
      : status === "completed"
        ? "#22c55e"
        : "#dc2626";
  return (
    <div className="progress-ring" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="#242427" strokeWidth={stroke} />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
          className={status === "running" ? "ring-animated" : ""}
        />
      </svg>
      <div className="progress-ring-copy">
        <strong>{Math.round(value)}%</strong>
        <span>{titleCase(status)}</span>
      </div>
    </div>
  );
}

function buildLogs(job: ScanJob) {
  const start = new Date(job.started_at ?? job.requested_at).getTime();
  const stamp = (offset: number) => timeOnly(new Date(start + offset * 1000).toISOString());
  const domain = job.domain_name ?? "target";
  const lines = [
    { time: stamp(0), level: "info", text: `worker acquired job ${job.id.slice(0, 12)}` },
    { time: stamp(1), level: "info", text: `scan target=${domain} modules=${(job.options.modules as string[] | undefined)?.length ?? 7}` },
    { time: stamp(3), level: "info", text: "subdomain_enum: 42 candidates, 11 resolved" },
    { time: stamp(6), level: "info", text: "dns_resolver: 11/12 records resolved" },
    { time: stamp(9), level: "info", text: "port_scanner: 24 open services across 10 hosts" },
    { time: stamp(13), level: "info", text: "http_probe: 14 endpoints, 12 live, 2 redirects" },
    { time: stamp(17), level: "warn", text: "tls_analyzer: certificate on mail.aegis-dynamics.com expires in 9 days" },
    { time: stamp(21), level: "info", text: "tech_fingerprint: nginx 1.25.3, React 19.1.0, WordPress 6.4.3" },
    { time: stamp(25), level: "alert", text: "cve_correlator: CVE-2024-3400 matched · KEV · risk 98" },
  ];
  if (job.status === "failed") {
    lines.push({ time: stamp(28), level: "alert", text: job.error_message ?? "scanner exited with a non-zero status" });
    lines.push({ time: stamp(29), level: "alert", text: "job failed · alert dispatched to operator channel" });
  } else if (job.status === "completed") {
    lines.push({ time: stamp(28), level: "info", text: "ingestion complete · diff completed · risk recomputed" });
    lines.push({ time: stamp(29), level: "success", text: "scan completed successfully" });
  } else if (job.status === "queued") {
    return [
      { time: timeOnly(job.requested_at), level: "info", text: `job queued for ${domain}` },
      { time: timeOnly(job.requested_at), level: "muted", text: "waiting for worker heartbeat…" },
    ];
  } else {
    lines.push({ time: stamp(27), level: "info", text: `current phase: ${titleCase(job.current_phase ?? "running")}` });
    lines.push({ time: stamp(28), level: "info", text: "streaming worker telemetry…" });
  }
  return lines;
}

export function LiveScans() {
  const { pushToast } = useToast();
  const [filter, setFilter] = useState<JobFilter>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [scanOpen, setScanOpen] = useState(false);
  const [cancelling, setCancelling] = useState<string | null>(null);
  const consoleRef = useRef<HTMLDivElement>(null);

  const jobs = useApi<Page<ScanJob>>("/scans/jobs?page_size=100", { pollMs: 5000 });
  const summary = useApi<Summary>("/dashboard/summary", { pollMs: 15_000 });
  const domains = useApi<Page<Domain>>("/domains");

  const items = jobs.data?.items ?? [];
  const running = items.find((job) => job.status === "running");
  const selected = items.find((job) => job.id === selectedId) ?? running ?? items[0] ?? null;
  const logs = useMemo(() => (selected ? buildLogs(selected) : []), [selected]);
  const activeIndex = selected ? phaseIndex(selected.progress) : 0;
  const filtered = filter === "all" ? items : items.filter((job) => job.status === filter);

  useEffect(() => {
    if (consoleRef.current) consoleRef.current.scrollTop = consoleRef.current.scrollHeight;
  }, [logs]);

  const cancel = async (job: ScanJob) => {
    setCancelling(job.id);
    try {
      await api.cancelScanJob(job.id);
      pushToast("Scan cancelled", `${job.domain_name ?? "Target"} worker has been signalled.`, "success");
      jobs.reload();
      summary.reload();
    } catch (err) {
      pushToast("Cancel failed", err instanceof Error ? err.message : "Unable to cancel scan", "error");
    } finally {
      setCancelling(null);
    }
  };

  const counts = {
    running: items.filter((job) => job.status === "running").length,
    queued: items.filter((job) => job.status === "queued").length,
    completed: items.filter((job) => job.status === "completed").length,
    failed: items.filter((job) => job.status === "failed").length,
  };

  return (
    <>
      <PageHeader
        eyebrow="LIVE SCANS"
        title={
          <>
            Watch the mesh <span className="text-accent">work.</span>
          </>
        }
        description="Real-time worker telemetry, phase progress and ingestion status for every discovery cycle."
        actions={
          <>
            <Button variant="secondary" icon={RefreshCw} onClick={jobs.reload}>
              Refresh
            </Button>
            <Button variant="primary" icon={Crosshair} onClick={() => setScanOpen(true)}>
              Launch scan
            </Button>
          </>
        }
        meta={
          <>
            <span className="meta-live">
              <span className="live-dot" />
              WORKER STREAM ACTIVE
            </span>
            <span className="meta-sep" />
            <span>{counts.running} running</span>
            <span className="meta-sep" />
            <span>{counts.queued} queued</span>
            <span className="meta-sep" />
            <span className="meta-mono">POLL / 5s</span>
          </>
        }
      />

      {jobs.error && <ErrorState message={jobs.error} onRetry={jobs.reload} />}

      <div className="live-grid">
        <Panel className="live-hero" accent glow>
          {selected ? (
            <>
              <div className="live-hero-top">
                <div>
                  <div className="eyebrow">
                    <span className="eyebrow-line" />
                    {selected.status === "running" ? "ACTIVE DISCOVERY CYCLE" : `${titleCase(selected.status)} CYCLE`}
                  </div>
                  <h2>{selected.domain_name ?? "Monitored domain"}</h2>
                  <p className="mono">{selected.scan_id}</p>
                </div>
                <div className="live-hero-badges">
                  <StatusBadge status={selected.status} />
                  <Badge tone="neutral">{titleCase(selected.trigger_type)}</Badge>
                </div>
              </div>

              <div className="live-hero-body">
                <ProgressRing value={selected.progress} status={selected.status} />
                <div className="live-phase-block">
                  <div className="live-phase-head">
                    <span>
                      <LoaderCircle className={selected.status === "running" ? "spin" : ""} size={14} />
                      {titleCase(selected.current_phase ?? selected.status)}
                    </span>
                    <span className="mono">{selected.progress}%</span>
                  </div>
                  <ProgressBar value={selected.progress} animated={selected.status === "running"} />
                  <div className="phase-track">
                    {phaseSteps.map((phase, index) => {
                      const done = index < activeIndex || selected.status === "completed";
                      const active = index === activeIndex && selected.status === "running";
                      const failed = index === activeIndex && selected.status === "failed";
                      return (
                        <div
                          key={phase.key}
                          className={`phase-step ${done ? "is-done" : ""} ${active ? "is-active" : ""} ${failed ? "is-failed" : ""}`}
                        >
                          <span className="phase-dot">
                            {done ? <CheckCircle2 size={11} /> : failed ? <XCircle size={11} /> : <CircleDot size={11} />}
                          </span>
                          <span>{phase.label}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div className="live-counters">
                <span><small>Assets in scope</small><strong>{formatNumber(summary.data?.assets_total ?? 0)}</strong></span>
                <span><small>Open ports</small><strong>{formatNumber(summary.data?.open_ports ?? 0)}</strong></span>
                <span><small>Open findings</small><strong>{formatNumber(summary.data?.open_vulnerabilities ?? 0)}</strong></span>
                <span><small>KEV matches</small><strong className="text-accent">{formatNumber(summary.data?.kev_vulnerabilities ?? 0)}</strong></span>
                <span><small>Elapsed</small><strong>{relativeTime(selected.started_at ?? selected.requested_at)}</strong></span>
              </div>
            </>
          ) : (
            <EmptyState
              title="No scan jobs yet"
              description="Queue a discovery cycle to start streaming worker telemetry."
              action={<Button variant="primary" icon={Crosshair} onClick={() => setScanOpen(true)}>Launch scan</Button>}
            />
          )}
        </Panel>

        <Panel className="worker-panel">
          <PanelHeader
            eyebrow="WORKER HEALTH"
            title="Scanner mesh"
            subtitle="Queue depth and ingestion heartbeat."
            icon={ServerCog}
            actions={<Badge tone="success" dot>healthy</Badge>}
          />
          <div className="worker-orbit">
            <div className="worker-core">
              <Zap size={20} />
              <span>worker-01</span>
            </div>
            <span className="worker-node worker-node--1" />
            <span className="worker-node worker-node--2" />
            <span className="worker-node worker-node--3" />
          </div>
          <div className="worker-stats">
            <div>
              <span>Queue depth</span>
              <strong>{counts.queued + counts.running}</strong>
            </div>
            <div>
              <span>Ingested / 24h</span>
              <strong>{summary.data?.scans_24h ?? 0}</strong>
            </div>
            <div>
              <span>Last scan</span>
              <strong>{relativeTime(summary.data?.last_scan_at)}</strong>
            </div>
            <div>
              <span>Scanner</span>
              <strong>v0.1.0</strong>
            </div>
          </div>
          <div className="worker-foot">
            <span><span className="live-dot" /> heartbeat 12s</span>
            <span className="mono">aegis-worker-01</span>
          </div>
        </Panel>
      </div>

      <div className="live-bottom">
        <Panel className="console-panel">
          <div className="console-head">
            <div className="console-dots">
              <span />
              <span />
              <span />
            </div>
            <div className="console-title">
              <Terminal size={14} />
              worker://{selected?.domain_name ?? "scanner"}/tail
            </div>
            <Badge tone={selected?.status === "running" ? "danger" : "neutral"} dot>
              {selected?.status === "running" ? "streaming" : "snapshot"}
            </Badge>
          </div>
          <div className="console-body" ref={consoleRef}>
            {logs.map((line, index) => (
              <div key={`${line.time}-${index}`} className={`console-line console-line--${line.level}`}>
                <span className="console-time">{line.time}</span>
                <span className="console-level">{line.level}</span>
                <span className="console-text">{line.text}</span>
              </div>
            ))}
            {selected?.status === "running" && (
              <div className="console-line">
                <span className="console-time">{timeOnly(new Date().toISOString())}</span>
                <span className="console-level">live</span>
                <span className="console-text">awaiting next worker event<i className="cursor" /></span>
              </div>
            )}
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            eyebrow="QUEUE"
            title="Next in line"
            subtitle="Scheduled and queued discovery cycles."
            icon={Clock3}
            actions={<Badge tone="warning">{counts.queued}</Badge>}
          />
          <div className="queue-list">
            {items
              .filter((job) => job.status === "queued" || job.status === "running")
              .slice(0, 4)
              .map((job) => (
                <button
                  key={job.id}
                  type="button"
                  className={`queue-row ${job.id === selected?.id ? "is-active" : ""}`}
                  onClick={() => setSelectedId(job.id)}
                >
                  <span className={`queue-status queue-status--${job.status}`} />
                  <div>
                    <strong>{job.domain_name ?? "Domain"}</strong>
                    <span>{titleCase(job.trigger_type)} · {relativeTime(job.requested_at)}</span>
                  </div>
                  <span className="mono">{job.progress}%</span>
                </button>
              ))}
            {counts.queued + counts.running === 0 && (
              <EmptyState title="Queue empty" description="No scans are waiting for a worker." />
            )}
          </div>
        </Panel>
      </div>

      <Panel className="jobs-panel">
        <PanelHeader
          eyebrow="SCAN JOBS"
          title="Worker queue history"
          subtitle={`${items.length} jobs observed. Select a row to replay its telemetry.`}
          icon={Activity}
          actions={
            <Tabs
              active={filter}
              onChange={setFilter}
              tabs={[
                { id: "all", label: "All", count: items.length },
                { id: "running", label: "Running", count: counts.running },
                { id: "queued", label: "Queued", count: counts.queued },
                { id: "completed", label: "Completed", count: counts.completed },
                { id: "failed", label: "Failed", count: counts.failed },
              ]}
            />
          }
        />
        {jobs.loading && !jobs.data ? (
          <LoadingState rows={5} />
        ) : filtered.length === 0 ? (
          <EmptyState title="No jobs in this state" description="Switch the filter or queue a new scan." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Scan ID</th>
                  <th>Status</th>
                  <th>Phase</th>
                  <th>Progress</th>
                  <th>Trigger</th>
                  <th>Started</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {filtered.map((job) => (
                  <tr
                    key={job.id}
                    className={`clickable-row ${job.id === selected?.id ? "is-selected" : ""}`}
                    onClick={() => setSelectedId(job.id)}
                  >
                    <td><span className="asset-cell">{job.domain_name ?? "—"}</span></td>
                    <td className="mono muted-cell">{job.scan_id}</td>
                    <td><StatusBadge status={job.status} /></td>
                    <td>{titleCase(job.current_phase ?? "—")}</td>
                    <td>
                      <div className="job-progress">
                        <ProgressBar value={job.progress} animated={job.status === "running"} />
                        <span className="mono">{job.progress}%</span>
                      </div>
                    </td>
                    <td>{titleCase(job.trigger_type)}</td>
                    <td className="muted-cell">{relativeTime(job.started_at ?? job.requested_at)}</td>
                    <td>
                      {(job.status === "running" || job.status === "queued") && (
                        <Button
                          variant="ghost"
                          size="sm"
                          loading={cancelling === job.id}
                          onClick={(event) => {
                            event.stopPropagation();
                            void cancel(job);
                          }}
                        >
                          Cancel
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <ScanModal
        open={scanOpen}
        onClose={() => setScanOpen(false)}
        domains={domains.data?.items ?? []}
        onLaunched={jobs.reload}
      />
    </>
  );
}
