import { useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Crosshair,
  GitCompareArrows,
  Globe2,
  Radar,
  RadioTower,
  RefreshCw,
  Server,
  ShieldAlert,
  TriangleAlert,
  Wifi,
} from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { AttackGraph } from "../components/AttackGraph";
import { AssetDrawer } from "../components/AssetDrawer";
import { ExposureBars, RiskDistribution, SeverityDonut, TrendChart } from "../components/Charts";
import { MetricCard } from "../components/MetricCard";
import { ScanModal } from "../components/ScanModal";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  PanelHeader,
  PriorityBadge,
  ProgressBar,
  RiskMeter,
  SeverityBadge,
  Tabs,
} from "../components/UI";
import { useToast } from "../components/Toast";
import { useApi } from "../lib/hooks";
import { formatNumber, relativeTime, titleCase } from "../lib/format";
import type {
  ActivityFeed,
  AttackNode,
  AttackSurface,
  Domain,
  Page,
  ScanJob,
  Summary,
  TopRisks,
  Trends,
} from "../lib/types";

type Range = "7" | "30" | "90";

const activityIcon = (type: string) => {
  if (type === "scan") return Radar;
  if (type === "alert") return ShieldAlert;
  return GitCompareArrows;
};

export function Overview() {
  const navigate = useNavigate();
  const { pushToast } = useToast();
  const [range, setRange] = useState<Range>("30");
  const [scanOpen, setScanOpen] = useState(false);
  const [selectedAsset, setSelectedAsset] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<AttackNode | null>(null);

  const summary = useApi<Summary>("/dashboard/summary", { pollMs: 45_000 });
  const trends = useApi<Trends>(`/dashboard/trends?days=${range}`);
  const topRisks = useApi<TopRisks>("/dashboard/top-risks?limit=6");
  const activity = useApi<ActivityFeed>("/dashboard/activity?limit=12", { pollMs: 30_000 });
  const domains = useApi<Page<Domain>>("/domains");
  const jobs = useApi<Page<ScanJob>>("/scans/jobs?page_size=6", { pollMs: 15_000 });

  const focusDomain = domains.data?.items[0];
  const surfacePath = focusDomain
    ? `/dashboard/attack-surface?domain_id=${focusDomain.id}&limit=30`
    : "/dashboard/attack-surface?limit=24";
  const surface = useApi<AttackSurface>(surfacePath);

  const summaryData = summary.data;
  const series = trends.data?.series ?? [];
  const runningJob = jobs.data?.items.find((job) => job.status === "running");
  const queuedJob = jobs.data?.items.find((job) => job.status === "queued");
  const lastScan = summaryData?.last_scan_at;

  const sparklines = useMemo(
    () => ({
      detected: series.length ? series.map((point) => point.detected) : undefined,
      scans: series.length ? series.map((point) => point.scans) : undefined,
    }),
    [series],
  );

  const refreshAll = () => {
    summary.reload();
    trends.reload();
    topRisks.reload();
    activity.reload();
    domains.reload();
    jobs.reload();
    surface.reload();
    pushToast("Telemetry refreshed", "The console has requested a fresh operational snapshot.", "success");
  };

  return (
    <>
      <PageHeader
        eyebrow="COMMAND OVERVIEW"
        title={
          <>
            Attack surface, <span className="text-accent">under control.</span>
          </>
        }
        description="Continuous discovery and risk correlation across every domain you are authorized to monitor."
        actions={
          <>
            <Button variant="secondary" icon={RefreshCw} onClick={refreshAll}>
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
              SENSOR MESH ONLINE
            </span>
            <span className="meta-sep" />
            <span>Last scan {relativeTime(lastScan)}</span>
            <span className="meta-sep" />
            <span>{formatNumber(summaryData?.domains ?? 0)} domains in scope</span>
            <span className="meta-sep" />
            <span className="meta-mono">RISK MODEL v1</span>
          </>
        }
      />

      {summary.error && <ErrorState message={summary.error} onRetry={summary.reload} />}

      <section className="metric-grid">
        <MetricCard
          label="Monitored domains"
          value={summaryData?.domains ?? 0}
          sublabel={`${domains.data?.items.filter((domain) => domain.monitoring_enabled).length ?? 0} actively scheduled`}
          icon={Globe2}
          color="#f97316"
          sparkline={sparklines.scans}
          delay={0}
          onClick={() => navigate("/attack-surface")}
        />
        <MetricCard
          label="Discovered assets"
          value={summaryData?.assets_total ?? 0}
          sublabel={`${summaryData?.assets_new_24h ?? 0} new in 24h`}
          icon={Server}
          color="#e4e4e7"
          sparkline={sparklines.scans}
          delay={55}
          onClick={() => navigate("/assets")}
        />
        <MetricCard
          label="Active hosts"
          value={summaryData?.assets_active ?? 0}
          sublabel={`${Math.max(0, (summaryData?.assets_total ?? 0) - (summaryData?.assets_active ?? 0))} missing / stale`}
          icon={Wifi}
          color="#38bdf8"
          sparkline={sparklines.scans}
          delay={110}
          onClick={() => navigate("/assets?status=active")}
        />
        <MetricCard
          label="Open ports"
          value={summaryData?.open_ports ?? 0}
          sublabel="service + TLS surface"
          icon={RadioTower}
          color="#a78bfa"
          sparkline={sparklines.scans}
          delay={165}
          onClick={() => navigate("/assets")}
        />
        <MetricCard
          label="Open vulnerabilities"
          value={summaryData?.open_vulnerabilities ?? 0}
          sublabel={`${summaryData?.vulnerabilities_total ?? 0} lifetime findings`}
          icon={ShieldAlert}
          color="#ef4444"
          sparkline={sparklines.detected}
          delay={220}
          onClick={() => navigate("/threat-intel")}
        />
        <MetricCard
          label="Critical / high"
          value={(summaryData?.critical_vulnerabilities ?? 0) + (summaryData?.high_vulnerabilities ?? 0)}
          sublabel={`${summaryData?.critical_vulnerabilities ?? 0} critical · ${summaryData?.high_vulnerabilities ?? 0} high`}
          icon={TriangleAlert}
          color="#dc2626"
          sparkline={sparklines.detected}
          delay={275}
          onClick={() => navigate("/threat-intel")}
        />
      </section>

      <div className="dashboard-grid dashboard-grid--main">
        <Panel className="span-2" accent>
          <PanelHeader
            eyebrow="THREAT VELOCITY"
            title="Findings over time"
            subtitle="Detected versus resolved vulnerabilities across the selected window."
            icon={Activity}
            actions={
              <Tabs
                active={range}
                onChange={setRange}
                tabs={[
                  { id: "7", label: "7D" },
                  { id: "30", label: "30D" },
                  { id: "90", label: "90D" },
                ]}
              />
            }
          />
          <div className="trend-stats">
            <div>
              <span>Detected</span>
              <strong>{formatNumber(series.reduce((sum, point) => sum + point.detected, 0))}</strong>
            </div>
            <div>
              <span>Resolved</span>
              <strong className="text-green">
                {formatNumber(series.reduce((sum, point) => sum + point.resolved, 0))}
              </strong>
            </div>
            <div>
              <span>Scans</span>
              <strong>{formatNumber(series.reduce((sum, point) => sum + point.scans, 0))}</strong>
            </div>
            <span className="trend-legend">
              <i className="legend-line legend-line--red" /> detected
              <i className="legend-line legend-line--green" /> resolved
            </span>
          </div>
          {trends.loading && !trends.data ? (
            <LoadingState rows={5} />
          ) : (
            <TrendChart series={series} height={300} />
          )}
        </Panel>

        <Panel>
          <PanelHeader
            eyebrow="RISK POSTURE"
            title="Exposure composition"
            subtitle="Open findings by severity and asset priority."
            icon={ShieldAlert}
          />
          {summaryData ? (
            <>
              <SeverityDonut summary={summaryData} />
              <div className="panel-divider" />
              <div className="subhead-row">
                <span>Asset risk priorities</span>
                <Link to="/assets">inventory <ArrowUpRight size={12} /></Link>
              </div>
              <RiskDistribution priorities={summaryData.asset_risk_priorities} />
              <div className="panel-divider" />
              <div className="subhead-row">
                <span>Exposure split</span>
              </div>
              <ExposureBars distribution={summaryData.exposure_distribution} />
            </>
          ) : (
            <LoadingState rows={5} />
          )}
        </Panel>
      </div>

      <div className="dashboard-grid dashboard-grid--surface">
        <Panel className="span-2 panel--graph" glow>
          <PanelHeader
            eyebrow="LIVE ATTACK MAP"
            title={focusDomain ? focusDomain.name : "Attack surface graph"}
            subtitle="Domain → host → service relationships. Newly discovered assets pulse red."
            icon={Globe2}
            actions={
              <Link to="/attack-surface" className="text-link">
                Open full map <ArrowRight size={13} />
              </Link>
            }
          />
          {surface.data ? (
            <div className="graph-stage">
              <AttackGraph
                surface={surface.data}
                height={400}
                compact
                selectedId={selectedNode?.id ?? null}
                onSelect={(node) => {
                  setSelectedNode(node);
                  if (node?.type === "asset" && node.asset_id) setSelectedAsset(node.asset_id);
                }}
              />
              <div className="graph-overlay-stats">
                <span>
                  <strong>{surface.data.stats.assets}</strong> hosts
                </span>
                <span>
                  <strong>{surface.data.stats.ips}</strong> IPs
                </span>
                <span>
                  <strong>{surface.data.stats.services}</strong> services
                </span>
                <span className="text-accent">
                  <strong>{surface.data.stats.new_assets}</strong> new
                </span>
              </div>
              <div className="graph-legend">
                <span><i className="graph-dot graph-dot--domain" /> domain</span>
                <span><i className="graph-dot graph-dot--asset" /> host</span>
                <span><i className="graph-dot graph-dot--ip" /> IP</span>
                <span><i className="graph-dot graph-dot--service" /> service</span>
              </div>
            </div>
          ) : surface.error ? (
            <ErrorState message={surface.error} onRetry={surface.reload} />
          ) : (
            <LoadingState rows={4} />
          )}
        </Panel>

        <Panel>
          <PanelHeader
            eyebrow="PRIORITY TARGETS"
            title="Highest risk assets"
            subtitle="Composite score after exposure and KEV weighting."
            icon={Crosshair}
            actions={
              <Link to="/assets" className="text-link">
                View all <ArrowRight size={13} />
              </Link>
            }
          />
          {topRisks.loading && !topRisks.data ? (
            <LoadingState rows={5} />
          ) : (
            <div className="target-list">
              {(topRisks.data?.assets ?? []).slice(0, 5).map((asset, index) => (
                <button
                  key={asset.id}
                  type="button"
                  className="target-row"
                  onClick={() => setSelectedAsset(asset.id)}
                >
                  <span className="target-rank">{String(index + 1).padStart(2, "0")}</span>
                  <div className="target-copy">
                    <strong>{asset.hostname}</strong>
                    <span>
                      {asset.exposure === "internet" ? "Internet" : "Internal"} · {titleCase(asset.criticality)}
                    </span>
                  </div>
                  <RiskMeter score={asset.risk_score} priority={asset.risk_priority} compact />
                </button>
              ))}
              {!topRisks.loading && (topRisks.data?.assets.length ?? 0) === 0 && (
                <EmptyState title="No active assets" description="Run a scan to establish a baseline." />
              )}
            </div>
          )}
        </Panel>
      </div>

      <div className="dashboard-grid dashboard-grid--lower">
        <Panel>
          <PanelHeader
            eyebrow="OPERATIONS"
            title={runningJob ? "Scan in progress" : "Scan pipeline"}
            subtitle={runningJob ? `${runningJob.domain_name ?? focusDomain?.name ?? "Domain"} · ${relativeTime(runningJob.started_at)}` : "No active scan. The sensor mesh is idle."}
            icon={Radar}
            actions={
              runningJob ? (
                <Badge tone="danger" dot>live</Badge>
              ) : queuedJob ? (
                <Badge tone="warning" dot>queued</Badge>
              ) : (
                <Badge tone="success" dot>ready</Badge>
              )
            }
          />
          {runningJob ? (
            <div className="scan-card">
              <div className="scan-card-top">
                <span className="scan-id mono">{runningJob.scan_id}</span>
                <span className="scan-phase">{titleCase(runningJob.current_phase ?? "running")}</span>
              </div>
              <div className="scan-progress-line">
                <ProgressBar value={runningJob.progress} animated />
                <strong>{runningJob.progress}%</strong>
              </div>
              <div className="scan-meta-grid">
                <span>
                  <small>Progress</small>
                  {runningJob.progress}%
                </span>
                <span>
                  <small>Attempt</small>
                  {runningJob.attempt}
                </span>
                <span>
                  <small>Trigger</small>
                  {titleCase(runningJob.trigger_type)}
                </span>
                <span>
                  <small>Elapsed</small>
                  {relativeTime(runningJob.started_at)}
                </span>
              </div>
              <Link to="/scans" className="scan-link">
                Open live console <ArrowRight size={13} />
              </Link>
            </div>
          ) : (
            <div className="idle-state">
              <div className="idle-orbit">
                <span />
                <span />
                <span />
              </div>
              <strong>Sensor mesh idle</strong>
              <p>
                {queuedJob
                  ? `A scan for ${queuedJob.domain_name ?? "the next domain"} is queued and will start on the next worker cycle.`
                  : "Queue a discovery cycle to refresh the attack surface."}
              </p>
              <Button variant="secondary" size="sm" icon={Crosshair} onClick={() => setScanOpen(true)}>
                Launch scan
              </Button>
            </div>
          )}
        </Panel>

        <Panel>
          <PanelHeader
            eyebrow="CRITICAL FINDINGS"
            title="Needs attention now"
            subtitle="KEV-listed and highest-risk open vulnerabilities."
            icon={ShieldAlert}
            actions={
              <Link to="/threat-intel" className="text-link">
                Triage <ArrowRight size={13} />
              </Link>
            }
          />
          <div className="finding-list">
            {(topRisks.data?.vulnerabilities ?? []).slice(0, 4).map((vulnerability) => (
              <div key={vulnerability.id} className="finding-row">
                <div className="finding-top">
                  <SeverityBadge severity={vulnerability.severity} />
                  {vulnerability.kev_status && <span className="badge badge--danger">KEV</span>}
                  <span className="mono finding-cve">{vulnerability.cve_id}</span>
                  <PriorityBadge priority={vulnerability.risk_priority} />
                </div>
                <span className="finding-asset">{vulnerability.asset_hostname ?? "unknown asset"}</span>
                <div className="finding-bottom">
                  <span>risk {Math.round(vulnerability.risk_score)}</span>
                  <span>{vulnerability.kev_status ? "patch due" : "awaiting triage"}</span>
                </div>
              </div>
            ))}
            {!topRisks.loading && (topRisks.data?.vulnerabilities.length ?? 0) === 0 && (
              <EmptyState title="No open findings" description="The current surface has no open CVE matches." />
            )}
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            eyebrow="LIVE ACTIVITY"
            title="Operator feed"
            subtitle="Scans, alerts and surface changes."
            icon={Activity}
            actions={<Badge tone="success" dot>streaming</Badge>}
          />
          <div className="activity-feed">
            {(activity.data?.items ?? []).slice(0, 7).map((item) => {
              const Icon = activityIcon(item.type);
              return (
                <div key={`${item.type}-${item.id}`} className="activity-row">
                  <span className={`activity-icon activity-icon--${item.type}`}>
                    <Icon size={13} />
                  </span>
                  <div>
                    <strong>{item.title}</strong>
                    <span>{item.detail}</span>
                  </div>
                  <time>{relativeTime(item.timestamp)}</time>
                </div>
              );
            })}
            {activity.loading && !activity.data && <LoadingState rows={4} />}
            {!activity.loading && (activity.data?.items.length ?? 0) === 0 && (
              <EmptyState title="No recent activity" description="Events will appear as scans complete." />
            )}
          </div>
        </Panel>
      </div>

      <ScanModal
        open={scanOpen}
        onClose={() => setScanOpen(false)}
        domains={domains.data?.items ?? []}
        initialDomainId={focusDomain?.id}
        onLaunched={jobs.reload}
      />
      <AssetDrawer assetId={selectedAsset} onClose={() => setSelectedAsset(null)} />
    </>
  );
}
