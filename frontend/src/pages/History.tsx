import { useMemo, useState } from "react";
import {
  ArrowRight,
  ArrowUpRight,
  Cpu,
  GitCompareArrows,
  Lock,
  RadioTower,
  RefreshCw,
  Server,
  ShieldAlert,
  Timer,
} from "lucide-react";
import { Link } from "react-router-dom";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  PanelHeader,
  StatusBadge,
  Tabs,
} from "../components/UI";
import { useApi } from "../lib/hooks";
import {
  formatNumber,
  relativeTime,
  shortDate,
  titleCase,
} from "../lib/format";
import type { Asset, ChangeEntry, Domain, Page, ScanRun } from "../lib/types";

type HistoryFilter = "all" | "assets" | "ports" | "vulns" | "tls" | "stack";

const filterFor: Record<Exclude<HistoryFilter, "all">, string[]> = {
  assets: ["asset"],
  ports: ["port"],
  vulns: ["vulnerability"],
  tls: ["certificate"],
  stack: ["service", "technology"],
};

function changeIcon(change: ChangeEntry) {
  if (change.entity_type === "asset") return Server;
  if (change.entity_type === "port") return RadioTower;
  if (change.entity_type === "vulnerability") return ShieldAlert;
  if (change.entity_type === "certificate") return Lock;
  if (change.entity_type === "technology" || change.entity_type === "service") return Cpu;
  return GitCompareArrows;
}

function changeTone(change: ChangeEntry) {
  if (change.severity === "critical" || change.severity === "high") return "danger";
  if (change.severity === "medium") return "warning";
  if (change.severity === "low" || change.severity === "info") return "neutral";
  return "neutral";
}

function fieldLabel(value: unknown) {
  if (value === null || value === undefined) return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function scanHostCount(scan: ScanRun) {
  if (!scan.summary) return null;
  const value = scan.summary.hosts_discovered ?? scan.summary.assets;
  return typeof value === "number" ? value : null;
}

export function History() {
  const [filter, setFilter] = useState<HistoryFilter>("all");
  const changes = useApi<Page<ChangeEntry>>("/changes?page_size=200");
  const scans = useApi<Page<ScanRun>>("/scans?page_size=30");
  const domains = useApi<Page<Domain>>("/domains");
  const assets = useApi<Page<Asset>>("/assets?page_size=200");

  const assetNames = useMemo(
    () => new Map((assets.data?.items ?? []).map((asset) => [asset.id, asset.hostname])),
    [assets.data],
  );
  const items = changes.data?.items ?? [];
  const filtered =
    filter === "all"
      ? items
      : items.filter((change) => filterFor[filter].includes(change.entity_type));

  const counts = {
    added: items.filter((item) => item.change_type === "asset_added").length,
    removed: items.filter((item) => item.change_type === "asset_removed").length,
    ports: items.filter((item) => item.entity_type === "port").length,
    vulns: items.filter((item) => item.entity_type === "vulnerability").length,
    certs: items.filter((item) => item.entity_type === "certificate").length,
  };

  const volume = useMemo(() => {
    const buckets = new Map<string, number>();
    for (const change of items) {
      const day = change.created_at.slice(0, 10);
      buckets.set(day, (buckets.get(day) ?? 0) + 1);
    }
    const days: { day: string; count: number }[] = [];
    for (let offset = 13; offset >= 0; offset -= 1) {
      const date = new Date(Date.now() - offset * 86_400_000).toISOString().slice(0, 10);
      days.push({ day: date, count: buckets.get(date) ?? 0 });
    }
    return days;
  }, [items]);

  const maxVolume = Math.max(...volume.map((day) => day.count), 1);

  return (
    <>
      <PageHeader
        eyebrow="HISTORICAL INTELLIGENCE"
        title={
          <>
            Every change, <span className="text-accent">on record.</span>
          </>
        }
        description="Reconstruct what appeared, disappeared or changed between discovery cycles."
        actions={
          <Button
            variant="secondary"
            icon={RefreshCw}
            onClick={() => {
              changes.reload();
              scans.reload();
              assets.reload();
              domains.reload();
            }}
          >
            Refresh history
          </Button>
        }
        meta={
          <>
            <span className="meta-live">
              <span className="live-dot" />
              DIFF ENGINE ONLINE
            </span>
            <span className="meta-sep" />
            <span>{formatNumber(changes.data?.total ?? 0)} recorded changes</span>
            <span className="meta-sep" />
            <span>{formatNumber(scans.data?.total ?? 0)} completed scans</span>
            <span className="meta-sep" />
            <span className="meta-mono">ALGORITHM v1</span>
          </>
        }
      />

      {changes.error && <ErrorState message={changes.error} onRetry={changes.reload} />}

      <div className="history-stats">
        <Panel className="history-stat">
          <span className="history-stat-icon"><Server size={17} /></span>
          <div>
            <span>Assets added / removed</span>
            <strong>
              <em className="text-green">+{counts.added}</em> / <em className="text-accent">−{counts.removed}</em>
            </strong>
            <small>surface delta</small>
          </div>
        </Panel>
        <Panel className="history-stat">
          <span className="history-stat-icon"><RadioTower size={17} /></span>
          <div>
            <span>Port changes</span>
            <strong>{counts.ports}</strong>
            <small>opened / closed / changed</small>
          </div>
        </Panel>
        <Panel className="history-stat">
          <span className="history-stat-icon"><ShieldAlert size={17} /></span>
          <div>
            <span>Vulnerability events</span>
            <strong>{counts.vulns}</strong>
            <small>detected / resolved</small>
          </div>
        </Panel>
        <Panel className="history-stat">
          <span className="history-stat-icon"><Lock size={17} /></span>
          <div>
            <span>Certificate events</span>
            <strong>{counts.certs}</strong>
            <small>TLS posture drift</small>
          </div>
        </Panel>
      </div>

      <div className="history-layout">
        <Panel accent>
          <PanelHeader
            eyebrow="CHANGE TIMELINE"
            title="Surface drift"
            subtitle="Diff entries ordered by discovery time."
            icon={GitCompareArrows}
            actions={
              <Tabs
                active={filter}
                onChange={setFilter}
                tabs={[
                  { id: "all", label: "All", count: items.length },
                  { id: "assets", label: "Assets", count: items.filter((item) => item.entity_type === "asset").length },
                  { id: "ports", label: "Ports", count: counts.ports },
                  { id: "vulns", label: "Vulns", count: counts.vulns },
                  { id: "tls", label: "TLS", count: counts.certs },
                  { id: "stack", label: "Stack", count: items.filter((item) => ["service", "technology"].includes(item.entity_type)).length },
                ]}
              />
            }
          />
          {changes.loading && !changes.data && <LoadingState rows={7} />}
          {!changes.loading && filtered.length === 0 && (
            <EmptyState title="No changes in this category" description="Switch filters to view other surface drift." />
          )}
          <div className="timeline">
            {filtered.map((change) => {
              const Icon = changeIcon(change);
              return (
                <div key={change.id} className={`timeline-item timeline-item--${changeTone(change)}`}>
                  <div className="timeline-rail">
                    <span className="timeline-icon"><Icon size={14} /></span>
                  </div>
                  <div className="timeline-card">
                    <div className="timeline-head">
                      <div>
                        <span className="timeline-type">{titleCase(change.change_type)}</span>
                        <strong className="mono">{change.entity_key}</strong>
                      </div>
                      <div className="timeline-meta">
                        <Badge tone={changeTone(change)}>{change.severity}</Badge>
                        <time>{relativeTime(change.created_at)}</time>
                      </div>
                    </div>
                    <div className="timeline-body">
                      <span className="timeline-asset">
                        <Server size={12} />
                        {change.asset_id ? assetNames.get(change.asset_id) ?? change.entity_key : change.entity_key}
                      </span>
                      <span className="timeline-domain">
                        {domains.data?.items.find((domain) => domain.id === change.domain_id)?.name ?? "—"}
                      </span>
                    </div>
                    {change.field_changes.length > 0 && (
                      <div className="field-changes">
                        {change.field_changes.map((field, index) => (
                          <span key={`${field.field}-${index}`}>
                            <small>{titleCase(field.field ?? "field")}</small>
                            <em>{fieldLabel(field.before)}</em>
                            <ArrowRight size={11} />
                            <strong>{fieldLabel(field.after)}</strong>
                          </span>
                        ))}
                      </div>
                    )}
                    {change.field_changes.length === 0 && (change.before || change.after) && (
                      <div className="change-diff">
                        <span className="diff-before">{change.before ? "before" : "new"}</span>
                        <ArrowRight size={12} />
                        <span className="diff-after">{change.after ? "after" : "removed"}</span>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>

        <div className="history-side">
          <Panel>
            <PanelHeader
              eyebrow="CHANGE VOLUME"
              title="Last 14 days"
              subtitle="Diff entries per discovery day."
              icon={Timer}
            />
            <div className="volume-chart">
              {volume.map((day) => (
                <div key={day.day} className="volume-column" title={`${day.day}: ${day.count} changes`}>
                  <span style={{ height: `${Math.max(3, (day.count / maxVolume) * 100)}%` }} />
                  <small>{shortDate(day.day)}</small>
                </div>
              ))}
            </div>
            <div className="volume-foot">
              <span><i /> changes</span>
              <strong>{formatNumber(items.length)} total</strong>
            </div>
          </Panel>

          <Panel className="scan-timeline-panel">
            <PanelHeader
              eyebrow="SCAN TIMELINE"
              title="Discovery cycles"
              subtitle="Recent ingested reports."
              icon={Timer}
              actions={<Link to="/scans" className="text-link">console <ArrowUpRight size={12} /></Link>}
            />
            <div className="scan-timeline">
              {(scans.data?.items ?? []).slice(0, 6).map((scan) => {
                const hosts = scanHostCount(scan);
                return (
                  <div key={scan.id} className="scan-timeline-row">
                    <span className={`scan-timeline-dot scan-timeline-dot--${scan.status}`} />
                    <div className="scan-timeline-copy">
                      <strong>{scan.domain_name ?? "Domain"}</strong>
                      <span>
                        {relativeTime(scan.received_at)} · {titleCase(scan.diff_status)}
                      </span>
                    </div>
                    <div className="scan-timeline-counts">
                      <span>{hosts !== null ? `${hosts} assets` : titleCase(scan.diff_status)}</span>
                      <StatusBadge status={scan.status} />
                    </div>
                  </div>
                );
              })}
              {scans.loading && !scans.data && <LoadingState rows={4} />}
              {!scans.loading && (scans.data?.items.length ?? 0) === 0 && (
                <EmptyState title="No scan history" description="Completed scans will appear here." />
              )}
            </div>
          </Panel>
        </div>
      </div>
    </>
  );
}
