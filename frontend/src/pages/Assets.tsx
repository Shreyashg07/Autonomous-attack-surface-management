import { useEffect, useMemo, useState } from "react";
import {
  ArrowUpRight,
  Filter,
  Globe2,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { AssetDrawer } from "../components/AssetDrawer";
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
  RiskMeter,
  StatusBadge,
} from "../components/UI";
import { useApi } from "../lib/hooks";
import { formatNumber, relativeTime, titleCase } from "../lib/format";
import type { Asset, Domain, Page } from "../lib/types";

const exposureOptions = [
  { value: "", label: "All exposure" },
  { value: "internet", label: "Internet-facing" },
  { value: "internal", label: "Internal" },
  { value: "unknown", label: "Unknown" },
];

const statusOptions = [
  { value: "", label: "All statuses" },
  { value: "active", label: "Active" },
  { value: "missing", label: "Missing" },
  { value: "removed", label: "Removed" },
];

const riskOptions = [
  { value: "", label: "All priorities" },
  { value: "P0", label: "P0 · Critical" },
  { value: "P1", label: "P1 · Severe" },
  { value: "P2", label: "P2 · High" },
  { value: "P3", label: "P3 · Moderate" },
  { value: "P4", label: "P4 · Low" },
];

export function Assets() {
  const [params, setParams] = useSearchParams();
  const paramString = params.toString();
  const [search, setSearch] = useState(params.get("q") ?? "");
  const [query, setQuery] = useState(params.get("q") ?? "");
  const [status, setStatus] = useState(params.get("status") ?? "");
  const [exposure, setExposure] = useState("");
  const [domainId, setDomainId] = useState("");
  const [priority, setPriority] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    const next = new URLSearchParams(paramString);
    const nextQ = next.get("q") ?? "";
    const nextStatus = next.get("status") ?? "";
    setSearch(nextQ);
    setQuery(nextQ);
    setStatus(nextStatus);
  }, [paramString]);

  useEffect(() => {
    const timer = window.setTimeout(() => setQuery(search.trim()), 320);
    return () => window.clearTimeout(timer);
  }, [search]);

  const path = useMemo(() => {
    const searchParams = new URLSearchParams({ page_size: "200", sort: "risk" });
    if (query) searchParams.set("q", query);
    if (status) searchParams.set("status", status);
    if (exposure) searchParams.set("exposure", exposure);
    if (domainId) searchParams.set("domain_id", domainId);
    if (priority) searchParams.set("risk_priority", priority);
    return `/assets?${searchParams.toString()}`;
  }, [query, status, exposure, domainId, priority]);

  const assets = useApi<Page<Asset>>(path, { pollMs: 30_000 });
  const domains = useApi<Page<Domain>>("/domains");
  const items = assets.data?.items ?? [];

  const stats = useMemo(() => {
    const internet = items.filter((asset) => asset.exposure === "internet").length;
    const critical = items.filter((asset) => asset.risk_priority === "P0" || asset.risk_priority === "P1").length;
    const fresh = items.filter((asset) => asset.is_new).length;
    const vulns = items.reduce((sum, asset) => sum + (asset.counts?.open_vulnerabilities ?? 0), 0);
    return { internet, critical, fresh, vulns };
  }, [items]);

  const exposureMix = useMemo(() => {
    const total = Math.max(items.length, 1);
    const internet = items.filter((asset) => asset.exposure === "internet").length;
    const internal = items.filter((asset) => asset.exposure === "internal").length;
    const unknown = items.length - internet - internal;
    return [
      { label: "Internet", count: internet, pct: (internet / total) * 100, color: "#ef4444" },
      { label: "Internal", count: internal, pct: (internal / total) * 100, color: "#38bdf8" },
      { label: "Unknown", count: unknown, pct: (unknown / total) * 100, color: "#71717a" },
    ];
  }, [items]);

  const topAssets = useMemo(
    () => [...items].sort((a, b) => b.risk_score - a.risk_score).slice(0, 5),
    [items],
  );

  const activeFilters = [query, status, exposure, domainId, priority].filter(Boolean).length;

  const resetFilters = () => {
    setSearch("");
    setQuery("");
    setStatus("");
    setExposure("");
    setDomainId("");
    setPriority("");
    setParams({}, { replace: true });
  };

  return (
    <>
      <PageHeader
        eyebrow="ASSET INVENTORY"
        title={
          <>
            Know every <span className="text-accent">host.</span>
          </>
        }
        description="A living inventory of discovered assets, exposure, technology and risk across the organization."
        actions={
          <Button variant="secondary" icon={RefreshCw} onClick={assets.reload}>
            Refresh inventory
          </Button>
        }
        meta={
          <>
            <span className="meta-live">
              <span className="live-dot" />
              INVENTORY SYNCED
            </span>
            <span className="meta-sep" />
            <span>{formatNumber(assets.data?.total ?? 0)} assets</span>
            <span className="meta-sep" />
            <span>{stats.internet} internet-facing</span>
            <span className="meta-sep" />
            <span className="meta-mono">RISK ENGINE v1</span>
          </>
        }
      />

      {assets.error && <ErrorState message={assets.error} onRetry={assets.reload} />}

      <div className="asset-stats">
        <Panel className="asset-stat">
          <span className="asset-stat-icon"><Server size={18} /></span>
          <div>
            <span>Total assets</span>
            <strong>{formatNumber(assets.data?.total ?? 0)}</strong>
            <small>{stats.fresh} discovered in 24h</small>
          </div>
        </Panel>
        <Panel className="asset-stat">
          <span className="asset-stat-icon asset-stat-icon--danger"><Globe2 size={18} /></span>
          <div>
            <span>Internet-facing</span>
            <strong>{stats.internet}</strong>
            <small>externally reachable</small>
          </div>
        </Panel>
        <Panel className="asset-stat">
          <span className="asset-stat-icon asset-stat-icon--warning"><ShieldAlert size={18} /></span>
          <div>
            <span>Critical / severe</span>
            <strong>{stats.critical}</strong>
            <small>P0 + P1 assets</small>
          </div>
        </Panel>
        <Panel className="asset-stat">
          <span className="asset-stat-icon"><Sparkles size={18} /></span>
          <div>
            <span>Open findings</span>
            <strong>{formatNumber(stats.vulns)}</strong>
            <small>across visible assets</small>
          </div>
        </Panel>
      </div>

      <div className="assets-layout">
        <Panel className="assets-main" accent>
          <PanelHeader
            eyebrow="INVENTORY"
            title="Discovered assets"
            subtitle={`${formatNumber(assets.data?.total ?? 0)} assets match the current filters.`}
            icon={Server}
            actions={
              activeFilters > 0 ? (
                <Button variant="ghost" size="sm" icon={X} onClick={resetFilters}>
                  Clear {activeFilters}
                </Button>
              ) : undefined
            }
          />

          <div className="asset-filters">
            <label className="search-field">
              <Search size={15} />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search hostname or asset ID…"
                aria-label="Search assets"
              />
              {search && (
                <button type="button" onClick={() => setSearch("")} aria-label="Clear search">
                  <X size={13} />
                </button>
              )}
            </label>
            <label className="select-field">
              <Filter size={14} />
              <select value={domainId} onChange={(event) => setDomainId(event.target.value)} aria-label="Filter by domain">
                <option value="">All domains</option>
                {(domains.data?.items ?? []).map((domain) => (
                  <option key={domain.id} value={domain.id}>{domain.name}</option>
                ))}
              </select>
            </label>
            <label className="select-field">
              <select value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Filter by status">
                {statusOptions.map((option) => (
                  <option key={option.value} value={option.value}>{option.label}</option>
                ))}
              </select>
            </label>
            <label className="select-field">
              <select value={exposure} onChange={(event) => setExposure(event.target.value)} aria-label="Filter by exposure">
                {exposureOptions.map((option) => (
                  <option key={option.value} value={option.value}>{option.label}</option>
                ))}
              </select>
            </label>
            <label className="select-field">
              <select value={priority} onChange={(event) => setPriority(event.target.value)} aria-label="Filter by priority">
                {riskOptions.map((option) => (
                  <option key={option.value} value={option.value}>{option.label}</option>
                ))}
              </select>
            </label>
          </div>

          {assets.loading && !assets.data && <LoadingState rows={8} />}
          {!assets.loading && items.length === 0 && (
            <EmptyState
              title="No assets match"
              description="Adjust the search or filters to widen the inventory view."
              action={<Button variant="secondary" onClick={resetFilters}>Clear filters</Button>}
            />
          )}
          {items.length > 0 && (
            <div className="table-wrap">
              <table className="data-table asset-table">
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Status</th>
                    <th>Exposure</th>
                    <th>Risk</th>
                    <th>Findings</th>
                    <th>Ports</th>
                    <th>Last seen</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {items.map((asset) => (
                    <tr key={asset.id} className="clickable-row" onClick={() => setSelectedId(asset.id)}>
                      <td>
                        <div className="asset-cell">
                          <span className="asset-avatar"><Server size={13} /></span>
                          <div>
                            <strong>
                              {asset.hostname}
                              {asset.is_new && <em className="new-flag">NEW</em>}
                            </strong>
                            <small>{(asset.domains ?? []).map((domain) => domain.name).join(", ") || asset.external_asset_id}</small>
                          </div>
                        </div>
                      </td>
                      <td><StatusBadge status={asset.status} /></td>
                      <td>
                        <Badge tone={asset.exposure === "internet" ? "danger" : asset.exposure === "internal" ? "info" : "neutral"}>
                          {titleCase(asset.exposure)}
                        </Badge>
                      </td>
                      <td><RiskMeter score={asset.risk_score} priority={asset.risk_priority} compact /></td>
                      <td>
                        <div className="finding-count">
                          <span className={asset.counts?.kev_vulnerabilities ? "text-accent" : ""}>
                            {asset.counts?.open_vulnerabilities ?? 0}
                          </span>
                          {asset.counts?.kev_vulnerabilities ? <small>KEV {asset.counts.kev_vulnerabilities}</small> : null}
                        </div>
                      </td>
                      <td className="mono">{asset.counts?.services ?? 0}</td>
                      <td className="muted-cell">{relativeTime(asset.last_seen_at)}</td>
                      <td><ArrowUpRight size={14} className="row-arrow" /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="table-foot">
            <span>Showing {formatNumber(items.length)} of {formatNumber(assets.data?.total ?? 0)} assets</span>
            <span className="mono">SORT / RISK DESC</span>
          </div>
        </Panel>

        <div className="assets-side">
          <Panel>
            <PanelHeader
              eyebrow="EXPOSURE MIX"
              title="Where they live"
              subtitle="Visible asset exposure split."
              icon={Globe2}
            />
            <div className="exposure-stack">
              {exposureMix.map((row) => (
                <div key={row.label} className="exposure-row">
                  <div className="exposure-row-head">
                    <span><i style={{ background: row.color }} />{row.label}</span>
                    <strong>{row.count}</strong>
                  </div>
                  <div className="exposure-track">
                    <span style={{ width: `${row.pct}%`, background: row.color }} />
                  </div>
                </div>
              ))}
            </div>
            <div className="exposure-note">
              <Globe2 size={14} />
              <span>Internet-facing hosts receive a higher exposure multiplier in the risk model.</span>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              eyebrow="PRIORITY QUEUE"
              title="Fix these first"
              subtitle="Highest risk assets in view."
              icon={ShieldAlert}
              actions={<Badge tone="danger">{topAssets.length}</Badge>}
            />
            <div className="priority-list">
              {topAssets.map((asset, index) => (
                <button
                  key={asset.id}
                  type="button"
                  className="priority-row"
                  onClick={() => setSelectedId(asset.id)}
                >
                  <span className="priority-rank">{String(index + 1).padStart(2, "0")}</span>
                  <div>
                    <strong>{asset.hostname}</strong>
                    <span>{titleCase(asset.exposure)} · {asset.counts?.open_vulnerabilities ?? 0} findings</span>
                  </div>
                  <PriorityBadge priority={asset.risk_priority} />
                </button>
              ))}
              {topAssets.length === 0 && <EmptyState title="No priority assets" description="Nothing matches this view." />}
            </div>
          </Panel>
        </div>
      </div>

      <AssetDrawer assetId={selectedId} onClose={() => setSelectedId(null)} />
    </>
  );
}
