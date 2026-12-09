import { useEffect, useMemo, useState } from "react";
import {
  ArrowUpRight,
  Crosshair,
  Globe2,
  Layers3,
  Network,
  RadioTower,
  RefreshCw,
  Server,
  ShieldAlert,
  Waypoints,
} from "lucide-react";
import { Link } from "react-router-dom";
import { AttackGraph } from "../components/AttackGraph";
import { AssetDrawer } from "../components/AssetDrawer";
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
  RiskMeter,
  StatusBadge,
} from "../components/UI";
import { useApi } from "../lib/hooks";
import { formatNumber, relativeTime, titleCase } from "../lib/format";
import type { AttackNode, AttackSurface as Surface, Domain, Page } from "../lib/types";

export function AttackSurfacePage() {
  const [domainId, setDomainId] = useState<string | "all">("all");
  const [selected, setSelected] = useState<AttackNode | null>(null);
  const [showIps, setShowIps] = useState(true);
  const [showServices, setShowServices] = useState(true);
  const [scanOpen, setScanOpen] = useState(false);
  const [assetDrawer, setAssetDrawer] = useState<string | null>(null);

  const domains = useApi<Page<Domain>>("/domains");
  const path =
    domainId === "all"
      ? "/dashboard/attack-surface?limit=200"
      : `/dashboard/attack-surface?domain_id=${domainId}&limit=200`;
  const surface = useApi<Surface>(path);

  useEffect(() => {
    if (!selected || !surface.data) return;
    if (!surface.data.nodes.some((node) => node.id === selected.id)) setSelected(null);
  }, [surface.data, selected]);

  const filtered = useMemo(() => {
    if (!surface.data) return null;
    const allowedTypes = new Set(["domain", "asset"]);
    if (showIps) allowedTypes.add("ip");
    if (showServices) allowedTypes.add("service");
    const nodes = surface.data.nodes.filter((node) => allowedTypes.has(node.type));
    const ids = new Set(nodes.map((node) => node.id));
    return {
      ...surface.data,
      nodes,
      edges: surface.data.edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target)),
    };
  }, [surface.data, showIps, showServices]);

  const focusDomain = domains.data?.items.find((domain) => domain.id === domainId);
  const connected = selected
    ? surface.data?.edges.filter(
        (edge) => edge.source === selected.id || edge.target === selected.id,
      ).length ?? 0
    : 0;

  return (
    <>
      <PageHeader
        eyebrow="ATTACK SURFACE"
        title={
          <>
            Every route in. <span className="text-accent">Mapped.</span>
          </>
        }
        description="Explore the relationships between monitored domains, discovered hosts, IPs and exposed services."
        actions={
          <>
            <Button variant="secondary" icon={RefreshCw} onClick={surface.reload}>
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
              TOPOLOGY LIVE
            </span>
            <span className="meta-sep" />
            <span>{formatNumber(surface.data?.stats.assets ?? 0)} hosts</span>
            <span className="meta-sep" />
            <span>{formatNumber(surface.data?.stats.services ?? 0)} services</span>
            <span className="meta-sep" />
            <span className="text-accent">{formatNumber(surface.data?.stats.new_assets ?? 0)} new assets</span>
          </>
        }
      />

      <div className="surface-toolbar">
        <div className="domain-chips">
          <button
            type="button"
            className={`domain-chip ${domainId === "all" ? "is-active" : ""}`}
            onClick={() => setDomainId("all")}
          >
            <Globe2 size={14} />
            All domains
            <span>{domains.data?.items.length ?? 0}</span>
          </button>
          {(domains.data?.items ?? []).map((domain) => (
            <button
              key={domain.id}
              type="button"
              className={`domain-chip ${domainId === domain.id ? "is-active" : ""}`}
              onClick={() => setDomainId(domain.id)}
            >
              <span className={`criticality-dot criticality-dot--${domain.criticality}`} />
              {domain.name}
              <span>{domain.asset_count ?? 0}</span>
            </button>
          ))}
        </div>
        <div className="surface-controls">
          <button
            type="button"
            className={`toggle-chip ${showIps ? "is-active" : ""}`}
            onClick={() => setShowIps((value) => !value)}
          >
            <Waypoints size={13} /> IPs
          </button>
          <button
            type="button"
            className={`toggle-chip ${showServices ? "is-active" : ""}`}
            onClick={() => setShowServices((value) => !value)}
          >
            <Layers3 size={13} /> Services
          </button>
        </div>
      </div>

      <div className="surface-layout">
        <Panel className="surface-graph-panel" glow>
          <PanelHeader
            eyebrow="RELATIONSHIP GRAPH"
            title={focusDomain?.name ?? "All monitored domains"}
            subtitle="Click any node to inspect. Newly discovered assets pulse red."
            icon={Network}
            actions={
              <div className="graph-legend graph-legend--inline">
                <span><i className="graph-dot graph-dot--domain" /> domain</span>
                <span><i className="graph-dot graph-dot--asset" /> host</span>
                <span><i className="graph-dot graph-dot--ip" /> IP</span>
                <span><i className="graph-dot graph-dot--service" /> service</span>
              </div>
            }
          />
          {surface.loading && !surface.data && <LoadingState rows={6} />}
          {surface.error && <ErrorState message={surface.error} onRetry={surface.reload} />}
          {filtered && (
            <div className="graph-stage graph-stage--full">
              <AttackGraph
                surface={filtered}
                height={640}
                selectedId={selected?.id ?? null}
                onSelect={setSelected}
              />
              <div className="graph-overlay-stats">
                <span>
                  <strong>{surface.data?.stats.domains ?? 0}</strong> domains
                </span>
                <span>
                  <strong>{surface.data?.stats.assets ?? 0}</strong> hosts
                </span>
                <span>
                  <strong>{surface.data?.stats.ips ?? 0}</strong> IPs
                </span>
                <span>
                  <strong>{surface.data?.stats.services ?? 0}</strong> services
                </span>
              </div>
            </div>
          )}
        </Panel>

        <Panel className="surface-inspector">
          <PanelHeader
            eyebrow="NODE INSPECTOR"
            title={selected ? titleCase(selected.type) : "Select a node"}
            subtitle={selected ? selected.label : "Inspect risk, exposure and relationships."}
            icon={selected?.type === "domain" ? Globe2 : selected?.type === "asset" ? Server : RadioTower}
            actions={selected ? <Badge tone={selected.type === "asset" ? "danger" : "neutral"}>{selected.type}</Badge> : undefined}
          />
          {!selected && (
            <div className="inspector-empty">
              <div className="inspector-radar">
                <span />
                <span />
                <span />
              </div>
              <strong>No node selected</strong>
              <p>Click a domain, host, IP or service in the graph to inspect its telemetry.</p>
              <div className="inspector-tips">
                <span>Pulsing red = new asset</span>
                <span>Dashed ring = missing asset</span>
                <span>Line weight = relationship</span>
              </div>
            </div>
          )}
          {selected && (
            <div className="inspector-body">
              <div className="inspector-heading">
                <span className={`node-badge node-badge--${selected.type}`}>
                  {selected.type === "domain" ? <Globe2 size={18} /> : selected.type === "asset" ? <Server size={18} /> : <RadioTower size={18} />}
                </span>
                <div>
                  <strong>{selected.label}</strong>
                  <span className="mono">{selected.id}</span>
                </div>
              </div>

              {selected.type === "asset" && (
                <>
                  <div className="inspector-risk">
                    <RiskMeter score={selected.risk_score ?? 0} priority={selected.risk_priority} />
                    <PriorityBadge priority={selected.risk_priority} />
                  </div>
                  <div className="inspector-flags">
                    <StatusBadge status={selected.status ?? "active"} />
                    <Badge tone={selected.exposure === "internet" ? "danger" : "neutral"}>
                      {selected.exposure === "internet" ? "Internet-facing" : "Internal"}
                    </Badge>
                    {selected.is_new && <Badge tone="danger" dot>new</Badge>}
                  </div>
                  <div className="inspector-stats">
                    <span><small>Connected edges</small><strong>{connected}</strong></span>
                    <span><small>Criticality</small><strong>{titleCase(selected.criticality ?? "unknown")}</strong></span>
                  </div>
                  <Button
                    variant="primary"
                    icon={ShieldAlert}
                    onClick={() => selected.asset_id && setAssetDrawer(selected.asset_id)}
                  >
                    Open asset intelligence
                  </Button>
                </>
              )}

              {selected.type === "domain" && (
                <>
                  <div className="inspector-flags">
                    <Badge tone="danger" dot>monitored</Badge>
                    <Badge tone="neutral">{titleCase(selected.criticality ?? "unknown")} criticality</Badge>
                  </div>
                  <div className="inspector-stats">
                    <span><small>Relationships</small><strong>{connected}</strong></span>
                    <span><small>Node type</small><strong>Domain</strong></span>
                  </div>
                  <Link to="/assets" className="btn btn--secondary btn--md">
                    Browse domain assets <ArrowUpRight size={14} />
                  </Link>
                </>
              )}

              {(selected.type === "ip" || selected.type === "service") && (
                <>
                  <div className="inspector-flags">
                    <Badge tone="neutral">{selected.type === "ip" ? (selected.is_public ? "Public IP" : "Private IP") : selected.service ?? "Service"}</Badge>
                  </div>
                  <div className="inspector-stats">
                    <span><small>Relationships</small><strong>{connected}</strong></span>
                    <span><small>Node type</small><strong>{titleCase(selected.type)}</strong></span>
                  </div>
                  <div className="inspector-note">
                    This node is attached to an asset. Open the parent host to inspect its full stack and
                    vulnerabilities.
                  </div>
                </>
              )}
            </div>
          )}
        </Panel>
      </div>

      <div className="surface-domains">
        {(domains.data?.items ?? []).map((domain) => (
          <Panel key={domain.id} className="domain-card">
            <div className="domain-card-head">
              <span className={`criticality-dot criticality-dot--${domain.criticality}`} />
              <div>
                <strong>{domain.name}</strong>
                <span>{domain.display_name}</span>
              </div>
              <Badge tone={domain.monitoring_enabled ? "success" : "neutral"} dot>
                {domain.monitoring_enabled ? "monitoring" : "paused"}
              </Badge>
            </div>
            <div className="domain-card-stats">
              <span>
                <small>Assets</small>
                <strong>{domain.asset_count ?? 0}</strong>
              </span>
              <span>
                <small>Open vulns</small>
                <strong>{domain.open_vulnerability_count ?? 0}</strong>
              </span>
              <span>
                <small>Last scan</small>
                <strong>{relativeTime(domain.last_scan_at)}</strong>
              </span>
            </div>
            <div className="domain-card-foot">
              <span className="badge badge--neutral">{titleCase(domain.criticality)} criticality</span>
              <span className="mono">{domain.authorization_reference}</span>
            </div>
          </Panel>
        ))}
        {!domains.loading && (domains.data?.items.length ?? 0) === 0 && (
          <Panel>
            <EmptyState title="No monitored domains" description="Add a domain through the API to begin discovery." />
          </Panel>
        )}
      </div>

      <ScanModal
        open={scanOpen}
        onClose={() => setScanOpen(false)}
        domains={domains.data?.items ?? []}
        initialDomainId={focusDomain?.id}
        onLaunched={surface.reload}
      />
      <AssetDrawer assetId={assetDrawer} onClose={() => setAssetDrawer(null)} />
    </>
  );
}
