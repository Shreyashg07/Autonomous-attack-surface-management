import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import {
  CalendarClock,
  ChevronRight,
  Cpu,
  ExternalLink,
  Fingerprint,
  Globe2,
  Lock,
  Network,
  Server,
  ShieldAlert,
  X,
} from "lucide-react";
import { useApi } from "../lib/hooks";
import {
  longDate,
  relativeTime,
  shortDate,
  titleCase,
} from "../lib/format";
import type { Asset, Page, Vulnerability } from "../lib/types";
import {
  Badge,
  EmptyState,
  ErrorState,
  LoadingState,
  PriorityBadge,
  RiskMeter,
  SeverityBadge,
  StatusBadge,
  Tabs,
} from "./UI";

type DrawerTab = "overview" | "ports" | "technology" | "tls" | "vulnerabilities";

export function AssetDrawer({
  assetId,
  onClose,
}: {
  assetId: string | null;
  onClose: () => void;
}) {
  const [tab, setTab] = useState<DrawerTab>("overview");
  const asset = useApi<Asset>(assetId ? `/assets/${assetId}` : null);
  const vulnerabilities = useApi<Page<Vulnerability>>(
    assetId ? `/assets/${assetId}/vulnerabilities?status=open&page_size=50` : null,
  );

  useEffect(() => {
    setTab("overview");
  }, [assetId]);

  useEffect(() => {
    if (!assetId) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    document.body.classList.add("modal-open");
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.classList.remove("modal-open");
      window.removeEventListener("keydown", onKey);
    };
  }, [assetId, onClose]);

  if (!assetId) return null;
  const detail = asset.data;
  const snapshot = detail?.current_snapshot;
  const services = snapshot?.detected_services ?? [];
  const ports = snapshot?.open_ports ?? [];
  const technologies = snapshot?.technologies ?? [];
  const tls = snapshot?.ssl_information ?? [];
  const openVulns = vulnerabilities.data?.items ?? [];

  return createPortal(
    <div className="drawer-layer">
      <div className="drawer-scrim" onClick={onClose} />
      <aside className="asset-drawer" role="dialog" aria-modal="true" aria-label="Asset detail">
        <div className="drawer-head">
          <div className="drawer-title">
            <span className="drawer-icon">
              <Server size={18} />
            </span>
            <div>
              <span className="panel-eyebrow">ASSET INTELLIGENCE</span>
              <h2>{detail?.hostname ?? "Loading asset…"}</h2>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close asset detail">
            <X size={17} />
          </button>
        </div>

        {asset.loading && !detail && <LoadingState rows={6} />}
        {asset.error && <ErrorState message={asset.error} onRetry={asset.reload} />}

        {detail && (
          <>
            <div className="asset-summary">
              <div className="asset-risk">
                <RiskMeter score={detail.risk_score} priority={detail.risk_priority} />
                <span className="asset-risk-label">composite risk</span>
              </div>
              <div className="asset-flags">
                <StatusBadge status={detail.status} />
                <span className={`badge badge--${detail.exposure === "internet" ? "danger" : "neutral"}`}>
                  {detail.exposure === "internet" ? "Internet-facing" : titleCase(detail.exposure)}
                </span>
                <span className="badge badge--neutral">{titleCase(detail.criticality)} criticality</span>
              </div>
              <div className="asset-mini-stats">
                <span>
                  <strong>{detail.counts?.services ?? services.length}</strong>
                  ports
                </span>
                <span>
                  <strong>{detail.counts?.technologies ?? technologies.length}</strong>
                  tech
                </span>
                <span>
                  <strong>{detail.counts?.open_vulnerabilities ?? openVulns.length}</strong>
                  vulns
                </span>
                <span>
                  <strong>{detail.counts?.tls_endpoints ?? tls.length}</strong>
                  tls
                </span>
              </div>
            </div>

            <div className="drawer-tabs">
              <Tabs
                active={tab}
                onChange={setTab}
                tabs={[
                  { id: "overview", label: "Overview" },
                  { id: "ports", label: "Ports", count: ports.length || services.length },
                  { id: "technology", label: "Stack", count: technologies.length },
                  { id: "tls", label: "TLS", count: tls.length },
                  { id: "vulnerabilities", label: "Vulns", count: openVulns.length },
                ]}
              />
            </div>

            <div className="drawer-body">
              {tab === "overview" && (
                <div className="drawer-sections">
                  {detail.status === "missing" && (
                    <div className="notice notice--danger">
                      <ShieldAlert size={16} />
                      <span>
                        This asset is missing from current discovery results. Last observed{" "}
                        {relativeTime(detail.last_seen_at)}.
                      </span>
                    </div>
                  )}
                  <div className="info-grid">
                    <div>
                      <span>First observed</span>
                      <strong>{longDate(detail.first_seen_at)}</strong>
                    </div>
                    <div>
                      <span>Last observed</span>
                      <strong>{longDate(detail.last_seen_at)}</strong>
                    </div>
                    <div>
                      <span>Criticality</span>
                      <strong>{titleCase(detail.criticality)}</strong>
                    </div>
                    <div>
                      <span>Source</span>
                      <strong>{titleCase(detail.criticality_source)}</strong>
                    </div>
                  </div>

                  <div className="drawer-block">
                    <h3>
                      <Network size={14} /> Network identity
                    </h3>
                    <div className="identity-list">
                      {(detail.ip_addresses ?? []).map((ip) => (
                        <span key={ip.id} className="identity-chip">
                          <Fingerprint size={13} />
                          {ip.address}
                          <small>{ip.is_public ? "public" : "private"}</small>
                        </span>
                      ))}
                      {(detail.domains ?? []).map((domain) => (
                        <span key={domain.id} className="identity-chip">
                          <Globe2 size={13} />
                          {domain.name}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="drawer-block">
                    <h3>
                      <CalendarClock size={14} /> Discovery sources
                    </h3>
                    <div className="tag-row">
                      {(snapshot?.discovery_sources ?? []).map((source) => (
                        <span key={source} className="tag">
                          {titleCase(source)}
                        </span>
                      ))}
                      {(detail.tags ?? []).map((tag) => (
                        <span key={tag} className="tag tag--muted">
                          {tag}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="drawer-block">
                    <h3>
                      <Lock size={14} /> HTTP exposure
                    </h3>
                    {(snapshot?.http_information ?? []).length === 0 ? (
                      <p className="muted">No HTTP endpoints observed.</p>
                    ) : (
                      <div className="endpoint-list">
                        {snapshot?.http_information?.map((endpoint, index) => (
                          <div key={endpoint.url ?? `endpoint-${index}`} className="endpoint-row">
                            <span className={`status-code ${endpoint.status_code && endpoint.status_code < 400 ? "is-ok" : "is-warn"}`}>
                              {endpoint.status_code ?? "—"}
                            </span>
                            <div>
                              <strong>{endpoint.url}</strong>
                              <span>
                                {endpoint.page_title || "untitled"} · {endpoint.server_header || "unknown server"}
                              </span>
                            </div>
                            <ExternalLink size={13} />
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {tab === "ports" && (
                <div className="table-wrap">
                  {services.length === 0 && ports.length === 0 ? (
                    <EmptyState title="No services observed" description="The latest snapshot has no open service data." />
                  ) : (
                    <table className="data-table data-table--compact">
                      <thead>
                        <tr>
                          <th>Port</th>
                          <th>Service</th>
                          <th>Product</th>
                          <th>Version</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(services.length > 0 ? services : ports).map((service) => (
                          <tr key={`${service.port}-${service.protocol ?? "tcp"}`}>
                            <td>
                              <span className="mono port-cell">{service.port}/{service.protocol ?? "tcp"}</span>
                            </td>
                            <td>{service.service || "unknown"}</td>
                            <td>{service.product || "—"}</td>
                            <td className="mono">{service.version || "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}

              {tab === "technology" && (
                <div className="stack-list">
                  {technologies.length === 0 && (
                    <EmptyState title="No technologies fingerprinted" description="The latest snapshot has no stack data." />
                  )}
                  {technologies.map((technology) => (
                    <div key={`${technology.name}-${technology.version}`} className="stack-row">
                      <span className="stack-icon">
                        <Cpu size={15} />
                      </span>
                      <div>
                        <strong>{technology.name}</strong>
                        <span>{technology.version ? `v${technology.version}` : "version unknown"}</span>
                      </div>
                      <span className={`confidence confidence--${technology.confidence ?? "low"}`}>
                        {technology.confidence ?? "low"}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {tab === "tls" && (
                <div className="tls-grid">
                  {tls.length === 0 && (
                    <EmptyState title="No TLS endpoints" description="No certificates were observed on this asset." />
                  )}
                  {tls.map((certificate) => {
                    const days = certificate.days_remaining ?? 0;
                    const tone = days <= 14 ? "danger" : days <= 45 ? "warning" : "success";
                    return (
                      <div key={`${certificate.port}-${certificate.subject}`} className="tls-card">
                        <div className="tls-card-head">
                          <Badge tone={tone} dot>
                            {certificate.expired ? "expired" : certificate.expiring_soon ? "expiring" : "valid"}
                          </Badge>
                          <span className="mono">:{certificate.port ?? 443}</span>
                        </div>
                        <strong>{certificate.subject || detail.hostname}</strong>
                        <span className="tls-issuer">{certificate.issuer || "unknown issuer"}</span>
                        <div className="tls-meta">
                          <span>
                            <small>Expires</small>
                            {shortDate(certificate.valid_to)}
                          </span>
                          <span>
                            <small>Days left</small>
                            {days}
                          </span>
                          <span>
                            <small>Protocol</small>
                            {certificate.tls_version || "—"}
                          </span>
                        </div>
                        {!certificate.hostname_matches && (
                          <div className="notice notice--danger">Hostname does not match certificate SANs.</div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {tab === "vulnerabilities" && (
                <div className="stack-list">
                  {vulnerabilities.loading && <LoadingState rows={3} />}
                  {vulnerabilities.error && (
                    <ErrorState message={vulnerabilities.error} onRetry={vulnerabilities.reload} />
                  )}
                  {!vulnerabilities.loading && openVulns.length === 0 && (
                    <EmptyState
                      title="No open vulnerabilities"
                      description="No CVE matches are currently associated with this asset."
                    />
                  )}
                  {openVulns.map((vulnerability) => (
                    <div key={vulnerability.id} className="vuln-row">
                      <div className="vuln-row-head">
                        <SeverityBadge severity={vulnerability.severity} />
                        {vulnerability.kev_status && <span className="badge badge--danger">KEV</span>}
                        <span className="mono vuln-cve">{vulnerability.cve_id}</span>
                        <ChevronRight size={14} />
                      </div>
                      <p>{vulnerability.description || vulnerability.affected_product || "CVE match"}</p>
                      <div className="vuln-row-meta">
                        <span>CVSS {vulnerability.cvss_score?.toFixed(1) ?? "—"}</span>
                        <span>Risk {Math.round(vulnerability.risk_score)}</span>
                        <PriorityBadge priority={vulnerability.risk_priority} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </aside>
    </div>,
    document.body,
  );
}
