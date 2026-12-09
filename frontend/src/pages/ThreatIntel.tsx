import { useMemo, useState, type FormEvent } from "react";
import {
  AlertOctagon,
  ArrowRight,
  ArrowUpRight,
  Download,
  ExternalLink,
  Flame,
  Radar,
  Search,
  ShieldAlert,
  Skull,
} from "lucide-react";
import { AssetDrawer } from "../components/AssetDrawer";
import {
  ExposureBars,
  RiskDistribution,
  SeverityDonut,
  TechnologyBars,
} from "../components/Charts";
import { useToast } from "../components/Toast";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  PageHeader,
  Panel,
  PanelHeader,
  PriorityBadge,
  RiskMeter,
  SeverityBadge,
  StatusBadge,
  Tabs,
} from "../components/UI";
import { api } from "../lib/api";
import { useApi } from "../lib/hooks";
import {
  formatNumber,
  longDate,
  relativeTime,
  shortDate,
  titleCase,
} from "../lib/format";
import type { Page, Summary, TopRisks, Vulnerability } from "../lib/types";

type SeverityFilter = "all" | "critical" | "high" | "medium";

export function ThreatIntel() {
  const { pushToast } = useToast();
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [kevOnly, setKevOnly] = useState(false);
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<Vulnerability | null>(null);
  const [assetDrawer, setAssetDrawer] = useState<string | null>(null);

  const summary = useApi<Summary>("/dashboard/summary", { pollMs: 60_000 });
  const topRisks = useApi<TopRisks>("/dashboard/top-risks?limit=12");
  const query = new URLSearchParams({ status: "open", page_size: "100", sort: "risk" });
  if (severity !== "all") query.set("severity", severity);
  if (kevOnly) query.set("kev_only", "true");
  if (search) query.set("q", search);
  const vulnerabilities = useApi<Page<Vulnerability>>(`/vulnerabilities?${query.toString()}`);

  const items = vulnerabilities.data?.items ?? [];
  const kevItems = useMemo(() => items.filter((item) => item.kev_status), [items]);
  const meanRisk = items.length
    ? Math.round(items.reduce((sum, item) => sum + item.risk_score, 0) / items.length)
    : 0;

  const submitSearch = (event: FormEvent) => {
    event.preventDefault();
    setSearch(searchInput.trim());
  };

  const reloadAll = () => {
    vulnerabilities.reload();
    summary.reload();
    topRisks.reload();
  };

  const exportCsv = () => {
    const header = ["cve_id", "severity", "cvss", "risk_score", "risk_priority", "asset", "kev", "status"];
    const rows = items.map((item) => [
      item.cve_id,
      item.severity,
      item.cvss_score ?? "",
      Math.round(item.risk_score),
      item.risk_priority,
      item.asset_hostname ?? "",
      item.kev_status ? "yes" : "no",
      item.status,
    ]);
    const csv = [header, ...rows]
      .map((row) => row.map((value) => `"${String(value).replace(/"/g, '""')}"`).join(","))
      .join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `aegisasm-open-vulnerabilities-${new Date().toISOString().slice(0, 10)}.csv`;
    anchor.click();
    URL.revokeObjectURL(url);
    pushToast("Export ready", `${items.length} findings written to CSV.`, "success");
  };

  return (
    <>
      <PageHeader
        eyebrow="THREAT INTELLIGENCE"
        title={
          <>
            Signal over noise. <span className="text-accent">Prioritized.</span>
          </>
        }
        description="CVE correlation, CISA KEV context and technology exposure, scored against the assets that matter."
        actions={
          <>
            <Button variant="secondary" icon={Download} onClick={exportCsv} disabled={items.length === 0}>
              Export CSV
            </Button>
            <Button variant="primary" icon={Radar} onClick={reloadAll}>
              Refresh intel
            </Button>
          </>
        }
        meta={
          <>
            <span className="meta-live">
              <span className="live-dot" />
              CVE FEED SYNCED
            </span>
            <span className="meta-sep" />
            <span>{formatNumber(summary.data?.open_vulnerabilities ?? 0)} open findings</span>
            <span className="meta-sep" />
            <span className="text-accent">{formatNumber(summary.data?.kev_vulnerabilities ?? 0)} KEV matches</span>
            <span className="meta-sep" />
            <span className="meta-mono">RISK MODEL v1</span>
          </>
        }
      />

      <div className="intel-summary">
        <Panel className="intel-stat">
          <span className="intel-stat-icon intel-stat-icon--red"><ShieldAlert size={17} /></span>
          <div>
            <span>Open findings</span>
            <strong>{formatNumber(summary.data?.open_vulnerabilities ?? 0)}</strong>
            <small>{formatNumber(summary.data?.vulnerabilities_total ?? 0)} lifetime</small>
          </div>
        </Panel>
        <Panel className="intel-stat">
          <span className="intel-stat-icon intel-stat-icon--orange"><Flame size={17} /></span>
          <div>
            <span>Critical severity</span>
            <strong>{formatNumber(summary.data?.critical_vulnerabilities ?? 0)}</strong>
            <small>{formatNumber(summary.data?.high_vulnerabilities ?? 0)} high severity</small>
          </div>
        </Panel>
        <Panel className="intel-stat">
          <span className="intel-stat-icon intel-stat-icon--purple"><Skull size={17} /></span>
          <div>
            <span>CISA KEV</span>
            <strong>{formatNumber(summary.data?.kev_vulnerabilities ?? 0)}</strong>
            <small>known exploited</small>
          </div>
        </Panel>
        <Panel className="intel-stat">
          <span className="intel-stat-icon intel-stat-icon--blue"><AlertOctagon size={17} /></span>
          <div>
            <span>Mean risk score</span>
            <strong>{meanRisk}</strong>
            <small>current filtered set</small>
          </div>
        </Panel>
      </div>

      <div className="dashboard-grid dashboard-grid--intel">
        <Panel>
          <PanelHeader
            eyebrow="SEVERITY MIX"
            title="Open findings"
            subtitle="Distribution across the current organization."
            icon={ShieldAlert}
          />
          {summary.data ? <SeverityDonut summary={summary.data} /> : <LoadingState rows={4} />}
        </Panel>
        <Panel>
          <PanelHeader
            eyebrow="TECHNOLOGY EXPOSURE"
            title="Most observed stacks"
            subtitle="Fingerprint frequency across active assets."
            icon={Radar}
          />
          {summary.data ? (
            <TechnologyBars technologies={summary.data.top_technologies} />
          ) : (
            <LoadingState rows={5} />
          )}
        </Panel>
        <Panel>
          <PanelHeader
            eyebrow="RISK CONCENTRATION"
            title="Asset priorities"
            subtitle="How findings aggregate onto hosts."
            icon={Flame}
          />
          {summary.data ? (
            <>
              <RiskDistribution priorities={summary.data.asset_risk_priorities} />
              <div className="panel-divider" />
              <div className="subhead-row"><span>Exposure split</span></div>
              <ExposureBars distribution={summary.data.exposure_distribution} />
            </>
          ) : (
            <LoadingState rows={5} />
          )}
        </Panel>
      </div>

      <div className="intel-layout">
        <Panel className="span-2" accent>
          <PanelHeader
            eyebrow="CVE CORRELATION"
            title="Open vulnerabilities"
            subtitle={`${formatNumber(vulnerabilities.data?.total ?? 0)} findings matched to discovered assets.`}
            icon={Radar}
            actions={
              <div className="table-actions">
                <form className="table-search" onSubmit={submitSearch}>
                  <Search size={14} />
                  <input
                    value={searchInput}
                    onChange={(event) => setSearchInput(event.target.value)}
                    placeholder="Filter CVE, product…"
                    aria-label="Search vulnerabilities"
                  />
                </form>
                <button
                  type="button"
                  className={`toggle-chip ${kevOnly ? "is-active" : ""}`}
                  onClick={() => setKevOnly((value) => !value)}
                >
                  KEV only
                </button>
              </div>
            }
          />
          <div className="intel-filter-row">
            <Tabs
              active={severity}
              onChange={setSeverity}
              tabs={[
                { id: "all", label: "All" },
                { id: "critical", label: "Critical" },
                { id: "high", label: "High" },
                { id: "medium", label: "Medium" },
              ]}
            />
            <span className="table-count">{items.length} shown</span>
          </div>

          {vulnerabilities.loading && !vulnerabilities.data && <LoadingState rows={6} />}
          {vulnerabilities.error && <ErrorState message={vulnerabilities.error} onRetry={vulnerabilities.reload} />}
          {!vulnerabilities.loading && items.length === 0 && (
            <EmptyState
              title="No matching vulnerabilities"
              description="Adjust severity or KEV filters, or clear the search term."
            />
          )}
          {items.length > 0 && (
            <div className="table-wrap">
              <table className="data-table data-table--intel">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Severity</th>
                    <th>CVSS</th>
                    <th>Risk</th>
                    <th>Asset</th>
                    <th>Flags</th>
                    <th>First seen</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {items.map((vulnerability) => (
                    <tr
                      key={vulnerability.id}
                      className="clickable-row"
                      onClick={() => setSelected(vulnerability)}
                    >
                      <td>
                        <span className="mono cve-cell">{vulnerability.cve_id}</span>
                      </td>
                      <td><SeverityBadge severity={vulnerability.severity} /></td>
                      <td className="mono">{vulnerability.cvss_score?.toFixed(1) ?? "—"}</td>
                      <td>
                        <RiskMeter score={vulnerability.risk_score} priority={vulnerability.risk_priority} compact />
                      </td>
                      <td>
                        <span className="asset-cell">{vulnerability.asset_hostname ?? "unknown"}</span>
                      </td>
                      <td>
                        <div className="flag-row">
                          {vulnerability.kev_status && <Badge tone="danger">KEV</Badge>}
                          {vulnerability.match_status === "matched" && <Badge tone="neutral">matched</Badge>}
                        </div>
                      </td>
                      <td className="muted-cell">{relativeTime(vulnerability.created_at)}</td>
                      <td><ArrowUpRight size={14} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel className="kev-panel">
          <PanelHeader
            eyebrow="KEV WATCHLIST"
            title="Known exploited"
            subtitle="CISA KEV matches requiring a patch decision."
            icon={Flame}
            actions={<Badge tone="danger" dot>{kevItems.length}</Badge>}
          />
          <div className="kev-list">
            {kevItems.map((vulnerability) => (
              <button
                type="button"
                key={vulnerability.id}
                className="kev-card"
                onClick={() => setSelected(vulnerability)}
              >
                <div className="kev-card-top">
                  <span className="mono">{vulnerability.cve_id}</span>
                  <PriorityBadge priority={vulnerability.risk_priority} />
                </div>
                <strong>{vulnerability.asset_hostname}</strong>
                <span>{vulnerability.affected_product ?? "matched product"}</span>
                <div className="kev-card-foot">
                  <span>due {shortDate(vulnerability.kev_due_date)}</span>
                  <ArrowRight size={13} />
                </div>
              </button>
            ))}
            {!vulnerabilities.loading && kevItems.length === 0 && (
              <EmptyState title="No KEV matches" description="No filtered findings are on the CISA KEV list." />
            )}
          </div>

          <div className="panel-divider" />
          <div className="subhead-row">
            <span>Top risk assets</span>
            <span className="muted">by composite score</span>
          </div>
          <div className="intel-asset-list">
            {(topRisks.data?.assets ?? []).slice(0, 5).map((asset) => (
              <button
                type="button"
                key={asset.id}
                className="intel-asset-row"
                onClick={() => setAssetDrawer(asset.id)}
              >
                <div>
                  <strong>{asset.hostname}</strong>
                  <span>{asset.exposure === "internet" ? "Internet" : "Internal"} · {titleCase(asset.criticality)}</span>
                </div>
                <PriorityBadge priority={asset.risk_priority} />
              </button>
            ))}
          </div>
        </Panel>
      </div>

      <VulnerabilityModal
        vulnerability={selected}
        onClose={() => setSelected(null)}
        onOpenAsset={(assetId) => {
          setSelected(null);
          setAssetDrawer(assetId);
        }}
        onChanged={reloadAll}
      />
      <AssetDrawer assetId={assetDrawer} onClose={() => setAssetDrawer(null)} />
    </>
  );
}

function VulnerabilityModal({
  vulnerability,
  onClose,
  onOpenAsset,
  onChanged,
}: {
  vulnerability: Vulnerability | null;
  onClose: () => void;
  onOpenAsset: (assetId: string) => void;
  onChanged: () => void;
}) {
  const { pushToast } = useToast();
  const detail = useApi<Vulnerability>(
    vulnerability ? `/vulnerabilities/${vulnerability.id}` : null,
  );
  const [saving, setSaving] = useState<string | null>(null);
  const item = detail.data ?? vulnerability;

  const triage = async (status: "risk_accepted" | "resolved") => {
    if (!vulnerability) return;
    setSaving(status);
    try {
      await api.updateVulnerability(vulnerability.id, { status });
      pushToast(
        status === "resolved" ? "Finding resolved" : "Risk accepted",
        `${vulnerability.cve_id} has been updated.`,
        "success",
      );
      onChanged();
      onClose();
    } catch (err) {
      pushToast("Triage failed", err instanceof Error ? err.message : "Unable to update finding", "error");
    } finally {
      setSaving(null);
    }
  };

  return (
    <Modal
      open={Boolean(vulnerability)}
      onClose={onClose}
      title={item?.cve_id ?? "Vulnerability"}
      subtitle={item?.affected_product ?? "CVE correlation detail"}
      width={720}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          {item?.asset_id && (
            <Button variant="secondary" icon={ExternalLink} onClick={() => onOpenAsset(item.asset_id)}>
              Open asset
            </Button>
          )}
          {item?.status === "open" && (
            <>
              <Button
                variant="secondary"
                loading={saving === "risk_accepted"}
                onClick={() => triage("risk_accepted")}
              >
                Risk accept
              </Button>
              <Button
                variant="primary"
                loading={saving === "resolved"}
                onClick={() => triage("resolved")}
              >
                Resolve
              </Button>
            </>
          )}
        </>
      }
    >
      {detail.loading && !detail.data && <LoadingState rows={4} />}
      {detail.error && <ErrorState message={detail.error} onRetry={detail.reload} />}
      {item && (
        <div className="vuln-detail">
          <div className="vuln-detail-top">
            <div>
              <SeverityBadge severity={item.severity} />
              {item.kev_status && <Badge tone="danger" dot>KEV</Badge>}
              <Badge tone="neutral">{titleCase(item.match_status)}</Badge>
            </div>
            <StatusBadge status={item.status} />
          </div>

          <div className="vuln-detail-grid">
            <div><span>CVSS</span><strong>{item.cvss_score?.toFixed(1) ?? "—"}</strong></div>
            <div><span>Risk</span><strong>{Math.round(item.risk_score)}</strong></div>
            <div><span>Priority</span><PriorityBadge priority={item.risk_priority} /></div>
            <div><span>Confidence</span><strong>{titleCase(item.confidence)}</strong></div>
            <div><span>First seen</span><strong>{relativeTime(item.created_at)}</strong></div>
            <div><span>Last seen</span><strong>{relativeTime(item.updated_at)}</strong></div>
          </div>

          <div className="vuln-detail-section">
            <h3>Description</h3>
            <p>{item.description || "No description supplied by the correlation feed."}</p>
          </div>

          {item.evidence && (
            <div className="vuln-detail-section">
              <h3>Evidence</h3>
              <pre>{item.evidence}</pre>
            </div>
          )}

          {item.kev_status && (
            <div className="notice notice--danger">
              <Flame size={16} />
              <span>
                This finding is listed in the CISA Known Exploited Vulnerabilities catalog.
                Remediation due {longDate(item.kev_due_date)}.
              </span>
            </div>
          )}

          {item.risk_factors && Object.keys(item.risk_factors).length > 0 && (
            <div className="vuln-detail-section">
              <h3>Risk factors</h3>
              <div className="factor-grid">
                {Object.entries(item.risk_factors).map(([key, value]) => (
                  <span key={key}>
                    <small>{titleCase(key)}</small>
                    <strong>{String(value)}</strong>
                  </span>
                ))}
              </div>
            </div>
          )}

          {(item.references ?? []).length > 0 && (
            <div className="vuln-detail-section">
              <h3>References</h3>
              <div className="reference-list">
                {item.references?.map((reference) => (
                  <a key={reference} href={reference} target="_blank" rel="noreferrer">
                    {reference} <ExternalLink size={12} />
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}
