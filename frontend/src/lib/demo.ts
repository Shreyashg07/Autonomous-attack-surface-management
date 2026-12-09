import type {
  Alert,
  Asset,
  AssetCounts,
  AssetSnapshot,
  AttackEdge,
  AttackNode,
  AttackSurface,
  ChangeEntry,
  Domain,
  Page,
  RiskPriority,
  ScanJob,
  ScanPhase,
  ScanRun,
  Summary,
  TopRisks,
  TrendPoint,
  Trends,
  User,
  Vulnerability,
} from "./types";

let seed = 20261128;
const random = () => {
  seed = (seed * 1664525 + 1013904223) >>> 0;
  return seed / 4294967296;
};

const now = new Date();
const iso = (date: Date) => date.toISOString();
const ago = (days: number, hours = 0, minutes = 0) =>
  new Date(now.getTime() - days * 86_400_000 - hours * 3_600_000 - minutes * 60_000);
const ahead = (days: number) => new Date(now.getTime() + days * 86_400_000);

const riskPriority = (score: number): RiskPriority => {
  if (score >= 85) return "P0";
  if (score >= 70) return "P1";
  if (score >= 50) return "P2";
  if (score >= 25) return "P3";
  return "P4";
};

const serviceForPort = (port: number): string => {
  const names: Record<number, string> = {
    22: "ssh",
    25: "smtp",
    80: "http",
    443: "https",
    465: "smtps",
    587: "submission",
    993: "imaps",
    3000: "http-alt",
    3306: "mysql",
    5432: "postgresql",
    8080: "http-proxy",
    8443: "https-alt",
    9090: "prometheus",
  };
  return names[port] ?? "unknown";
};

const productForPort = (port: number): string => {
  const names: Record<number, string> = {
    22: "OpenSSH",
    25: "Postfix",
    80: "nginx",
    443: "nginx",
    465: "Postfix",
    587: "Postfix",
    993: "Dovecot",
    3000: "Node.js",
    3306: "MySQL",
    5432: "PostgreSQL",
    8080: "Apache Tomcat",
    8443: "Envoy",
    9090: "Prometheus",
  };
  return names[port] ?? "unknown";
};

const domainSeeds = [
  {
    id: "dom_aegis_dynamics",
    name: "aegis-dynamics.com",
    display_name: "Aegis Dynamics",
    criticality: "critical" as const,
    lastScan: ago(0, 5, 42),
  },
  {
    id: "dom_orbital_labs",
    name: "orbital-labs.io",
    display_name: "Orbital Labs",
    criticality: "high" as const,
    lastScan: ago(0, 11, 8),
  },
  {
    id: "dom_meridian_payments",
    name: "meridian-payments.net",
    display_name: "Meridian Payments",
    criticality: "critical" as const,
    lastScan: ago(1, 2, 19),
  },
];

type AssetSeed = {
  host: string;
  domain: number;
  risk: number;
  status: "active" | "missing";
  exposure: "internet" | "internal";
  criticality: "critical" | "high" | "medium" | "low";
  ports: number[];
  tech: string[];
  ip: string;
  isNew?: boolean;
  tags: string[];
  title: string;
};

const assetSeeds: AssetSeed[] = [
  { host: "www.aegis-dynamics.com", domain: 0, risk: 92, status: "active", exposure: "internet", criticality: "critical", ports: [80, 443], tech: ["nginx", "React", "Cloudflare"], ip: "203.0.113.24", tags: ["production", "external"], title: "Aegis Dynamics" },
  { host: "api.aegis-dynamics.com", domain: 0, risk: 88, status: "active", exposure: "internet", criticality: "critical", ports: [443, 8443], tech: ["nginx", "FastAPI", "PostgreSQL"], ip: "203.0.113.31", tags: ["production", "api"], title: "Aegis API" },
  { host: "app.aegis-dynamics.com", domain: 0, risk: 76, status: "active", exposure: "internet", criticality: "high", ports: [443], tech: ["nginx", "React", "Node.js"], ip: "203.0.113.44", tags: ["production"], title: "Aegis Console" },
  { host: "admin.aegis-dynamics.com", domain: 0, risk: 81, status: "active", exposure: "internet", criticality: "critical", ports: [22, 443], tech: ["nginx", "OpenSSH", "React"], ip: "203.0.113.52", isNew: true, tags: ["production", "admin"], title: "Aegis Admin" },
  { host: "vpn.aegis-dynamics.com", domain: 0, risk: 68, status: "active", exposure: "internet", criticality: "high", ports: [443], tech: ["FortiOS", "nginx"], ip: "203.0.113.61", tags: ["remote-access"], title: "Aegis VPN" },
  { host: "mail.aegis-dynamics.com", domain: 0, risk: 54, status: "active", exposure: "internet", criticality: "medium", ports: [25, 465, 587, 993], tech: ["Postfix", "Dovecot"], ip: "203.0.113.70", tags: ["mail"], title: "Aegis Mail" },
  { host: "dev.aegis-dynamics.com", domain: 0, risk: 47, status: "active", exposure: "internal", criticality: "medium", ports: [3000, 5432], tech: ["Node.js", "PostgreSQL"], ip: "10.20.4.11", tags: ["development"], title: "Aegis Dev" },
  { host: "staging.aegis-dynamics.com", domain: 0, risk: 61, status: "active", exposure: "internal", criticality: "high", ports: [443], tech: ["nginx", "PHP", "WordPress"], ip: "10.20.4.18", isNew: true, tags: ["staging"], title: "Aegis Staging" },
  { host: "cdn.aegis-dynamics.com", domain: 0, risk: 33, status: "active", exposure: "internet", criticality: "low", ports: [443], tech: ["Cloudflare", "nginx"], ip: "203.0.113.88", tags: ["cdn"], title: "Aegis CDN" },
  { host: "status.aegis-dynamics.com", domain: 0, risk: 18, status: "active", exposure: "internet", criticality: "low", ports: [443], tech: ["Vercel", "React"], ip: "203.0.113.95", tags: ["status-page"], title: "Aegis Status" },
  { host: "www.orbital-labs.io", domain: 1, risk: 72, status: "active", exposure: "internet", criticality: "high", ports: [80, 443], tech: ["nginx", "WordPress", "PHP"], ip: "198.51.100.14", tags: ["production", "external"], title: "Orbital Labs" },
  { host: "api.orbital-labs.io", domain: 1, risk: 79, status: "active", exposure: "internet", criticality: "high", ports: [443, 8443], tech: ["Envoy", "Go", "Redis"], ip: "198.51.100.22", tags: ["production", "api"], title: "Orbital API" },
  { host: "console.orbital-labs.io", domain: 1, risk: 64, status: "active", exposure: "internet", criticality: "high", ports: [443], tech: ["nginx", "React", "Node.js"], ip: "198.51.100.31", tags: ["production"], title: "Orbital Console" },
  { host: "auth.orbital-labs.io", domain: 1, risk: 74, status: "active", exposure: "internet", criticality: "high", ports: [443], tech: ["Keycloak", "Java"], ip: "198.51.100.40", tags: ["identity"], title: "Orbital SSO" },
  { host: "assets.orbital-labs.io", domain: 1, risk: 29, status: "active", exposure: "internet", criticality: "low", ports: [443], tech: ["nginx", "React"], ip: "198.51.100.51", tags: ["marketing"], title: "Orbital Assets" },
  { host: "metrics.orbital-labs.io", domain: 1, risk: 42, status: "active", exposure: "internal", criticality: "medium", ports: [3000, 9090], tech: ["Prometheus", "Grafana"], ip: "10.30.7.12", tags: ["observability"], title: "Orbital Metrics" },
  { host: "docs.orbital-labs.io", domain: 1, risk: 22, status: "active", exposure: "internet", criticality: "low", ports: [443], tech: ["Docusaurus", "Cloudflare"], ip: "198.51.100.63", tags: ["documentation"], title: "Orbital Docs" },
  { host: "legacy.orbital-labs.io", domain: 1, risk: 58, status: "missing", exposure: "internet", criticality: "medium", ports: [80, 443, 3306], tech: ["Apache", "PHP", "MySQL"], ip: "198.51.100.77", tags: ["legacy"], title: "Orbital Legacy" },
  { host: "checkout.meridian-payments.net", domain: 2, risk: 96, status: "active", exposure: "internet", criticality: "critical", ports: [443], tech: ["nginx", "React", "Node.js"], ip: "192.0.2.11", tags: ["production", "pci"], title: "Meridian Checkout" },
  { host: "api.meridian-payments.net", domain: 2, risk: 90, status: "active", exposure: "internet", criticality: "critical", ports: [443], tech: ["Envoy", "Java", "PostgreSQL"], ip: "192.0.2.23", tags: ["production", "pci", "api"], title: "Meridian API" },
  { host: "pay.meridian-payments.net", domain: 2, risk: 84, status: "active", exposure: "internet", criticality: "critical", ports: [443], tech: ["nginx", "PHP"], ip: "192.0.2.35", tags: ["production", "pci"], title: "Meridian Pay" },
  { host: "sso.meridian-payments.net", domain: 2, risk: 77, status: "active", exposure: "internet", criticality: "high", ports: [443], tech: ["Keycloak", "Java"], ip: "192.0.2.47", tags: ["identity"], title: "Meridian SSO" },
  { host: "gateway.meridian-payments.net", domain: 2, risk: 66, status: "active", exposure: "internet", criticality: "high", ports: [443, 8443], tech: ["Envoy", "Go"], ip: "192.0.2.58", tags: ["production"], title: "Meridian Gateway" },
  { host: "portal.meridian-payments.net", domain: 2, risk: 51, status: "active", exposure: "internet", criticality: "medium", ports: [443], tech: ["nginx", "React"], ip: "192.0.2.66", tags: ["customer-portal"], title: "Meridian Portal" },
  { host: "test.meridian-payments.net", domain: 2, risk: 45, status: "active", exposure: "internal", criticality: "medium", ports: [8080, 8443], tech: ["Tomcat", "Java"], ip: "10.40.9.21", isNew: true, tags: ["test"], title: "Meridian Test" },
  { host: "old-admin.meridian-payments.net", domain: 2, risk: 69, status: "missing", exposure: "internet", criticality: "high", ports: [22, 80, 443], tech: ["Apache", "PHP", "OpenSSH"], ip: "192.0.2.79", tags: ["legacy", "admin"], title: "Meridian Old Admin" },
];

const assetId = (host: string) =>
  `ast_${host.replace(/[^a-z0-9]/g, "").slice(0, 16)}`;

const domainById = new Map(domainSeeds.map((domain) => [domain.id, domain]));
const assetDomain = new Map<string, string>();

const buildSnapshot = (seedAsset: AssetSeed): AssetSnapshot => {
  const ports = seedAsset.ports.map((port) => ({
    ip: seedAsset.ip,
    port,
    protocol: "tcp",
    state: "open",
    service: serviceForPort(port),
    product: productForPort(port),
    version: port === 22 ? "9.6p1" : port === 443 ? "1.25.3" : undefined,
  }));
  const services = ports.map((port) => ({
    ip: seedAsset.ip,
    port: port.port,
    protocol: "tcp",
    service: port.service,
    product: port.product,
    version: port.version,
  }));
  const technologies = seedAsset.tech.map((name) => ({
    name,
    version: name === "nginx" ? "1.25.3" : name === "React" ? "19.1.0" : name === "WordPress" ? "6.4.3" : undefined,
    detection_method: "fingerprint",
    confidence: "high",
  }));
  const http = seedAsset.ports.includes(443)
    ? [
        {
          url: `https://${seedAsset.host}/`,
          scheme: "https",
          port: 443,
          status_code: 200,
          final_url: `https://${seedAsset.host}/`,
          page_title: seedAsset.title,
          server_header: seedAsset.tech.includes("nginx") ? "nginx/1.25.3" : "envoy",
          content_type: "text/html; charset=utf-8",
          headers: {
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=31536000",
          },
          redirect_chain: [],
          redirect_blocked: false,
        },
      ]
    : [];
  const tls = seedAsset.ports.includes(443)
    ? [
        {
          port: 443,
          tls_version: "TLSv1.3",
          cipher: "TLS_AES_256_GCM_SHA384",
          issuer: "DigiCert Global G2",
          subject: `CN=${seedAsset.host}`,
          valid_from: iso(ago(310)),
          valid_to: iso(ahead(seedAsset.host.includes("mail") ? 9 : 48)),
          days_remaining: seedAsset.host.includes("mail") ? 9 : 48,
          expired: false,
          expiring_soon: seedAsset.host.includes("mail"),
          hostname_matches: true,
          chain_valid: true,
          is_valid: true,
          legacy_protocols_supported: seedAsset.host.includes("legacy") ? ["TLSv1.0", "TLSv1.1"] : [],
          subject_alt_names: [seedAsset.host],
        },
      ]
    : [];
  return {
    asset_id: assetId(seedAsset.host),
    hostname: seedAsset.host,
    discovery_sources: ["subdomain_enum", "dns_resolver", "certificate_transparency"],
    dns_records: { A: [seedAsset.ip], AAAA: [], CNAME: [], MX: [], NS: [] },
    ip_addresses: [seedAsset.ip],
    http_information: http,
    open_ports: ports,
    detected_services: services,
    technologies,
    ssl_information: tls,
    vulnerabilities: [],
  };
};

const assets: Asset[] = assetSeeds.map((seedAsset, index) => {
  const domain = domainSeeds[seedAsset.domain];
  const asset: Asset = {
    id: assetId(seedAsset.host),
    external_asset_id: assetId(seedAsset.host),
    hostname: seedAsset.host,
    status: seedAsset.status,
    criticality: seedAsset.criticality,
    criticality_source: "domain",
    exposure: seedAsset.exposure,
    tags: seedAsset.tags,
    first_seen_at: iso(seedAsset.isNew ? ago(2) : ago(42 + index * 3)),
    last_seen_at: iso(seedAsset.status === "missing" ? ago(2) : ago(0, (index % 7) + 1)),
    missing_since: seedAsset.status === "missing" ? iso(ago(1)) : null,
    risk_score: seedAsset.risk,
    risk_priority: riskPriority(seedAsset.risk),
    latest_scan_asset_id: assetId(seedAsset.host),
    is_new: seedAsset.isNew,
    current_snapshot: buildSnapshot(seedAsset),
    domains: [{ id: domain.id, name: domain.name }],
    ip_addresses: [
      {
        id: `ip_${seedAsset.host.replace(/[^a-z0-9]/g, "")}`,
        address: seedAsset.ip,
        is_public: seedAsset.exposure === "internet",
        first_seen_at: iso(ago(42 + index * 3)),
        last_seen_at: iso(ago(0, 1)),
      },
    ],
  };
  assetDomain.set(asset.id, domain.id);
  return asset;
});

const assetByHost = new Map(assets.map((asset) => [asset.hostname, asset]));

type VulnSeed = {
  cve: string;
  asset: string;
  severity: "critical" | "high" | "medium" | "low";
  cvss: number;
  risk: number;
  kev: boolean;
  product: string;
  version: string;
  description: string;
};

const vulnSeeds: VulnSeed[] = [
  { cve: "CVE-2024-3400", asset: "www.aegis-dynamics.com", severity: "critical", cvss: 10.0, risk: 98, kev: true, product: "Palo Alto PAN-OS", version: "11.1.0", description: "Command injection in the GlobalProtect feature allows an unauthenticated attacker to execute arbitrary code with root privileges." },
  { cve: "CVE-2024-6387", asset: "checkout.meridian-payments.net", severity: "critical", cvss: 9.8, risk: 95, kev: true, product: "OpenSSH", version: "9.5p1", description: "Signal handler race condition in OpenSSH server permits unauthenticated remote code execution as root." },
  { cve: "CVE-2024-3094", asset: "api.meridian-payments.net", severity: "critical", cvss: 9.8, risk: 91, kev: false, product: "xz-utils", version: "5.6.1", description: "Malicious code in the xz library can hijack authentication in sshd through liblzma." },
  { cve: "CVE-2021-44228", asset: "pay.meridian-payments.net", severity: "high", cvss: 10.0, risk: 88, kev: true, product: "Apache Log4j", version: "2.14.1", description: "JNDI lookup injection in Log4j permits remote code execution when user-controlled strings are logged." },
  { cve: "CVE-2023-44487", asset: "www.orbital-labs.io", severity: "high", cvss: 7.5, risk: 82, kev: false, product: "HTTP/2", version: "nginx 1.25.3", description: "HTTP/2 Rapid Reset allows a remote attacker to exhaust server resources through stream cancellation." },
  { cve: "CVE-2023-38408", asset: "admin.aegis-dynamics.com", severity: "high", cvss: 9.8, risk: 78, kev: false, product: "OpenSSH", version: "9.2p1", description: "PKCS#11 provider loading in ssh-agent permits remote code execution through a crafted agent forwarding chain." },
  { cve: "CVE-2022-22965", asset: "api.orbital-labs.io", severity: "high", cvss: 9.8, risk: 76, kev: false, product: "Spring Framework", version: "5.3.17", description: "Spring4Shell data binding flaw allows remote code execution on JDK 9+ deployments." },
  { cve: "CVE-2024-21762", asset: "vpn.aegis-dynamics.com", severity: "medium", cvss: 9.8, risk: 63, kev: false, product: "FortiOS", version: "7.4.2", description: "Out-of-bounds write in SSL VPN may allow an unauthenticated attacker to execute code or commands." },
  { cve: "CVE-2023-34362", asset: "legacy.orbital-labs.io", severity: "medium", cvss: 9.8, risk: 58, kev: false, product: "MOVEit Transfer", version: "2023.0.0", description: "SQL injection in MOVEit Transfer may lead to escalated privileges and unauthorized access." },
];

const vulnerabilities: Vulnerability[] = vulnSeeds.map((vulnSeed, index) => {
  const asset = assetByHost.get(vulnSeed.asset)!;
  return {
    id: `vuln_${index + 1}`,
    asset_id: asset.id,
    cve_id: vulnSeed.cve,
    severity: vulnSeed.severity,
    cvss_score: vulnSeed.cvss,
    kev_status: vulnSeed.kev,
    kev_due_date: vulnSeed.kev ? iso(ahead(11 + index)) : null,
    status: "open",
    match_status: "matched",
    confidence: "high",
    risk_score: vulnSeed.risk,
    risk_priority: riskPriority(vulnSeed.risk),
    first_seen_scan_id: `scan_run_${(index % 5) + 1}`,
    last_seen_scan_id: "scan_run_1",
    resolved_scan_id: null,
    resolved_reason: null,
    assignee_user_id: null,
    created_at: iso(ago(2 + index * 2)),
    updated_at: iso(ago(0, index + 1)),
    asset_hostname: asset.hostname,
    affected_product: vulnSeed.product,
    detected_version: vulnSeed.version,
    affected_version_range: ">= 0.0.0",
    description: vulnSeed.description,
    evidence: `Fingerprint matched ${vulnSeed.product} ${vulnSeed.version} on ${asset.hostname}.`,
    references: [`https://nvd.nist.gov/vuln/detail/${vulnSeed.cve}`],
    triage_notes: null,
    risk_factors: {
      exposure: asset.exposure,
      criticality: asset.criticality,
      kev: vulnSeed.kev,
      confidence: "high",
    },
  };
});

for (const vulnerability of vulnerabilities) {
  const asset = assets.find((item) => item.id === vulnerability.asset_id);
  if (asset?.current_snapshot) {
    asset.current_snapshot.vulnerabilities = [
      ...(asset.current_snapshot.vulnerabilities ?? []),
      { cve_id: vulnerability.cve_id, severity: vulnerability.severity, cvss_score: vulnerability.cvss_score },
    ];
  }
}

const countsFor = (asset: Asset): AssetCounts => ({
  open_vulnerabilities: vulnerabilities.filter((vuln) => vuln.asset_id === asset.id && vuln.status === "open").length,
  kev_vulnerabilities: vulnerabilities.filter((vuln) => vuln.asset_id === asset.id && vuln.status === "open" && vuln.kev_status).length,
  services: asset.current_snapshot?.detected_services?.length ?? 0,
  http_endpoints: asset.current_snapshot?.http_information?.length ?? 0,
  technologies: asset.current_snapshot?.technologies?.length ?? 0,
  tls_endpoints: asset.current_snapshot?.ssl_information?.length ?? 0,
});

for (const asset of assets) {
  asset.counts = countsFor(asset);
}

const domains: Domain[] = domainSeeds.map((domainSeed) => {
  const domainAssets = assets.filter((asset) => assetDomain.get(asset.id) === domainSeed.id);
  return {
    id: domainSeed.id,
    name: domainSeed.name,
    display_name: domainSeed.display_name,
    criticality: domainSeed.criticality,
    monitoring_enabled: true,
    authorization_reference: "AUTH-2026-0042",
    tags: domainSeed.name.includes("payments") ? ["pci", "production"] : ["production"],
    last_scan_at: iso(domainSeed.lastScan),
    created_at: iso(ago(180)),
    updated_at: iso(ago(1)),
    asset_count: domainAssets.length,
    open_vulnerability_count: vulnerabilities.filter(
      (vuln) => vuln.status === "open" && domainAssets.some((asset) => asset.id === vuln.asset_id),
    ).length,
    schedule: {
      id: `schedule_${domainSeed.id}`,
      domain_id: domainSeed.id,
      cron: "0 */6 * * *",
      timezone: "UTC",
      enabled: true,
      options: { modules: ["subdomain_enum", "port_scanner", "http_probe", "cve_correlator"] },
      next_run_at: iso(ahead(0.2)),
      last_run_at: iso(domainSeed.lastScan),
    },
  };
});

const openVulnerabilities = vulnerabilities.filter((vuln) => vuln.status === "open");
const techCounts = new Map<string, number>();
for (const asset of assets) {
  for (const technology of asset.current_snapshot?.technologies ?? []) {
    techCounts.set(technology.name, (techCounts.get(technology.name) ?? 0) + 1);
  }
}
const topTechnologies = [...techCounts.entries()]
  .map(([name, count]) => ({ name, count }))
  .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
  .slice(0, 8);

const uniquePorts = new Set<string>();
for (const asset of assets) {
  for (const port of asset.current_snapshot?.open_ports ?? []) {
    uniquePorts.add(`${asset.id}:${port.port}`);
  }
}

const severityDistribution: Record<string, number> = {};
for (const vuln of openVulnerabilities) {
  severityDistribution[vuln.severity] = (severityDistribution[vuln.severity] ?? 0) + 1;
}

const exposureDistribution: Record<string, number> = {};
for (const asset of assets.filter((item) => item.status === "active")) {
  exposureDistribution[asset.exposure] = (exposureDistribution[asset.exposure] ?? 0) + 1;
}

const priorityDistribution: Record<string, number> = {};
for (const asset of assets.filter((item) => item.status === "active")) {
  priorityDistribution[asset.risk_priority] = (priorityDistribution[asset.risk_priority] ?? 0) + 1;
}

const makeSummary = (): Summary => ({
  domains: domains.length,
  assets_total: assets.length,
  assets_active: assets.filter((asset) => asset.status === "active").length,
  assets_new_24h: assets.filter((asset) => asset.is_new || (asset.first_seen_at && new Date(asset.first_seen_at) > ago(1))).length,
  vulnerabilities_total: 23,
  open_vulnerabilities: openVulnerabilities.length,
  open_ports: uniquePorts.size,
  top_technologies: topTechnologies,
  critical_vulnerabilities: openVulnerabilities.filter((vuln) => vuln.severity === "critical").length,
  high_vulnerabilities: openVulnerabilities.filter((vuln) => vuln.severity === "high").length,
  kev_vulnerabilities: openVulnerabilities.filter((vuln) => vuln.kev_status).length,
  open_alerts: 7,
  scans_24h: 14,
  running_scans: 1,
  queued_scans: 1,
  last_scan_at: iso(ago(0, 0, 6)),
  severity_distribution: severityDistribution,
  exposure_distribution: exposureDistribution,
  asset_risk_priorities: priorityDistribution,
});

const makeTrends = (days: number): Trends => {
  const series: TrendPoint[] = [];
  for (let offset = days - 1; offset >= 0; offset -= 1) {
    const date = new Date(now.getTime() - offset * 86_400_000);
    const baseline = Math.max(0, Math.round(1.4 + Math.sin((days - offset) / 2.7) * 1.6 + random() * 2.2));
    const detected = offset === 0 ? 6 : offset === 4 ? 5 : baseline;
    const resolved = offset === 0 ? 2 : offset === 3 ? 3 : Math.max(0, Math.round(random() * 2.4));
    const scans = offset === 0 ? 4 : 1 + Math.round(random() * 3);
    series.push({ date: date.toISOString().slice(0, 10), detected, resolved, scans });
  }
  return { days, series };
};

const trendCache = new Map<number, Trends>();
const getTrends = (days: number) => {
  const clamped = [7, 30, 90].includes(days) ? days : 30;
  if (!trendCache.has(clamped)) trendCache.set(clamped, makeTrends(clamped));
  return trendCache.get(clamped)!;
};

const makeTopRisks = (limit = 10): TopRisks => ({
  assets: [...assets]
    .filter((asset) => asset.status === "active")
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, limit)
    .map((asset) => ({
      id: asset.id,
      hostname: asset.hostname,
      exposure: asset.exposure,
      criticality: asset.criticality,
      risk_score: asset.risk_score,
      risk_priority: asset.risk_priority,
      status: asset.status,
    })),
  vulnerabilities: [...openVulnerabilities]
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, limit)
    .map((vuln) => ({
      id: vuln.id,
      cve_id: vuln.cve_id,
      severity: vuln.severity,
      risk_score: vuln.risk_score,
      risk_priority: vuln.risk_priority,
      kev_status: vuln.kev_status,
      asset_id: vuln.asset_id,
      asset_hostname: vuln.asset_hostname ?? null,
    })),
});

const makeAttackSurface = (domainId?: string | null, limit = 60): AttackSurface => {
  const selectedDomains = domainId
    ? domains.filter((domain) => domain.id === domainId)
    : domains;
  const selectedDomainIds = new Set(selectedDomains.map((domain) => domain.id));
  const selectedAssets = assets
    .filter((asset) => selectedDomainIds.has(assetDomain.get(asset.id) ?? ""))
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, limit);
  const nodes: AttackNode[] = [];
  const edges: AttackEdge[] = [];
  for (const domain of selectedDomains) {
    nodes.push({
      id: `domain:${domain.id}`,
      type: "domain",
      label: domain.name,
      domain_id: domain.id,
      criticality: domain.criticality,
    });
  }
  let serviceCount = 0;
  let ipCount = 0;
  for (const asset of selectedAssets) {
    nodes.push({
      id: `asset:${asset.id}`,
      type: "asset",
      label: asset.hostname,
      asset_id: asset.id,
      status: asset.status,
      exposure: asset.exposure,
      criticality: asset.criticality,
      risk_score: asset.risk_score,
      risk_priority: asset.risk_priority,
      is_new: asset.is_new || new Date(asset.first_seen_at) > ago(7),
    });
    const domainIdForAsset = assetDomain.get(asset.id);
    if (domainIdForAsset) {
      edges.push({
        source: `domain:${domainIdForAsset}`,
        target: `asset:${asset.id}`,
        type: "domain_asset",
      });
    }
    const ip = asset.ip_addresses?.[0];
    if (ip) {
      ipCount += 1;
      nodes.push({
        id: `ip:${asset.id}`,
        type: "ip",
        label: ip.address,
        is_public: ip.is_public,
      });
      edges.push({ source: `asset:${asset.id}`, target: `ip:${asset.id}`, type: "asset_ip" });
    }
    const services = (asset.current_snapshot?.detected_services ?? []).slice(0, 3);
    for (const service of services) {
      serviceCount += 1;
      const nodeId = `service:${asset.id}:${service.port}`;
      nodes.push({
        id: nodeId,
        type: "service",
        label: `${service.port}/${service.protocol ?? "tcp"}`,
        service: service.service ?? service.product ?? "unknown",
      });
      edges.push({ source: `asset:${asset.id}`, target: nodeId, type: "asset_service" });
    }
  }
  return {
    nodes,
    edges,
    domains: selectedDomains.map((domain) => ({
      id: domain.id,
      name: domain.name,
      criticality: domain.criticality,
    })),
    stats: {
      domains: selectedDomains.length,
      assets: selectedAssets.length,
      ips: ipCount,
      services: serviceCount,
      new_assets: selectedAssets.filter((asset) => asset.is_new || new Date(asset.first_seen_at) > ago(7)).length,
    },
  };
};

const scanPhases = (status: string): ScanPhase[] => {
  const definitions: { phase: string; counts: Record<string, number> }[] = [
    { phase: "subdomain_enum", counts: { candidates: 42, discovered: 11 } },
    { phase: "dns_resolver", counts: { resolved: 11, failed: 1 } },
    { phase: "port_scanner", counts: { hosts: 11, open_ports: 24 } },
    { phase: "http_probe", counts: { endpoints: 14, live: 12 } },
    { phase: "tech_fingerprint", counts: { technologies: 19, hosts: 10 } },
    { phase: "ssl_analyzer", counts: { certificates: 9, expiring: 1 } },
    { phase: "cve_correlator", counts: { matches: 9, kev: 3 } },
  ];
  const running = status === "running";
  const completed = status === "completed";
  return definitions.map((definition, index) => ({
    ...definition,
    phase_order: index + 1,
    status: completed ? "ok" : running ? (index < 4 ? "ok" : index === 4 ? "running" : "pending") : "pending",
    started_at: iso(ago(0, 0, 12 - index)),
    finished_at: completed || (running && index < 4) ? iso(ago(0, 0, 11 - index)) : null,
    duration_seconds: completed || (running && index < 4) ? 3 + index * 2 : null,
    warnings: [],
    errors: [],
  }));
};

const runningJob: ScanJob = {
  id: "job_running_1",
  domain_id: domains[0].id,
  domain_name: domains[0].name,
  scan_id: "scn_9f2c41e8a7",
  trigger_type: "manual",
  status: "running",
  progress: 68,
  current_phase: "service_detection",
  attempt: 1,
  exit_code: null,
  error_code: null,
  error_message: null,
  scan_run_id: null,
  requested_at: iso(ago(0, 0, 4)),
  started_at: iso(ago(0, 0, 3)),
  finished_at: null,
  options: { modules: ["subdomain_enum", "dns_resolver", "port_scanner", "http_probe", "tech_fingerprint", "ssl_analyzer", "cve_correlator"], lab_mode: false },
};

const jobs: ScanJob[] = [
  runningJob,
  {
    id: "job_queued_1",
    domain_id: domains[2].id,
    domain_name: domains[2].name,
    scan_id: "scn_4b7d02c1e9",
    trigger_type: "scheduled",
    status: "queued",
    progress: 0,
    current_phase: "queued",
    attempt: 1,
    exit_code: null,
    error_code: null,
    error_message: null,
    scan_run_id: null,
    requested_at: iso(ago(0, 0, 1)),
    started_at: null,
    finished_at: null,
    options: { modules: ["subdomain_enum", "port_scanner", "http_probe", "cve_correlator"] },
  },
  {
    id: "job_completed_1",
    domain_id: domains[1].id,
    domain_name: domains[1].name,
    scan_id: "scn_7c31aa9d2b",
    trigger_type: "scheduled",
    status: "completed",
    progress: 100,
    current_phase: "completed",
    attempt: 1,
    exit_code: 0,
    error_code: null,
    error_message: null,
    scan_run_id: "scan_run_1",
    requested_at: iso(ago(0, 1)),
    started_at: iso(ago(0, 1, 2)),
    finished_at: iso(ago(0, 1, 8)),
    options: {},
  },
  {
    id: "job_completed_2",
    domain_id: domains[0].id,
    domain_name: domains[0].name,
    scan_id: "scn_6e11bcf4d0",
    trigger_type: "manual",
    status: "completed",
    progress: 100,
    current_phase: "completed",
    attempt: 1,
    exit_code: 0,
    error_code: null,
    error_message: null,
    scan_run_id: "scan_run_2",
    requested_at: iso(ago(0, 6)),
    started_at: iso(ago(0, 6, 1)),
    finished_at: iso(ago(0, 6, 7)),
    options: {},
  },
  {
    id: "job_failed_1",
    domain_id: domains[1].id,
    domain_name: domains[1].name,
    scan_id: "scn_a1e8d7c320",
    trigger_type: "scheduled",
    status: "failed",
    progress: 42,
    current_phase: "port_scanner",
    attempt: 2,
    exit_code: 2,
    error_code: "SCANNER_TIMEOUT",
    error_message: "Scanner exceeded configured max duration while probing 198.51.100.0/24.",
    scan_run_id: null,
    requested_at: iso(ago(1, 4)),
    started_at: iso(ago(1, 4, 1)),
    finished_at: iso(ago(1, 3, 41)),
    options: {},
  },
  {
    id: "job_completed_3",
    domain_id: domains[2].id,
    domain_name: domains[2].name,
    scan_id: "scn_2d04f9ab61",
    trigger_type: "scheduled",
    status: "completed",
    progress: 100,
    current_phase: "completed",
    attempt: 1,
    exit_code: 0,
    error_code: null,
    error_message: null,
    scan_run_id: "scan_run_3",
    requested_at: iso(ago(1, 2)),
    started_at: iso(ago(1, 2, 1)),
    finished_at: iso(ago(1, 2, 9)),
    options: {},
  },
  {
    id: "job_completed_4",
    domain_id: domains[0].id,
    domain_name: domains[0].name,
    scan_id: "scn_b72f1e44a8",
    trigger_type: "scheduled",
    status: "completed",
    progress: 100,
    current_phase: "completed",
    attempt: 1,
    exit_code: 0,
    error_code: null,
    error_message: null,
    scan_run_id: "scan_run_4",
    requested_at: iso(ago(2, 5)),
    started_at: iso(ago(2, 5, 1)),
    finished_at: iso(ago(2, 5, 8)),
    options: {},
  },
];

const scanRuns: ScanRun[] = [
  {
    id: "scan_run_1",
    scan_id: "scn_7c31aa9d2b",
    domain_id: domains[1].id,
    domain_name: domains[1].name,
    job_id: "job_completed_1",
    schema_version: "1.0.0",
    scanner_name: "AegisASM Scanner Engine",
    scanner_version: "0.1.0",
    scan_timestamp: iso(ago(0, 1, 6)),
    received_at: iso(ago(0, 1, 8)),
    status: "completed",
    aborted: false,
    environment: "production",
    previous_scan_id: "scan_run_5",
    diff_status: "completed",
    risk_status: "completed",
    validation_status: "valid",
    validation_errors: [],
    artifact_available: true,
    summary: { assets: 8, new_assets: 1, removed_assets: 0, open_ports: 17, vulnerabilities: 3 },
    phases: scanPhases("completed"),
    diff: { id: "diff_1", previous_scan_run_id: "scan_run_5", status: "completed", algorithm_version: "1", counts: { added: 2, removed: 0, changed: 5 } },
  },
  {
    id: "scan_run_2",
    scan_id: "scn_6e11bcf4d0",
    domain_id: domains[0].id,
    domain_name: domains[0].name,
    job_id: "job_completed_2",
    schema_version: "1.0.0",
    scanner_name: "AegisASM Scanner Engine",
    scanner_version: "0.1.0",
    scan_timestamp: iso(ago(0, 6, 4)),
    received_at: iso(ago(0, 6, 7)),
    status: "completed",
    aborted: false,
    environment: "production",
    previous_scan_id: "scan_run_4",
    diff_status: "completed",
    risk_status: "completed",
    validation_status: "valid",
    validation_errors: [],
    artifact_available: true,
    summary: { assets: 10, new_assets: 1, removed_assets: 0, open_ports: 21, vulnerabilities: 4 },
    phases: scanPhases("completed"),
    diff: { id: "diff_2", previous_scan_run_id: "scan_run_4", status: "completed", algorithm_version: "1", counts: { added: 3, removed: 0, changed: 8 } },
  },
  {
    id: "scan_run_3",
    scan_id: "scn_2d04f9ab61",
    domain_id: domains[2].id,
    domain_name: domains[2].name,
    job_id: "job_completed_3",
    schema_version: "1.0.0",
    scanner_name: "AegisASM Scanner Engine",
    scanner_version: "0.1.0",
    scan_timestamp: iso(ago(1, 2, 4)),
    received_at: iso(ago(1, 2, 9)),
    status: "completed",
    aborted: false,
    environment: "production",
    previous_scan_id: null,
    diff_status: "baseline",
    risk_status: "completed",
    validation_status: "valid",
    validation_errors: [],
    artifact_available: true,
    summary: { assets: 8, new_assets: 8, removed_assets: 0, open_ports: 14, vulnerabilities: 2 },
    phases: scanPhases("completed"),
    diff: { id: "diff_3", previous_scan_run_id: null, status: "baseline", algorithm_version: "1", counts: { added: 8, removed: 0, changed: 0 } },
  },
  {
    id: "scan_run_4",
    scan_id: "scn_b72f1e44a8",
    domain_id: domains[0].id,
    domain_name: domains[0].name,
    job_id: "job_completed_4",
    schema_version: "1.0.0",
    scanner_name: "AegisASM Scanner Engine",
    scanner_version: "0.1.0",
    scan_timestamp: iso(ago(2, 5, 3)),
    received_at: iso(ago(2, 5, 8)),
    status: "completed",
    aborted: false,
    environment: "production",
    previous_scan_id: null,
    diff_status: "completed",
    risk_status: "completed",
    validation_status: "valid",
    validation_errors: [],
    artifact_available: true,
    summary: { assets: 9, new_assets: 2, removed_assets: 0, open_ports: 19, vulnerabilities: 3 },
    phases: scanPhases("completed"),
    diff: { id: "diff_4", previous_scan_run_id: null, status: "completed", algorithm_version: "1", counts: { added: 2, removed: 1, changed: 4 } },
  },
  {
    id: "scan_run_5",
    scan_id: "scn_88ab11d9f2",
    domain_id: domains[1].id,
    domain_name: domains[1].name,
    job_id: null,
    schema_version: "1.0.0",
    scanner_name: "AegisASM Scanner Engine",
    scanner_version: "0.1.0",
    scan_timestamp: iso(ago(3, 8)),
    received_at: iso(ago(3, 8, 2)),
    status: "completed",
    aborted: false,
    environment: "production",
    previous_scan_id: null,
    diff_status: "completed",
    risk_status: "completed",
    validation_status: "valid",
    validation_errors: [],
    artifact_available: true,
    summary: { assets: 8, new_assets: 1, removed_assets: 1, open_ports: 16, vulnerabilities: 2 },
    phases: scanPhases("completed"),
  },
  {
    id: "scan_run_6",
    scan_id: "scn_c20e4fa711",
    domain_id: domains[2].id,
    domain_name: domains[2].name,
    job_id: null,
    schema_version: "1.0.0",
    scanner_name: "AegisASM Scanner Engine",
    scanner_version: "0.1.0",
    scan_timestamp: iso(ago(4, 12)),
    received_at: iso(ago(4, 12, 3)),
    status: "completed",
    aborted: false,
    environment: "production",
    previous_scan_id: null,
    diff_status: "completed",
    risk_status: "completed",
    validation_status: "valid",
    validation_errors: [],
    artifact_available: true,
    summary: { assets: 7, new_assets: 0, removed_assets: 0, open_ports: 12, vulnerabilities: 2 },
    phases: scanPhases("completed"),
  },
];

const alertSeeds: {
  type: string;
  severity: Alert["severity"];
  title: string;
  message: string;
  status: string;
  entity: string;
  ageHours: number;
}[] = [
  { type: "kev_vulnerability", severity: "critical", title: "KEV exploit path on www.aegis-dynamics.com", message: "CVE-2024-3400 is listed in CISA KEV and matched PAN-OS on an internet-facing asset. Patch window: 7 days.", status: "open", entity: "vuln_1", ageHours: 1 },
  { type: "new_asset", severity: "high", title: "New internet-facing asset discovered", message: "admin.aegis-dynamics.com was discovered by subdomain enumeration and exposes SSH + HTTPS.", status: "open", entity: assetId("admin.aegis-dynamics.com"), ageHours: 2 },
  { type: "certificate_expiring", severity: "high", title: "TLS certificate expires in 9 days", message: "mail.aegis-dynamics.com presents a certificate that expires on " + ahead(9).toISOString().slice(0, 10) + ".", status: "open", entity: assetId("mail.aegis-dynamics.com"), ageHours: 3 },
  { type: "new_vulnerability", severity: "critical", title: "Critical RCE matched on checkout", message: "CVE-2024-6387 (regreSSHion) matched OpenSSH 9.5p1 on checkout.meridian-payments.net.", status: "open", entity: "vuln_2", ageHours: 4 },
  { type: "port_opened", severity: "medium", title: "MySQL exposed on legacy asset", message: "Port 3306/tcp became reachable on legacy.orbital-labs.io. The asset is now missing from DNS.", status: "open", entity: assetId("legacy.orbital-labs.io"), ageHours: 7 },
  { type: "new_asset", severity: "medium", title: "Staging surface expanded", message: "test.meridian-payments.net was added to the attack surface with two open web ports.", status: "open", entity: assetId("test.meridian-payments.net"), ageHours: 9 },
  { type: "kev_vulnerability", severity: "critical", title: "Log4Shell still reachable", message: "CVE-2021-44228 remains open on pay.meridian-payments.net after two scans.", status: "open", entity: "vuln_4", ageHours: 12 },
  { type: "asset_missing", severity: "high", title: "Production asset disappeared", message: "legacy.orbital-labs.io has not resolved for two consecutive scans and is marked missing.", status: "acknowledged", entity: assetId("legacy.orbital-labs.io"), ageHours: 26 },
  { type: "scan_failed", severity: "high", title: "Scheduled scan failed", message: "orbital-labs.io scan exceeded the configured 900 second duration during port scanning.", status: "resolved", entity: "job_failed_1", ageHours: 31 },
  { type: "technology_detected", severity: "low", title: "WordPress detected on staging", message: "WordPress 6.4.3 was fingerprinted on staging.aegis-dynamics.com.", status: "resolved", entity: assetId("staging.aegis-dynamics.com"), ageHours: 44 },
];

const alerts: Alert[] = alertSeeds.map((alertSeed, index) => ({
  id: `alert_${index + 1}`,
  type: alertSeed.type,
  severity: alertSeed.severity,
  title: alertSeed.title,
  message: alertSeed.message,
  status: alertSeed.status,
  domain_id: index % 3 === 0 ? domains[0].id : index % 3 === 1 ? domains[2].id : domains[1].id,
  scan_run_id: "scan_run_1",
  diff_id: null,
  entity_type: alertSeed.entity.startsWith("vuln") ? "vulnerability" : "asset",
  entity_id: alertSeed.entity,
  first_seen_at: iso(ago(0, alertSeed.ageHours)),
  last_seen_at: iso(ago(0, Math.max(0, alertSeed.ageHours - 1))),
  acknowledged_by: alertSeed.status === "acknowledged" ? "demo-user" : null,
  acknowledged_at: alertSeed.status === "acknowledged" ? iso(ago(0, 4)) : null,
  resolved_by: alertSeed.status === "resolved" ? "demo-user" : null,
  resolved_at: alertSeed.status === "resolved" ? iso(ago(0, 3)) : null,
}));

const changeSeeds: {
  change_type: string;
  entity_type: string;
  entity_key: string;
  severity: Alert["severity"];
  ageHours: number;
  asset: string;
  before: Record<string, unknown> | null;
  after: Record<string, unknown> | null;
  fields?: { field: string; before: unknown; after: unknown }[];
}[] = [
  { change_type: "asset_added", entity_type: "asset", entity_key: "admin.aegis-dynamics.com", severity: "high", ageHours: 1, asset: "admin.aegis-dynamics.com", before: null, after: { hostname: "admin.aegis-dynamics.com", ports: [22, 443] } },
  { change_type: "cve_detected", entity_type: "vulnerability", entity_key: "CVE-2024-3400", severity: "critical", ageHours: 2, asset: "www.aegis-dynamics.com", before: null, after: { cve_id: "CVE-2024-3400", cvss: 10.0 } },
  { change_type: "port_opened", entity_type: "port", entity_key: "3306/tcp", severity: "medium", ageHours: 3, asset: "legacy.orbital-labs.io", before: { state: "closed" }, after: { state: "open", service: "mysql" }, fields: [{ field: "state", before: "closed", after: "open" }] },
  { change_type: "asset_added", entity_type: "asset", entity_key: "test.meridian-payments.net", severity: "medium", ageHours: 5, asset: "test.meridian-payments.net", before: null, after: { hostname: "test.meridian-payments.net", ports: [8080, 8443] } },
  { change_type: "technology_added", entity_type: "technology", entity_key: "WordPress 6.4.3", severity: "low", ageHours: 7, asset: "staging.aegis-dynamics.com", before: null, after: { name: "WordPress", version: "6.4.3" } },
  { change_type: "cve_detected", entity_type: "vulnerability", entity_key: "CVE-2024-6387", severity: "critical", ageHours: 8, asset: "checkout.meridian-payments.net", before: null, after: { cve_id: "CVE-2024-6387", cvss: 9.8 } },
  { change_type: "certificate_expiring", entity_type: "certificate", entity_key: "mail.aegis-dynamics.com:443", severity: "high", ageHours: 10, asset: "mail.aegis-dynamics.com", before: { days_remaining: 48 }, after: { days_remaining: 9 }, fields: [{ field: "days_remaining", before: 48, after: 9 }] },
  { change_type: "asset_removed", entity_type: "asset", entity_key: "legacy.orbital-labs.io", severity: "high", ageHours: 26, asset: "legacy.orbital-labs.io", before: { status: "active" }, after: { status: "missing" } },
  { change_type: "service_changed", entity_type: "service", entity_key: "443/tcp", severity: "low", ageHours: 28, asset: "api.aegis-dynamics.com", before: { product: "nginx", version: "1.24.0" }, after: { product: "nginx", version: "1.25.3" }, fields: [{ field: "version", before: "1.24.0", after: "1.25.3" }] },
  { change_type: "cve_resolved", entity_type: "vulnerability", entity_key: "CVE-2023-44487", severity: "low", ageHours: 31, asset: "api.orbital-labs.io", before: { status: "open" }, after: { status: "resolved" } },
  { change_type: "port_closed", entity_type: "port", entity_key: "8080/tcp", severity: "low", ageHours: 34, asset: "dev.aegis-dynamics.com", before: { state: "open" }, after: { state: "closed" } },
  { change_type: "cve_detected", entity_type: "vulnerability", entity_key: "CVE-2024-3094", severity: "critical", ageHours: 36, asset: "api.meridian-payments.net", before: null, after: { cve_id: "CVE-2024-3094", cvss: 9.8 } },
  { change_type: "asset_added", entity_type: "asset", entity_key: "staging.aegis-dynamics.com", severity: "medium", ageHours: 40, asset: "staging.aegis-dynamics.com", before: null, after: { hostname: "staging.aegis-dynamics.com" } },
  { change_type: "technology_added", entity_type: "technology", entity_key: "React 19.1.0", severity: "info", ageHours: 44, asset: "console.orbital-labs.io", before: null, after: { name: "React", version: "19.1.0" } },
  { change_type: "certificate_changed", entity_type: "certificate", entity_key: "www.orbital-labs.io:443", severity: "low", ageHours: 48, asset: "www.orbital-labs.io", before: { issuer: "Let's Encrypt R3" }, after: { issuer: "DigiCert Global G2" } },
  { change_type: "port_opened", entity_type: "port", entity_key: "8443/tcp", severity: "medium", ageHours: 52, asset: "gateway.meridian-payments.net", before: { state: "closed" }, after: { state: "open" } },
];

const changes: ChangeEntry[] = changeSeeds.map((changeSeed, index) => {
  const asset = assetByHost.get(changeSeed.asset);
  return {
    id: `change_${index + 1}`,
    diff_id: `diff_${(index % 4) + 1}`,
    asset_id: asset?.id ?? null,
    entity_type: changeSeed.entity_type,
    entity_key: changeSeed.entity_key,
    change_type: changeSeed.change_type,
    before: changeSeed.before,
    after: changeSeed.after,
    field_changes: changeSeed.fields ?? [],
    severity: changeSeed.severity,
    created_at: iso(ago(0, changeSeed.ageHours)),
    scan_run_id: `scan_run_${(index % 5) + 1}`,
    domain_id: asset ? assetDomain.get(asset.id) : domains[0].id,
  };
});

const makeActivity = (limit = 20) => {
  const items = [
    ...alerts.map((alert) => ({
      type: "alert",
      timestamp: alert.last_seen_at,
      title: alert.title,
      detail: alert.severity,
      id: alert.id,
    })),
    ...scanRuns.slice(0, 5).map((run) => ({
      type: "scan",
      timestamp: run.received_at,
      title: `Scan completed · ${run.domain_name}`,
      detail: `${(run.summary?.assets as number) ?? 0} assets observed`,
      id: run.id,
    })),
    ...changes.slice(0, 8).map((change) => ({
      type: "change",
      timestamp: change.created_at,
      title: change.change_type.replace(/_/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase()),
      detail: change.entity_key,
      id: change.id,
      scan_run_id: change.scan_run_id,
    })),
  ].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  return { items: items.slice(0, limit) };
};

const parsePage = (params: URLSearchParams) => ({
  page: Math.max(1, Number(params.get("page") ?? 1)),
  pageSize: Math.min(200, Math.max(1, Number(params.get("page_size") ?? 50))),
});

const pageOf = <T,>(items: T[], params: URLSearchParams): Page<T> => {
  const { page, pageSize } = parsePage(params);
  return {
    items: items.slice((page - 1) * pageSize, page * pageSize),
    total: items.length,
    page,
    page_size: pageSize,
  };
};

const filterAssets = (params: URLSearchParams) => {
  let filtered = [...assets];
  const q = (params.get("q") ?? "").toLowerCase();
  if (q) filtered = filtered.filter((asset) => asset.hostname.toLowerCase().includes(q));
  const domainId = params.get("domain_id");
  if (domainId) filtered = filtered.filter((asset) => assetDomain.get(asset.id) === domainId);
  for (const key of ["status", "criticality", "exposure", "risk_priority"] as const) {
    const value = params.get(key);
    if (value) filtered = filtered.filter((asset) => asset[key] === value);
  }
  const minRisk = params.get("min_risk");
  if (minRisk) filtered = filtered.filter((asset) => asset.risk_score >= Number(minRisk));
  const sort = params.get("sort") ?? "risk";
  if (sort === "hostname") filtered.sort((a, b) => a.hostname.localeCompare(b.hostname));
  else if (sort === "last_seen") filtered.sort((a, b) => +new Date(b.last_seen_at) - +new Date(a.last_seen_at));
  else if (sort === "first_seen") filtered.sort((a, b) => +new Date(b.first_seen_at) - +new Date(a.first_seen_at));
  else filtered.sort((a, b) => b.risk_score - a.risk_score);
  return filtered;
};

const filterVulnerabilities = (params: URLSearchParams) => {
  let filtered = [...vulnerabilities];
  const q = (params.get("q") ?? "").toLowerCase();
  if (q) {
    filtered = filtered.filter(
      (vuln) =>
        vuln.cve_id.toLowerCase().includes(q) ||
        (vuln.description ?? "").toLowerCase().includes(q) ||
        (vuln.affected_product ?? "").toLowerCase().includes(q),
    );
  }
  for (const key of ["status", "severity", "risk_priority", "asset_id"] as const) {
    const value = params.get(key);
    if (value) filtered = filtered.filter((vuln) => vuln[key] === value);
  }
  if (params.get("kev_only") === "true") filtered = filtered.filter((vuln) => vuln.kev_status);
  const minRisk = params.get("min_risk");
  if (minRisk) filtered = filtered.filter((vuln) => vuln.risk_score >= Number(minRisk));
  const sort = params.get("sort") ?? "risk";
  if (sort === "cvss") filtered.sort((a, b) => (b.cvss_score ?? 0) - (a.cvss_score ?? 0));
  else filtered.sort((a, b) => b.risk_score - a.risk_score);
  return filtered;
};

const demoUser: User = {
  id: "demo-user",
  email: "operator@aegisasm.com",
  full_name: "Demo Operator",
  role: "admin",
  is_active: true,
  last_login_at: iso(ago(0, 0, 2)),
  created_at: iso(ago(120)),
};

export const DEMO_USER = demoUser;

export const demoLogin = (): { access_token: string; refresh_token: string; token_type: string; expires_in: number; user: User } => ({
  access_token: "demo-token",
  refresh_token: "demo-refresh",
  token_type: "bearer",
  expires_in: 3600,
  user: demoUser,
});

export const demoRequest = <T,>(path: string, method = "GET", body?: unknown): T => {
  const [rawPath, query = ""] = path.split("?");
  const params = new URLSearchParams(query);
  const segments = rawPath.split("/").filter(Boolean);

  if (rawPath === "/dashboard/summary") return makeSummary() as T;
  if (rawPath === "/dashboard/trends") return getTrends(Number(params.get("days") ?? 30)) as T;
  if (rawPath === "/dashboard/top-risks") return makeTopRisks(Number(params.get("limit") ?? 10)) as T;
  if (rawPath === "/dashboard/activity") return makeActivity(Number(params.get("limit") ?? 20)) as T;
  if (rawPath === "/dashboard/attack-surface") {
    return makeAttackSurface(params.get("domain_id"), Number(params.get("limit") ?? 60)) as T;
  }
  if (rawPath === "/domains" && method === "GET") return { items: domains, total: domains.length } as T;
  if (segments[0] === "domains" && segments[2] === "scan" && method === "POST") {
    const domain = domains.find((item) => item.id === segments[1]) ?? domains[0];
    const job: ScanJob = {
      id: `job_demo_${Date.now()}`,
      domain_id: domain.id,
      domain_name: domain.name,
      scan_id: `scn_demo_${Date.now().toString(36)}`,
      trigger_type: "manual",
      status: "queued",
      progress: 0,
      current_phase: "queued",
      attempt: 1,
      exit_code: null,
      error_code: null,
      error_message: null,
      scan_run_id: null,
      requested_at: iso(new Date()),
      started_at: null,
      finished_at: null,
      options: (body as Record<string, unknown>) ?? {},
    };
    jobs.unshift(job);
    return job as T;
  }
  if (rawPath === "/assets") return pageOf(filterAssets(params), params) as T;
  if (segments[0] === "assets" && segments[1]) {
    const asset = assets.find((item) => item.id === segments[1]);
    if (segments[2] === "vulnerabilities") {
      const items = vulnerabilities.filter((vuln) => vuln.asset_id === segments[1]);
      return pageOf(items, params) as T;
    }
    if (segments[2] === "history") {
      return {
        items: scanRuns.slice(0, 5).map((run) => ({
          scan_run: run,
          snapshot_id: `snap_${run.id}`,
          hostname: asset?.hostname ?? "",
          content_hash: "8f3a91c2",
          is_new: false,
          is_modified: run.id === "scan_run_2",
          presence: "present",
          canonical_snapshot: asset?.current_snapshot ?? {},
        })),
        total: 5,
        page: 1,
        page_size: 50,
      } as T;
    }
    if (segments[2] === "changes") {
      return pageOf(changes.filter((change) => change.asset_id === segments[1]), params) as T;
    }
    return asset as T;
  }
  if (rawPath === "/scans/jobs") {
    let filtered = [...jobs];
    const status = params.get("status");
    if (status) filtered = filtered.filter((job) => job.status === status);
    const domainId = params.get("domain_id");
    if (domainId) filtered = filtered.filter((job) => job.domain_id === domainId);
    return pageOf(filtered, params) as T;
  }
  if (segments[0] === "scans" && segments[1] === "jobs" && segments[2] && segments[3] === "cancel") {
    const job = jobs.find((item) => item.id === segments[2]);
    if (job) {
      job.status = "cancelled";
      job.progress = 100;
      job.current_phase = "cancelled";
      job.finished_at = iso(new Date());
    }
    return (job ?? jobs[0]) as T;
  }
  if (segments[0] === "scans" && segments[1] === "jobs" && segments[2]) {
    return (jobs.find((job) => job.id === segments[2]) ?? jobs[0]) as T;
  }
  if (rawPath === "/scans") {
    let filtered = [...scanRuns];
    const domainId = params.get("domain_id");
    if (domainId) filtered = filtered.filter((run) => run.domain_id === domainId);
    return pageOf(filtered, params) as T;
  }
  if (segments[0] === "scans" && segments[1] && segments[2] === "diff") {
    const runId = segments[1];
    const items = changes.filter((change) => change.scan_run_id === runId);
    const run = scanRuns.find((item) => item.id === runId);
    return {
      diff: run?.diff ?? { id: "diff_demo", scan_run_id: runId, previous_scan_run_id: null, status: "completed", algorithm_version: "1", counts: {} },
      items,
      total: items.length,
      page: 1,
      page_size: 100,
    } as T;
  }
  if (segments[0] === "scans" && segments[1]) {
    return (scanRuns.find((run) => run.id === segments[1]) ?? scanRuns[0]) as T;
  }
  if (rawPath === "/vulnerabilities") return pageOf(filterVulnerabilities(params), params) as T;
  if (segments[0] === "vulnerabilities" && segments[1]) {
    const vuln = vulnerabilities.find((item) => item.id === segments[1]);
    if (vuln) {
      const asset = assets.find((item) => item.id === vuln.asset_id);
      return { ...vuln, asset: asset ? { id: asset.id, hostname: asset.hostname, criticality: asset.criticality } : null } as T;
    }
  }
  if (rawPath === "/alerts") {
    let filtered = [...alerts];
    for (const key of ["status", "severity"] as const) {
      const value = params.get(key);
      if (value) filtered = filtered.filter((alert) => alert[key] === value);
    }
    const alertType = params.get("alert_type");
    if (alertType) filtered = filtered.filter((alert) => alert.type === alertType);
    return pageOf(filtered, params) as T;
  }
  if (segments[0] === "alerts" && segments[1] && segments[2]) {
    const alert = alerts.find((item) => item.id === segments[1]);
    if (alert) {
      if (segments[2] === "acknowledge") {
        alert.status = "acknowledged";
        alert.acknowledged_by = "demo-user";
        alert.acknowledged_at = iso(new Date());
      }
      if (segments[2] === "resolve") {
        alert.status = "resolved";
        alert.resolved_by = "demo-user";
        alert.resolved_at = iso(new Date());
      }
      return alert as T;
    }
  }
  if (rawPath === "/changes") {
    let filtered = [...changes];
    const domainId = params.get("domain_id");
    if (domainId) filtered = filtered.filter((change) => change.domain_id === domainId);
    const assetIdParam = params.get("asset_id");
    if (assetIdParam) filtered = filtered.filter((change) => change.asset_id === assetIdParam);
    const changeType = params.get("change_type");
    if (changeType) filtered = filtered.filter((change) => change.change_type === changeType);
    const severity = params.get("severity");
    if (severity) filtered = filtered.filter((change) => change.severity === severity);
    return pageOf(filtered, params) as T;
  }
  if (rawPath === "/auth/me") return demoUser as T;
  throw new Error(`Demo data is not available for ${method} ${rawPath}`);
};

export const demoMeta = {
  domainById,
  assetByHost,
  vulnerabilities,
};
