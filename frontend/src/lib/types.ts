export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
export type RiskPriority = "P0" | "P1" | "P2" | "P3" | "P4";
export type Exposure = "internet" | "internal" | "unknown";
export type Criticality = "critical" | "high" | "medium" | "low";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface LoginResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface TechCount {
  name: string;
  count: number;
}

export interface Summary {
  domains: number;
  assets_total: number;
  assets_active: number;
  assets_new_24h: number;
  vulnerabilities_total: number;
  open_vulnerabilities: number;
  open_ports: number;
  top_technologies: TechCount[];
  critical_vulnerabilities: number;
  high_vulnerabilities: number;
  kev_vulnerabilities: number;
  open_alerts: number;
  scans_24h: number;
  running_scans: number;
  queued_scans: number;
  last_scan_at: string | null;
  severity_distribution: Record<string, number>;
  exposure_distribution: Record<string, number>;
  asset_risk_priorities: Record<string, number>;
}

export interface TrendPoint {
  date: string;
  detected: number;
  resolved: number;
  scans: number;
}

export interface Trends {
  days: number;
  series: TrendPoint[];
}

export interface TopRiskAsset {
  id: string;
  hostname: string;
  exposure: Exposure;
  criticality: Criticality;
  risk_score: number;
  risk_priority: RiskPriority;
  status: string;
}

export interface TopRiskVulnerability {
  id: string;
  cve_id: string;
  severity: Severity;
  risk_score: number;
  risk_priority: RiskPriority;
  kev_status: boolean;
  asset_id: string;
  asset_hostname: string | null;
}

export interface TopRisks {
  assets: TopRiskAsset[];
  vulnerabilities: TopRiskVulnerability[];
}

export interface ActivityItem {
  type: "scan" | "alert" | "change" | string;
  timestamp: string;
  title: string;
  detail: string;
  id: string;
  scan_run_id?: string;
}

export interface ActivityFeed {
  items: ActivityItem[];
}

export interface AttackNode {
  id: string;
  type: "domain" | "asset" | "ip" | "service";
  label: string;
  domain_id?: string;
  asset_id?: string;
  criticality?: string;
  status?: string;
  exposure?: string;
  risk_score?: number | null;
  risk_priority?: string | null;
  is_new?: boolean;
  is_public?: boolean;
  service?: string;
}

export interface AttackEdge {
  source: string;
  target: string;
  type: string;
}

export interface AttackSurface {
  nodes: AttackNode[];
  edges: AttackEdge[];
  domains: { id: string; name: string; criticality: string }[];
  stats: {
    domains: number;
    assets: number;
    ips: number;
    services: number;
    new_assets: number;
  };
}

export interface Domain {
  id: string;
  name: string;
  display_name: string;
  criticality: Criticality;
  monitoring_enabled: boolean;
  authorization_reference: string;
  tags: string[];
  last_scan_at: string | null;
  created_at: string;
  updated_at: string;
  asset_count?: number;
  open_vulnerability_count?: number;
  schedule?: ScanSchedule | null;
}

export interface ScanSchedule {
  id: string;
  domain_id: string;
  cron: string;
  timezone: string;
  enabled: boolean;
  options: Record<string, unknown>;
  next_run_at: string | null;
  last_run_at: string | null;
}

export interface Asset {
  id: string;
  external_asset_id: string;
  hostname: string;
  status: string;
  criticality: Criticality;
  criticality_source: string;
  exposure: Exposure;
  tags: string[];
  first_seen_at: string;
  last_seen_at: string;
  missing_since: string | null;
  risk_score: number;
  risk_priority: RiskPriority;
  latest_scan_asset_id: string | null;
  is_new?: boolean;
  current_snapshot?: AssetSnapshot;
  counts?: AssetCounts;
  domains?: { id: string; name: string }[];
  ip_addresses?: { id: string; address: string; is_public: boolean; first_seen_at: string; last_seen_at: string }[];
}

export interface AssetCounts {
  open_vulnerabilities: number;
  kev_vulnerabilities: number;
  services: number;
  http_endpoints: number;
  technologies: number;
  tls_endpoints: number;
}

export interface AssetSnapshot {
  asset_id?: string;
  hostname?: string;
  discovery_sources?: string[];
  dns_records?: Record<string, string[]>;
  ip_addresses?: string[];
  http_information?: HttpInformation[];
  open_ports?: OpenPort[];
  detected_services?: DetectedService[];
  technologies?: Technology[];
  ssl_information?: SslInformation[];
  vulnerabilities?: Record<string, unknown>[];
}

export interface HttpInformation {
  url?: string;
  scheme?: string;
  port?: number;
  status_code?: number;
  final_url?: string;
  page_title?: string;
  server_header?: string;
  content_type?: string;
  headers?: Record<string, string>;
  redirect_chain?: string[];
  error?: string;
  redirect_blocked?: boolean;
}

export interface OpenPort {
  ip?: string;
  port: number;
  protocol?: string;
  state?: string;
  service?: string;
  product?: string;
  version?: string;
}

export interface DetectedService {
  ip?: string;
  port: number;
  protocol?: string;
  service?: string;
  product?: string;
  version?: string;
  extra_info?: string;
  cpe?: string;
}

export interface Technology {
  name: string;
  version?: string;
  cpe?: string;
  detection_method?: string;
  evidence?: string;
  confidence?: string;
}

export interface SslInformation {
  port?: number;
  tls_version?: string;
  cipher?: string;
  issuer?: string;
  subject?: string;
  valid_from?: string;
  valid_to?: string;
  days_remaining?: number;
  expired?: boolean;
  expiring_soon?: boolean;
  hostname_matches?: boolean;
  chain_valid?: boolean;
  is_valid?: boolean;
  legacy_protocols_supported?: string[];
  subject_alt_names?: string[];
}

export interface ScanJob {
  id: string;
  domain_id: string;
  scan_id: string;
  trigger_type: string;
  status: string;
  progress: number;
  current_phase: string | null;
  attempt: number;
  exit_code: number | null;
  error_code: string | null;
  error_message: string | null;
  scan_run_id: string | null;
  requested_at: string;
  started_at: string | null;
  finished_at: string | null;
  options: Record<string, unknown>;
  domain_name?: string;
}

export interface ScanRun {
  id: string;
  scan_id: string;
  domain_id: string;
  domain_name?: string;
  job_id: string | null;
  schema_version: string;
  scanner_name: string;
  scanner_version: string;
  scan_timestamp: string;
  received_at: string;
  status: string;
  aborted: boolean;
  environment: string;
  previous_scan_id: string | null;
  diff_status: string;
  risk_status: string;
  validation_status: string;
  validation_errors: string[];
  artifact_available: boolean;
  summary?: Record<string, unknown>;
  phases?: ScanPhase[];
  diff?: {
    id: string;
    previous_scan_run_id: string | null;
    status: string;
    algorithm_version: string;
    counts: Record<string, number>;
  } | null;
}

export interface ScanPhase {
  phase: string;
  phase_order: number;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
  counts: Record<string, number>;
  warnings: string[];
  errors: string[];
}

export interface Vulnerability {
  id: string;
  asset_id: string;
  cve_id: string;
  severity: Severity;
  cvss_score: number | null;
  kev_status: boolean;
  kev_due_date: string | null;
  status: string;
  match_status: string;
  confidence: string;
  risk_score: number;
  risk_priority: RiskPriority;
  first_seen_scan_id: string | null;
  last_seen_scan_id: string | null;
  resolved_scan_id: string | null;
  resolved_reason: string | null;
  assignee_user_id: string | null;
  created_at: string;
  updated_at: string;
  asset_hostname?: string | null;
  asset?: { id: string; hostname: string; criticality: string } | null;
  affected_product?: string | null;
  detected_version?: string | null;
  affected_version_range?: string | null;
  description?: string | null;
  evidence?: string | null;
  references?: string[];
  triage_notes?: string | null;
  risk_factors?: Record<string, unknown>;
}

export interface Alert {
  id: string;
  type: string;
  severity: Severity;
  title: string;
  message: string;
  status: string;
  domain_id: string | null;
  scan_run_id: string | null;
  diff_id: string | null;
  entity_type: string | null;
  entity_id: string | null;
  first_seen_at: string;
  last_seen_at: string;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  resolved_by: string | null;
  resolved_at: string | null;
}

export interface ChangeEntry {
  id: string;
  diff_id: string;
  asset_id: string | null;
  entity_type: string;
  entity_key: string;
  change_type: string;
  before: Record<string, unknown> | null;
  after: Record<string, unknown> | null;
  field_changes: { field?: string; before?: unknown; after?: unknown }[];
  severity: Severity;
  created_at: string;
  scan_run_id?: string;
  domain_id?: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface ScanLaunch {
  domain_id: string;
  reason?: string;
  modules?: string[];
  lab_mode?: boolean;
  simulate?: boolean;
}
