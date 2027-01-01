// Shared API contract types for the MicroOps web console.
// Field names mirror the Go JSON contract (snake_case).

export type Role = 'admin' | 'operator' | 'viewer' | (string & {});

export interface User {
  id: string;
  username: string;
  email?: string;
  display_name: string;
  role: Role;
  scope_groups: string[];
  disabled?: boolean;
  totp_enabled?: boolean;
  created_at?: string | null;
  last_login_at?: string | null;
}

export interface MeResponse {
  user: User;
  permissions: string[];
  auth_type: string;
  csrf_token: string;
}

export interface SetupStatus {
  initialized: boolean;
  setup_token_required: boolean;
  setup_token_source?: string;
  ca_fingerprint?: string;
  version?: string;
  agent_gateway?: string;
}

export interface SetupInitResponse {
  user_id: string;
  username?: string;
  totp_secret: string;
  otpauth_uri: string;
  challenge: string;
  expires_at: string;
}

export interface Verify2FAResponse {
  user: User;
  csrf_token: string;
  recovery_codes: string[];
}

export interface LoginResponse {
  totp_required: boolean;
  challenge: string;
  expires_at?: string;
  username?: string;
  display_name?: string;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface HostGroup {
  id: string;
  name: string;
  env?: string;
  parent_id?: string;
  description?: string;
  builtin?: boolean;
}

export type HostStatus = 'online' | 'offline' | 'pending' | 'rejected' | 'revoked' | (string & {});

export interface Host {
  id: string;
  name: string;
  display_name: string;
  role: string;
  group_id: string | null;
  group_name: string;
  env: string;
  status: HostStatus;
  online: boolean;
  os: string;
  kernel: string;
  arch: string;
  cpu_cores: number;
  mem_bytes: number;
  ip_list: string[];
  agent_version: string;
  last_seen_at: string | null;
  last_heartbeat_at: string | null;
  last_scrape_at: string | null;
  last_scrape_ok: boolean | null;
  last_scrape_error: string;
  approved_at: string | null;
  maintenance_until: string | null;
  note: string;
  cert_serial: string;
  cert_fingerprint: string;
  created_at: string | null;
  cpu_percent: number | null;
  memory_percent: number | null;
  disk_percent: number | null;
  load1: number | null;
  load5: number | null;
  load15: number | null;
  net_rx_bps: number | null;
  net_tx_bps: number | null;
  alert_critical: number;
  alert_warning: number;
  risk_score: number;
  risk_reasons: string[];
}

export interface MetricRaw {
  name: string;
  labels?: Record<string, string>;
  value: number;
  timestamp?: string;
}

export interface HostDetail extends Host {
  capabilities?: Record<string, boolean>;
  metrics_raw?: MetricRaw[] | null;
  metrics_sampled_at?: string | null;
  scrape_status?: string | null;
}

export interface EnrollmentToken {
  id: string;
  token?: string;
  prefix: string;
  group_id?: string;
  env?: string;
  note?: string;
  expires_at?: string;
  max_uses?: number;
  used_count?: number;
  revoked_at?: string | null;
  created_at?: string;
  install_command: string;
  agent_server: string;
  ca_sha256: string;
}

export interface MetricSeries {
  metric: string;
  unit: string;
  series: { labels?: Record<string, string>; points: [number, number][] }[];
}

export interface MetricCatalogItem {
  key: string;
  name: string;
  title: string;
  unit: string;
  category: string;
  description: string;
  kind: 'gauge' | 'counter' | (string & {});
  labels?: string[];
  alertable: boolean;
}

export interface MetricCatalogResponse {
  items: MetricCatalogItem[];
  categories: { key: string; count: number }[];
  ranges: { key: string; label: string }[];
  storage: { backend: string; retention_days: number; scrape_interval_seconds: number };
  generated_at: string;
}

export interface ExploreSeriesStats {
  last: number | null;
  min: number | null;
  max: number | null;
  avg: number | null;
  count: number;
}

export interface ExploreSeriesItem {
  key: string;
  host_id: string;
  host_name: string;
  labels: Record<string, string>;
  points: [number, number][];
  stats: ExploreSeriesStats;
}

export interface MetricsExploreResponse {
  metric: MetricCatalogItem;
  range: string;
  from: string;
  to: string;
  step_seconds: number;
  rate_window?: string;
  unit: string;
  max_points: number;
  max_series: number;
  series: ExploreSeriesItem[];
  series_total: number;
  truncated: boolean;
  backend: string;
  retention_days: number;
  query_ms: number;
  generated_at: string;
  query: string;
}

export interface MetricHostOption {
  id: string;
  name: string;
  status: string;
  env: string;
  group_id: string;
  group_name: string;
}

export interface ServiceItem {
  unit: string;
  load: string;
  active: string;
  sub: string;
  description: string;
}

export interface ServiceListResponse {
  available: boolean;
  services: ServiceItem[];
  message?: string;
}

export interface ContainerItem {
  id?: string;
  name?: string;
  image?: string;
  state?: string;
  status?: string;
  cpu_percent?: number;
  memory_bytes?: number;
  ports?: string;
  created_at?: string;
  [k: string]: unknown;
}

export interface ContainerListResponse {
  available: boolean;
  containers: ContainerItem[];
  message?: string;
}

export interface ProcessItem {
  pid: number;
  ppid: number;
  user: string;
  state: string;
  name: string;
  cmd_masked: string;
  cpu_pct: number;
  rss_bytes: number;
  threads: number;
  started_at: string | null;
  runtime_seconds: number;
  unit: string;
  container: string;
  ports: number[];
  protected: boolean;
}

export interface ProcessListResponse {
  processes: ProcessItem[];
  sampled_at: string | null;
  stale: boolean;
}

export interface LogLine {
  ts?: string;
  timestamp?: string;
  time?: string;
  source?: string;
  unit?: string;
  message?: string;
  msg?: string;
  text?: string;
  level?: string;
  [k: string]: unknown;
}

export interface LogsResponse {
  lines?: (LogLine | string)[];
  items?: (LogLine | string)[];
  available?: boolean;
  stale?: boolean;
  message?: string;
  truncated?: boolean;
}

// ---------- Dashboard ----------
export interface DashboardCounts {
  hosts_total: number;
  online: number;
  offline: number;
  pending: number;
  alerts_active: number;
  alerts_critical: number;
  alerts_warning: number;
  certs_expiring: number;
  threats_open: number;
  jobs_active: number;
  backups_last_status: string;
}

export interface DashboardGroup {
  id: string;
  name: string;
  env: string;
  total: number;
  online: number;
  offline: number;
  pending: number;
  alerts_active: number;
  cpu_percent: number | null;
  memory_percent: number | null;
  disk_percent: number | null;
}

export interface DashboardSummary {
  generated_at: string;
  counts: DashboardCounts;
  groups: DashboardGroup[];
  attention: Host[];
  hosts_preview: Paginated<Host>;
  alerts_preview: AlertItem[];
  threats_preview: ThreatItem[];
  recent_jobs: Job[];
  recent_changes: AuditEvent[];
}

// ---------- Alerts ----------
export interface AlertItem {
  id: string;
  rule_id?: string;
  rule_name: string;
  host_id?: string | null;
  host_name?: string;
  status: string;
  severity: string;
  summary: string;
  value?: number | null;
  threshold?: number | null;
  started_at: string;
  last_seen_at?: string | null;
  acked_by?: string | null;
  acked_at?: string | null;
  resolved_at?: string | null;
  labels?: Record<string, string> | null;
  rule?: AlertRule | null;
  timeline?: unknown[];
  events?: unknown[];
  events_truncated?: boolean;
  metrics?: unknown;
  ai_available?: boolean;
  can_ai_analysis?: boolean;
  [k: string]: unknown;
}

export interface AlertRule {
  id: string;
  name: string;
  type: string;
  target_json: unknown;
  condition_json: unknown;
  for_seconds: number;
  severity: string;
  enabled: boolean;
  is_builtin: boolean;
  [k: string]: unknown;
}

export interface SilenceItem {
  id: string;
  matchers?: unknown;
  rule_id?: string;
  host_id?: string;
  starts_at?: string;
  ends_at?: string;
  created_by?: string;
  reason?: string;
  [k: string]: unknown;
}

export interface ChannelItem {
  id: string;
  name: string;
  type: string;
  enabled: boolean;
  config?: Record<string, unknown>;
  events?: string[];
  min_severity?: string;
  [k: string]: unknown;
}

// ---------- Threats ----------
export interface ThreatItem {
  id: string;
  ts: string;
  severity: string;
  type: string;
  title: string;
  host_id?: string | null;
  host_name?: string;
  status: string;
  source?: string;
  confidence?: number | string | null;
  intel?: unknown;
  description?: string;
  indicators?: unknown;
  evidence?: unknown;
  advice?: string;
  related_port?: number | null;
  related_port_info?: unknown;
  ack_by?: string | null;
  ack_at?: string | null;
  fp_reason?: string | null;
  fp_at?: string | null;
  [k: string]: unknown;
}

export interface ThreatStats {
  critical?: number;
  high?: number;
  medium?: number;
  open?: number;
  acked?: number;
  false_positive?: number;
  ioc_count?: number;
  [k: string]: unknown;
}

// ---------- Probes / Certificates ----------
export interface ProbeItem {
  id: string;
  name: string;
  type: string;
  target: string;
  interval_seconds: number;
  timeout_seconds: number;
  config?: Record<string, unknown> | null;
  enabled: boolean;
  last_success: boolean | null;
  last_latency_ms: number | null;
  last_message: string;
  [k: string]: unknown;
}

export interface CertificateItem {
  id: string;
  domain: string;
  port: number;
  issuer: string;
  not_after: string;
  days_left: number;
  status: string;
  probe_name?: string;
  [k: string]: unknown;
}

// ---------- Runbooks / Actions / Jobs ----------
export interface JsonSchemaProperty {
  type?: string;
  title?: string;
  description?: string;
  enum?: (string | number)[];
  default?: unknown;
  minimum?: number;
  maximum?: number;
  pattern?: string;
  format?: string;
  [k: string]: unknown;
}

export interface ParamSchema {
  type?: string;
  properties?: Record<string, JsonSchemaProperty>;
  required?: string[];
  [k: string]: unknown;
}

export interface RunbookStep {
  action_type?: string;
  name?: string;
  title?: string;
  summary?: string;
  [k: string]: unknown;
}

export interface Runbook {
  id: string;
  name: string;
  version?: string;
  builtin?: boolean;
  risk_level?: string;
  description?: string;
  params_schema?: ParamSchema | null;
  steps?: RunbookStep[];
  enabled: boolean;
  [k: string]: unknown;
}

export interface PreviewTarget {
  host_id?: string;
  host_name?: string;
  host?: string;
  state?: string;
  current_status?: string;
  message?: string;
  [k: string]: unknown;
}

export interface ActionPreview {
  preview_id: string;
  risk_level?: string;
  expires_at?: string;
  targets?: PreviewTarget[];
  required_confirmation?: { kind?: string; phrase?: string | null } | string | string[] | boolean | null;
  summary?: string;
  diff?: unknown;
  params?: Record<string, unknown>;
  action_type?: string;
  [k: string]: unknown;
}

export interface ExecuteActionResponse {
  job_id: string;
  status?: string;
}

export interface JobTarget {
  host_id: string;
  host_name?: string;
  status: string;
  exit_code?: number | null;
  error_code?: string | null;
  error_message?: string | null;
  result_json?: unknown;
  started_at?: string | null;
  finished_at?: string | null;
  outputs?: unknown;
  [k: string]: unknown;
}

export interface Job {
  id: string;
  type: string;
  title: string;
  risk_level?: string;
  status: string;
  requested_by?: string;
  reason: string;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  summary?: string;
  target_count: number;
  success_count: number;
  failed_count: number;
  [k: string]: unknown;
}

export interface JobDetail {
  job: Job;
  targets: JobTarget[];
  audit_events?: AuditEvent[];
}

// ---------- Network ----------
export interface NetworkNode {
  id: string;
  name: string;
  status: string;
  role?: string;
  ip?: string;
}

export interface NetworkEdge {
  src_host_id: string;
  dst_host_id: string;
  src_name?: string;
  dst_name?: string;
  rate_bps: number;
  connections: number;
  packets?: number;
  bytes?: number;
  processes?: string[] | string;
  threat_ids?: string[];
  verdict?: string;
}

export interface TopologyResponse {
  sampled_at: string;
  refresh_ms?: number;
  nodes: NetworkNode[];
  edges: NetworkEdge[];
}

export interface FlowItem {
  id: string;
  host_id: string;
  host_name?: string;
  direction: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  proto: string;
  state: string;
  pid?: number | null;
  process_name?: string;
  container_id?: string;
  service?: string;
  packets_in?: number;
  packets_out?: number;
  bytes_in?: number;
  bytes_out?: number;
  duration_ms?: number;
  rate_bps?: number;
  intel_hit?: boolean;
  verdict?: string;
  related_threat_id?: string | null;
  first_seen_at?: string | null;
  last_seen_at?: string | null;
}

export interface FlowListResponse {
  sampled_at?: string;
  refresh_ms?: number;
  flow_count: number;
  flows: FlowItem[];
}

export interface TrafficResponse {
  sampled_at?: string;
  series: { name: string; points: [number, number][] }[];
  summary?: Record<string, number | string | null>;
}

export interface InterfaceItem {
  host_id: string;
  host_name: string;
  nic: string;
  rx_bps: number;
  tx_bps: number;
  rx_pps?: number;
  tx_pps?: number;
  rx_errors?: number;
  tx_errors?: number;
  rx_drops?: number;
  tx_drops?: number;
}

export interface PortItem {
  id: string;
  host_id: string;
  host_name: string;
  proto: string;
  bind_addr: string;
  port: number;
  process_name: string;
  pid: number;
  container_id?: string;
  baseline: boolean;
  exposed: boolean;
  present: boolean;
  acl_mode?: string;
  acl_version?: number;
  needs_reapply?: boolean;
}

export interface AclGroup {
  id: string;
  name: string;
  kind: string;
  cidrs?: string[];
  host_ids?: string[];
  host_group_id?: string;
  builtin?: boolean;
}

// ---------- Backup ----------
export interface BackupItem {
  id: string;
  status: string;
  size_bytes?: number;
  sha256?: string;
  encrypted?: boolean;
  started_at?: string | null;
  finished_at?: string | null;
  manifest?: unknown;
  error?: string | null;
  created_by?: string;
  [k: string]: unknown;
}

export interface BackupDrillStep {
  name?: string;
  title?: string;
  status?: string;
  ok?: boolean;
  message?: string;
  detail?: string;
  started_at?: string;
  finished_at?: string;
  [k: string]: unknown;
}

export interface BackupDrill {
  id: string;
  status: string;
  steps: BackupDrillStep[] | null;
  started_at?: string | null;
  finished_at?: string | null;
  [k: string]: unknown;
}

// ---------- Audit ----------
export interface AuditEvent {
  seq: number;
  ts: string;
  actor_name: string;
  actor_type: string;
  source_ip: string;
  action: string;
  target_type: string;
  target_id: string;
  host_id?: string | null;
  params_json?: unknown;
  result: string;
  result_code?: string;
  duration_ms?: number;
  job_id?: string | null;
  request_id?: string;
  hash?: string;
  [k: string]: unknown;
}

export interface AuditVerifyResult {
  valid: boolean;
  checked: number;
  head_seq?: number;
  head_hash?: string;
  first_bad_seq?: number | null;
  message?: string;
}

export interface TerminalSessionItem {
  id: string;
  host_id?: string;
  host_name?: string;
  user?: string;
  os_user?: string;
  actor?: string;
  reason?: string;
  status?: string;
  started_at?: string;
  ended_at?: string | null;
  [k: string]: unknown;
}

// ---------- IAM ----------
export interface ApiTokenItem {
  id: string;
  name: string;
  scopes: string[];
  prefix?: string;
  expires_at?: string | null;
  created_at?: string;
  last_used_at?: string | null;
  revoked_at?: string | null;
  [k: string]: unknown;
}

export interface RoleItem {
  id?: string;
  name: string;
  description?: string;
  permissions: string[];
  builtin?: boolean;
}

export interface CreateUserResponse {
  user: User;
  totp_secret: string;
  otpauth_uri: string;
}

// ---------- System ----------
export interface SystemHealth {
  status?: string;
  time?: string;
  [k: string]: unknown;
}

export interface SelfMonitoring {
  version?: string;
  uptime_seconds?: number;
  agents_online?: number;
  hosts_total?: number;
  scrape_interval_seconds?: number;
  jobs_queued?: number;
  jobs_active?: number;
  alerts_active?: number;
  database?: { ok: boolean; latency_ms?: number };
  /** New canonical field since v1.0: backend is "prometheus" or "victoriametrics". */
  metrics_store?: { ok: boolean; backend?: string };
  /** Retention configured for the metrics store, in days. */
  metrics_retention_days?: number;
  alert_retention_days?: number;
  ingest?: {
    scrapes_total?: number;
    scrapes_failed?: number;
    import_failures?: number;
    samples_accepted?: number;
    samples_rejected?: number;
    scrape_duration_seconds?: number;
  };
  /** Deprecated alias retained for older servers. */
  victoriametrics?: { ok: boolean; url?: string };
  backup?: { last_status?: string; last_success_at?: string | null; last_size_bytes?: number };
  ca?: { fingerprint?: string; not_after?: string | null };
  services?: { name: string; status: string; detail?: string; latency_ms?: number; message?: string; [k: string]: unknown }[];
  recent_errors?: { ts?: string; message?: string; component?: string; [k: string]: unknown }[];
  [k: string]: unknown;
}

// ---------- AI ----------
export interface AiProvider {
  id: string;
  name: string;
  base_url?: string;
  model?: string;
  egress_class?: string;
  supports_tools?: boolean;
  has_api_key?: boolean;
  enabled?: boolean;
  active?: boolean;
  [k: string]: unknown;
}

export interface AiSettings {
  enabled: boolean;
  local_diagnostics_enabled?: boolean;
  effective_mode?: string;
  provider?: AiProvider | null;
  active_provider_id?: string;
  providers?: AiProvider[];
  [k: string]: unknown;
}

export interface AiConversation {
  id: string;
  title?: string;
  created_at?: string;
  updated_at?: string;
  [k: string]: unknown;
}

export interface Citation {
  type?: string;
  title?: string;
  label?: string;
  ref_type?: string;
  ref_id?: string;
  id?: string;
  url?: string;
  [k: string]: unknown;
}

export interface AiMessage {
  id: string;
  seq?: number;
  role: string;
  content: string;
  citations?: (Citation | string)[] | null;
  tool_calls?: unknown;
  created_at?: string;
  error_code?: string | null;
  [k: string]: unknown;
}

export interface AiConversationDetail {
  conversation: AiConversation;
  messages: AiMessage[];
}

export interface KnowledgeDoc {
  id: string;
  title: string;
  content?: string;
  created_at?: string;
  updated_at?: string;
  [k: string]: unknown;
}

export interface EvalItem {
  id: string;
  name?: string;
  status?: string;
  score?: number | null;
  passed?: number | null;
  total?: number | null;
  created_at?: string;
  finished_at?: string | null;
  [k: string]: unknown;
}

// ---------- Timeline ----------
export interface TimelineItem {
  ts: string;
  type: string;
  severity: string;
  title: string;
  summary?: string;
  host_id?: string | null;
  host_name?: string;
  actor?: string;
  ref_type?: string;
  ref_id?: string;
}
