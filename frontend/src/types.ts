export type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'clean'
export type ScanProfile = 'fast_triage' | 'balanced' | 'forensic'
export type ScanStatus = 'pending' | 'running' | 'paused' | 'completed' | 'cancelled' | 'failed'

export interface ProfileMeta {
  name: string
  description: string
  media_fast_skip_mb: number
  max_yara_scan_mb: number
}

export interface UnicornPluginStatus {
  available: boolean
  mode: 'subprocess_plugin' | 'python_native' | 'not_installed'
  plugin_installed: boolean
  plugin_path: string | null
  python_native_available: boolean
  plugin_version: string
  asset_name: string
  pinned_sha256: string
  download_url: string
  license: string
  install_dir: string
}

export interface SystemStatus {
  app_name: string
  vendor?: string
  website?: string
  version: string
  platform: string
  cpu_count: number
  default_rules_dir: string
  ruleset_sha256: string
  rule_count: number
  rule_files_count: number
  compile_errors: string[]
  authenticode_available: boolean
  defender_available: boolean
  defender_path: string | null
  dotnet_available?: boolean
  capstone_available?: boolean
  capa_available?: boolean
  unicorn_available?: boolean
  unicorn_plugin?: UnicornPluginStatus
  ml_classifier_available?: boolean
  guard_running?: boolean
  guard_watched_count?: number
  capa_rules_count?: number
  blocklist_count: number
  allowlist_count: number
  profiles: Record<ScanProfile, ProfileMeta>
  trust_invariants: string[]
}

export interface LiveProgress {
  scan_id: string
  status: ScanStatus
  phase: string
  elapsed_seconds: number
  files_per_sec: number
  mb_per_sec: number
  progress_percent: number
  eta_seconds: number | null
  current_file: string
  total_files_discovered: number
  total_bytes_discovered: number
  files_scanned: number
  files_skipped: number
  files_cached: number
  bytes_scanned: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  info_count: number
  clean_count: number
  error_count: number
  recent_flagged: Array<{
    file_name: string
    file_path: string
    risk_score: number
    risk_level: RiskLevel
    verdict: string
  }>
}

export interface ScanRecord {
  scan_id: string
  target_path: string
  profile: ScanProfile
  status: ScanStatus
  ruleset_sha256: string
  rule_count: number
  aegis_version: string
  started_at: string
  updated_at: string
  finished_at: string | null
  total_files_discovered: number
  total_bytes_discovered: number
  files_scanned: number
  files_skipped: number
  files_cached: number
  bytes_scanned: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  info_count: number
  clean_count: number
  error_count: number
  error_message: string | null
  live?: LiveProgress
}

export interface SignatureInfo {
  checked?: boolean
  is_signed?: boolean
  is_valid?: boolean
  status?: string
  signer?: string | null
  issuer?: string | null
  error?: string | null
}

export interface Finding {
  id?: number
  rule_id: string
  engine: string
  category: string
  title: string
  description: string
  severity: RiskLevel
  score_delta: number
  mitre_attack: string[]
  evidence: Record<string, unknown>
}

export interface ExtractedIOC {
  ioc_type: string
  value_defanged: string
  context: string
}

export interface MLContribution {
  feature: string
  value: unknown
  weight: number
  direction: 'risk' | 'benign'
  reason: string
}

export interface MLReport {
  model: string
  malicious_probability: number
  malicious_percent: number
  risk_band: string
  top_contributions: MLContribution[]
}

export interface FileResultRow {
  id: number
  scan_id?: string
  file_path: string
  file_name: string
  extension: string
  file_size: number
  sha256: string
  md5: string
  magic_type: string
  file_category: string
  entropy: number
  risk_score: number
  risk_level: RiskLevel
  verdict: string
  signature: SignatureInfo
  metadata: Record<string, unknown>
  skipped_reason: string | null
  error: string | null
  scan_duration_ms: number
  cached: boolean
  allowlisted: boolean
  finding_count?: number
  ioc_count?: number
  findings?: Finding[]
  iocs?: ExtractedIOC[]
}

export interface RuleFileInfo {
  name: string
  path: string
  sha256: string
  size_bytes: number
  compiled: boolean
  error: string | null
  is_community?: boolean
  community_rel?: string | null
}

export interface RulesResponse {
  default_rules_dir: string
  community_rules_dir?: string
  ruleset_sha256: string
  total_rules: number
  compile_errors: string[]
  files: RuleFileInfo[]
  capa?: {
    builtin_rules_count: number
    synced_rules_count: number
    synced_rules_dir: string
  }
  unicorn_plugin?: UnicornPluginStatus
}

export interface AllowlistEntry {
  id: number
  entry_type: 'sha256' | 'path_prefix'
  value: string
  reason: string
  created_at: string
}

export interface BrowseResponse {
  current_path: string
  parent_path: string | null
  home_path: string
  entries: Array<{ name: string; path: string; is_dir: boolean }>
}

export interface StartScanPayload {
  target_path: string
  profile: ScanProfile
  workers: number
  custom_rules_dir?: string | null
  enable_defender: boolean
  enable_virustotal: boolean
  virustotal_api_key?: string | null
  enable_malwarebazaar: boolean
  incremental: boolean
  scan_archives: boolean
  extract_iocs: boolean
  verify_signatures: boolean
  audit_git_metadata: boolean
  exclude_patterns: string[]
}

export interface ScanIOCSummaryItem {
  ioc_type: string
  value_defanged: string
  context: string
  occurrences: number
  files: string[]
}

export interface ScanIOCSummary {
  total_unique: number
  total_occurrences: number
  buckets: {
    code_and_binaries: ScanIOCSummaryItem[]
    manifests_and_lockfiles: ScanIOCSummaryItem[]
    documentation: ScanIOCSummaryItem[]
    other: ScanIOCSummaryItem[]
  }
}

export interface GuardEvent {
  timestamp: string
  event_type: string
  file_path: string
  file_name: string
  file_size: number
  magic_type: string
  sha256: string
  risk_score: number
  risk_level: RiskLevel
  verdict: string
  signature_status: string
  top_findings: string[]
}

export interface GuardStatus {
  running: boolean
  watched_dirs: string[]
  enable_defender: boolean
  started_at: string | null
  files_inspected: number
  alerts_raised: number
  last_error: string | null
  recent_events: GuardEvent[]
}

export interface HostAuditReport {
  timestamp: string
  duration_ms: number
  autorun_suspicious_count: number
  process_suspicious_count: number
  autoruns: Array<{
    location: string
    name: string
    command: string
    resolved_path: string | null
    signature_status: string
    signer: string | null
    suspicious: boolean
    reasons: string[]
  }>
  processes: Array<{
    name: string
    path: string
    pid_count: number
    sample_pid: number
    signature_valid: boolean
    signature_status: string
    signer: string | null
    in_user_writable_dir: boolean
    suspicious: boolean
    reasons: string[]
  }>
}
