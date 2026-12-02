export type TargetType = 'local' | 'github_repo' | 'demo';
export type ScanStatus = 'PENDING' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';
export type FindingStatus = 'ACTIVE' | 'ZOMBIE' | 'WORKING_TREE';
export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW';
export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type TriageState = 'OPEN' | 'FALSE_POSITIVE' | 'RESOLVED' | 'ACKNOWLEDGED';

export interface ProblemDetail {
  type: string;
  title: string;
  status: number;
  detail: string;
  instance: string;
}

export interface HealthResponse {
  status: 'ok';
  service: string;
  version: string;
  git_version: string | null;
  active_scans: number;
}

export interface RuleCatalogItem {
  rule_id: string;
  name: string;
  category: string;
  provider: string;
  severity: string;
  blast_radius: string;
  min_entropy: number;
  remediation_steps: string[];
  docs_url: string;
}

export interface RulesListResponse {
  rules: RuleCatalogItem[];
  total: number;
}

export interface GitHubRepoItem {
  full_name: string;
  description: string | null;
  html_url: string;
  clone_url: string;
  default_branch: string;
  stars: number;
  updated_at: string;
  is_fork: boolean;
  archived: boolean;
}

export interface GitHubReposResponse {
  owner: string;
  repos: GitHubRepoItem[];
  total: number;
}

export interface CreateScanRequest {
  target_type: TargetType;
  target: string;
  github_token?: string | null;
  max_commits?: number;
  include_low_confidence?: boolean;
  scan_working_tree?: boolean;
}

export interface TimelineEntry {
  commit_sha: string;
  short_sha: string;
  timestamp: string;
  author: string;
  message: string;
  introduced: number;
  removed: number;
}

export interface ProviderBreakdownEntry {
  provider: string;
  category: string;
  count: number;
  active: number;
  zombie: number;
  working_tree: number;
  highest_severity: string;
}

export interface ScanResponse {
  id: string;
  scan_id: string;
  source_type: TargetType | string;
  source_target: string;
  repository_label: string;
  repo_type: string;
  is_bare: boolean;
  default_branch: string | null;
  status: ScanStatus;
  commits_scanned: number;
  total_commits: number;
  files_scanned: number;
  findings_count: number;
  active_count: number;
  zombie_count: number;
  working_tree_count: number;
  high_confidence_count: number;
  timeline: TimelineEntry[];
  provider_breakdown: ProviderBreakdownEntry[];
  error_message: string | null;
  created_at: string;
  started_at: string | NoneOrString;
  completed_at: string | NoneOrString;
}

type NoneOrString = null;

export interface ScansListResponse {
  scans: ScanResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface ScanCancelResponse {
  scan_id: string;
  id: string;
  status: ScanStatus | string;
  cancelled: boolean;
  message: string;
}

export interface ScanDeleteResponse {
  scan_id: string;
  deleted: boolean;
}

export interface FindingResponse {
  id: number;
  scan_id: string;
  rule_id: string;
  rule_name: string;
  category: string;
  provider: string;
  severity: SeverityLevel | string;
  blast_radius: string;
  remediation_steps: string[];
  docs_url: string;
  file_path: string;
  line_number: number;
  masked_secret: string;
  fingerprint: string;
  entropy: number;
  confidence: ConfidenceLevel | string;
  confidence_reason: string;
  snippet: string;
  line_text: string;
  status: FindingStatus;
  branch: string | null;
  branches: string[];
  commit_sha: string | null;
  introduced_commit: string | null;
  introduced_at: string | null;
  removed_commit: string | null;
  removed_at: string | null;
  author_name: string | null;
  author_email: string | null;
  commit_message: string | null;
  triage_state: TriageState;
  triage_reason: string | null;
  updated_at: string;
}

export interface FindingsListResponse {
  scan_id: string;
  findings: FindingResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface FindingsFilterParams {
  status?: FindingStatus;
  confidence?: ConfidenceLevel;
  severity?: SeverityLevel;
  provider?: string;
  triage_state?: TriageState;
  q?: string;
  limit?: number;
  offset?: number;
}

export interface UpdateTriageRequest {
  triage_state: TriageState;
  persist_suppression: boolean;
  reason?: string | null;
}

export interface FindingPreview {
  rule_id?: string;
  rule_name?: string;
  provider?: string;
  severity?: string;
  file_path?: string;
  status?: string;
  masked_secret?: string;
}

export interface ScanTelemetryEvent {
  type: 'snapshot' | 'progress' | 'finding' | 'completed' | 'cancelled' | 'failed' | 'error';
  scan_id?: string;
  status?: ScanStatus | string;
  stage?: string;
  message?: string;
  detail?: string;
  title?: string;
  commits_scanned?: number;
  total_commits?: number;
  files_scanned?: number;
  findings_count?: number;
  active_count?: number;
  zombie_count?: number;
  working_tree_count?: number;
  high_confidence_count?: number;
  finding_preview?: FindingPreview | null;
  scan?: ScanResponse;
}
