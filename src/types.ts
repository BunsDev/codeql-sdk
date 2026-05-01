/**
 * Type definitions for the clawhub.ai CodeQL Security Audit SDK.
 */

// -------------------------------------------------------------------------
// Severity levels (matching CodeQL / SARIF conventions)
// -------------------------------------------------------------------------

export type Severity = 'error' | 'warning' | 'recommendation' | 'note';
export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type GitHubRiskLevel = 'low' | 'medium' | 'high' | 'critical' | 'unknown';

export function securitySeverityFromScore(score: number): SecuritySeverity {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score >= 1.0) return 'low';
  return 'info';
}

// -------------------------------------------------------------------------
// Finding / result types
// -------------------------------------------------------------------------

export interface CodeLocation {
  /** Absolute or repo-relative file path */
  file: string;
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
}

export interface AuditFinding {
  /** Unique CodeQL query identifier, e.g. "clawhub/prompt-injection" */
  ruleId: string;
  /** Short human-readable rule name */
  ruleName: string;
  /** Full finding message */
  message: string;
  severity: Severity;
  securitySeverity: SecuritySeverity;
  location: CodeLocation;
  /** Related locations (e.g. path-problem source → sink) */
  relatedLocations?: CodeLocation[];
  /** CWE identifiers */
  cweIds?: string[];
  /** Link to documentation */
  helpUri?: string;
}

// -------------------------------------------------------------------------
// Audit options
// -------------------------------------------------------------------------

export type GitHubFetchJson = (
  url: string,
  headers: Record<string, string>
) => Promise<unknown>;

export type GitHubFetchText = (
  url: string,
  headers: Record<string, string>
) => Promise<string>;

export interface GitHubReadmeStatsReputation {
  source: 'github-readme-stats';
  url: string;
  rank?: string;
  stars?: number;
  commits?: number;
  pullRequests?: number;
  issues?: number;
  contributedTo?: number;
  trustScore: number;
}

export interface GitHubRiskOptions {
  /** Enable/disable GitHub user risk enrichment. */
  enabled?: boolean;
  /** Explicit GitHub owner override. If omitted, inferred from skill metadata. */
  owner?: string;
  /** GitHub token. Defaults to GITHUB_TOKEN when available. */
  token?: string;
  /** GitHub API base URL, useful for tests/GHE. */
  apiBaseUrl?: string;
  /** Number of skill-like repositories before risk meaningfully increases. */
  skillThreshold?: number;
  /** Max /repos API pages to scan, 100 repos per page. */
  maxRepoPages?: number;
  /** Include github-readme-stats reputation signals. Defaults to true. */
  readmeStats?: boolean;
  /** github-readme-stats compatible endpoint. */
  readmeStatsBaseUrl?: string;
  /** Injectable JSON fetcher for tests or custom HTTP clients. */
  fetchJson?: GitHubFetchJson;
  /** Injectable text fetcher for github-readme-stats SVG/tests. */
  fetchText?: GitHubFetchText;
  /** Injectable clock for deterministic tests. */
  now?: Date;
}

export interface GitHubRiskFactor {
  id: string;
  label: string;
  score: number;
  reason: string;
}

export interface GitHubRiskAssessment {
  owner: string;
  score: number;
  level: GitHubRiskLevel;
  skillThreshold: number;
  skillLikeRepositoryCount: number;
  publicRepositoryCount?: number;
  accountAgeDays?: number;
  followers?: number;
  factors: GitHubRiskFactor[];
  reputation?: GitHubReadmeStatsReputation;
  reputationAdjustment?: number;
  warnings?: string[];
  source?: 'github-api';
}

export interface AuditOptions {
  /** Path to a local skill directory/file, a ClawHub ref (clawhub:<slug>), or a CLI-resolvable skill ref. */
  skillPath: string;
  /** Version/tag to install when auditing a ClawHub-hosted skill ref. */
  skillVersion?: string;
  /** ClawHub registry base URL for hosted skill resolution. */
  clawhubRegistry?: string;
  /** Local command template for non-ClawHub hosted skills. Supports {skill} and {target}. */
  sourceCommand?: string;
  /** Optional command runner hook for tests/custom hosts. */
  runSkillSourceCommand?: (command: string, args: string[]) => { status: number | null; stdout?: string; stderr?: string };
  /** Optional shell command runner hook for tests/custom hosts. */
  runSkillSourceShellCommand?: (command: string) => { status: number | null; stdout?: string; stderr?: string };
  /**
   * Specific query IDs to run.
   * If omitted, all queries in the default suite are run.
   */
  queries?: string[];
  /** Output format */
  outputFormat?: 'sarif' | 'json' | 'console';
  /** Path to write the output file (JSON/SARIF). Prints to stdout if omitted. */
  outputFile?: string;
  /** Minimum severity to report */
  minSeverity?: Severity;
  /** Additional CodeQL CLI flags */
  codeqlFlags?: string[];
  /** Timeout for CodeQL analysis in milliseconds (default: 10 minutes) */
  timeoutMs?: number;
  /** Optional GitHub API maintainer risk enrichment. */
  githubRisk?: boolean | GitHubRiskOptions;
}

// -------------------------------------------------------------------------
// Audit result
// -------------------------------------------------------------------------

export interface AuditSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export type AuditStatus = 'passed' | 'failed' | 'not_applicable';

export interface AuditResult {
  /** Machine-readable audit status. `not_applicable` means CodeQL ran far enough to determine there was no analyzable source for the configured database. */
  status?: AuditStatus;
  /** Optional reason when status is `not_applicable`. */
  notApplicableReason?: string;
  /** Path that was audited */
  skillPath: string;
  /** ISO timestamp of the audit run */
  timestamp: string;
  /** SDK version */
  sdkVersion: string;
  findings: AuditFinding[];
  summary: AuditSummary;
  /** Whether any critical or high severity issues were found */
  passed: boolean;
  /** Optional GitHub maintainer risk assessment. */
  githubRisk?: GitHubRiskAssessment;
}

// -------------------------------------------------------------------------
// SARIF types (simplified subset)
// -------------------------------------------------------------------------

export interface SarifMessage {
  text: string;
}

export interface SarifArtifactLocation {
  uri: string;
  uriBaseId?: string;
}

export interface SarifRegion {
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
}

export interface SarifPhysicalLocation {
  artifactLocation: SarifArtifactLocation;
  region: SarifRegion;
}

export interface SarifLocation {
  physicalLocation: SarifPhysicalLocation;
  message?: SarifMessage;
}

export interface SarifResult {
  ruleId: string;
  level: 'error' | 'warning' | 'note' | 'none';
  message: SarifMessage;
  locations: SarifLocation[];
  relatedLocations?: SarifLocation[];
}

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: SarifMessage;
  fullDescription?: SarifMessage;
  defaultConfiguration?: {
    level: string;
  };
  properties?: {
    'security-severity'?: string;
    tags?: string[];
  };
  helpUri?: string;
}

export interface SarifTool {
  driver: {
    name: string;
    version: string;
    informationUri: string;
    rules: SarifRule[];
  };
}

export interface SarifRun {
  tool: SarifTool;
  results: SarifResult[];
  artifacts?: Array<{ location: SarifArtifactLocation }>;
}

export interface SarifLog {
  $schema: string;
  version: string;
  runs: SarifRun[];
}
