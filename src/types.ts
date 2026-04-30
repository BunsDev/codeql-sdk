/**
 * Type definitions for the clawhub.ai CodeQL Security Audit SDK.
 */

// -------------------------------------------------------------------------
// Severity levels (matching CodeQL / SARIF conventions)
// -------------------------------------------------------------------------

export type Severity = 'error' | 'warning' | 'recommendation' | 'note';
export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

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

export interface AuditOptions {
  /** Path to the skill directory or individual skill file */
  skillPath: string;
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

export interface AuditResult {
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
