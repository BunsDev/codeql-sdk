/**
 * Core audit runner — orchestrates CodeQL database creation,
 * analysis, and result parsing for clawhub.ai skill audits.
 */

import * as fs from 'fs';
import * as path from 'path';
import {
  AuditFinding,
  AuditOptions,
  AuditResult,
  AuditSummary,
  CodeLocation,
  Severity,
  securitySeverityFromScore,
  SarifLog,
  SarifResult,
} from './types';
import {
  assertCodeQLVersion,
  analyzeDatabase,
  createDatabase,
  createTempDir,
  removeTempDir,
  isNoSourceCodeDetectedError,
} from './utils/codeql';
import { resolveSkillSource } from './utils/skill-source';
import { writeJsonReport } from './reporters/json-reporter';
import { writeSarifReport } from './reporters/sarif-reporter';
import {
  assessGitHubUserRisk,
  inferGitHubOwnerFromSkill,
  normalizeGitHubRiskOptions,
  shouldAssessGitHubRisk,
} from './utils/github-risk';

const SDK_ROOT = path.resolve(__dirname, '..');
const SDK_VERSION = JSON.parse(
  fs.readFileSync(path.join(SDK_ROOT, 'package.json'), 'utf-8')
).version as string;

// -------------------------------------------------------------------------
// SARIF parsing helpers
// -------------------------------------------------------------------------

function sarifLevelToSeverity(level: string | undefined): Severity {
  switch (level) {
    case 'error': return 'error';
    case 'warning': return 'warning';
    case 'note': return 'recommendation';
    default: return 'note';
  }
}

function parseLocation(sarifResult: SarifResult): CodeLocation {
  const loc = sarifResult.locations[0];
  const phys = loc?.physicalLocation;
  const region = phys?.region ?? { startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 };

  return {
    file: phys?.artifactLocation?.uri ?? 'unknown',
    startLine: region.startLine ?? 1,
    startColumn: region.startColumn ?? 1,
    endLine: region.endLine ?? region.startLine ?? 1,
    endColumn: region.endColumn ?? region.startColumn ?? 1,
  };
}

function parseRelatedLocations(sarifResult: SarifResult): CodeLocation[] | undefined {
  if (!sarifResult.relatedLocations || sarifResult.relatedLocations.length === 0) {
    return undefined;
  }

  return sarifResult.relatedLocations.map((rl) => {
    const phys = rl.physicalLocation;
    const region = phys?.region ?? { startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 };
    return {
      file: phys?.artifactLocation?.uri ?? 'unknown',
      startLine: region.startLine ?? 1,
      startColumn: region.startColumn ?? 1,
      endLine: region.endLine ?? region.startLine ?? 1,
      endColumn: region.endColumn ?? region.startColumn ?? 1,
    };
  });
}

function parseSarifResults(sarifLog: SarifLog): AuditFinding[] {
  const findings: AuditFinding[] = [];

  for (const run of sarifLog.runs) {
    const ruleMap = new Map<string, { name: string; cweIds?: string[]; helpUri?: string }>();
    for (const rule of run.tool.driver.rules ?? []) {
      const cweIds = (rule.properties?.tags ?? []).filter((t) => t.startsWith('CWE-'));
      ruleMap.set(rule.id, {
        name: rule.shortDescription?.text ?? rule.id,
        cweIds: cweIds.length > 0 ? cweIds : undefined,
        helpUri: rule.helpUri,
      });
    }

    for (const result of run.results ?? []) {
      const ruleInfo = ruleMap.get(result.ruleId) ?? { name: result.ruleId };
      const severityScore = parseFloat(
        run.tool.driver.rules?.find((r) => r.id === result.ruleId)
          ?.properties?.['security-severity'] ?? '0'
      );

      findings.push({
        ruleId: result.ruleId,
        ruleName: ruleInfo.name,
        message: result.message.text,
        severity: sarifLevelToSeverity(result.level),
        securitySeverity: securitySeverityFromScore(severityScore),
        location: parseLocation(result),
        relatedLocations: parseRelatedLocations(result),
        cweIds: ruleInfo.cweIds,
        helpUri: ruleInfo.helpUri,
      });
    }
  }

  return findings;
}

// -------------------------------------------------------------------------
// Summary computation
// -------------------------------------------------------------------------

function computeSummary(findings: AuditFinding[]): AuditSummary {
  const summary: AuditSummary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
  for (const f of findings) {
    summary[f.securitySeverity]++;
    summary.total++;
  }
  return summary;
}

// -------------------------------------------------------------------------
// Severity filter
// -------------------------------------------------------------------------

const SEVERITY_ORDER: Severity[] = ['error', 'warning', 'recommendation', 'note'];

function severityMeetsMinimum(sev: Severity, min: Severity): boolean {
  return SEVERITY_ORDER.indexOf(sev) <= SEVERITY_ORDER.indexOf(min);
}

function createNotApplicableResult(skillPath: string, reason: string): AuditResult {
  const summary = computeSummary([]);
  return {
    skillPath,
    timestamp: new Date().toISOString(),
    sdkVersion: SDK_VERSION,
    findings: [],
    summary,
    passed: true,
    status: 'not_applicable',
    notApplicableReason: reason,
  };
}

// -------------------------------------------------------------------------
// Main audit function
// -------------------------------------------------------------------------

/**
 * Runs a full CodeQL security audit on a clawhub.ai skill directory.
 *
 * This function:
 * 1. Creates a CodeQL database from the skill source.
 * 2. Runs the clawhub-security query suite (or specified queries).
 * 3. Parses the SARIF output into structured findings.
 * 4. Returns an AuditResult with all findings and a summary.
 */
export async function auditSkill(options: AuditOptions): Promise<AuditResult> {
  const {
    skillPath,
    queries,
    outputFormat = 'console',
    outputFile,
    minSeverity = 'note',
    codeqlFlags = [],
    timeoutMs = 600_000,
  } = options;

  if (outputFile && outputFormat === 'console') {
    throw new Error('outputFile is only supported with json or sarif output formats.');
  }

  // Validate CodeQL is installed
  assertCodeQLVersion();

  const tempDir = createTempDir('clawhub-audit-');
  const dbPath = path.join(tempDir, 'db');
  const sarifPath = path.join(tempDir, 'results.sarif');

  try {
    const source = await resolveSkillSource(skillPath, path.join(tempDir, 'source'), {
      version: options.skillVersion,
      clawhubRegistry: options.clawhubRegistry,
      sourceCommand: options.sourceCommand,
      runCommand: options.runSkillSourceCommand,
      runShellCommand: options.runSkillSourceShellCommand,
    });
    const resolvedSkillPath = source.path;

    // Step 1: Create CodeQL database
    try {
      createDatabase(dbPath, {
        sourcePath: resolvedSkillPath,
        language: 'javascript',
        timeoutMs,
      });
    } catch (err) {
      if (!isNoSourceCodeDetectedError(err)) {
        throw err;
      }

      const result = createNotApplicableResult(
        resolvedSkillPath,
        'CodeQL did not detect any analyzable source code for the configured JavaScript database.'
      );

      if (outputFile) {
        fs.mkdirSync(path.dirname(path.resolve(outputFile)), { recursive: true });
        if (outputFormat === 'json') {
          writeJsonReport(result, outputFile);
        } else if (outputFormat === 'sarif') {
          writeSarifReport(result, outputFile);
        }
      }

      return result;
    }

    // Step 2: Analyze the database
    analyzeDatabase(dbPath, SDK_ROOT, {
      outputFile: sarifPath,
      format: 'sarif-latest',
      queries,
      additionalFlags: codeqlFlags,
      timeoutMs,
    });

    // Step 3: Parse SARIF results
    if (!fs.existsSync(sarifPath)) {
      throw new Error('CodeQL analysis produced no output file.');
    }

    const sarifLog: SarifLog = JSON.parse(fs.readFileSync(sarifPath, 'utf-8'));
    let findings = parseSarifResults(sarifLog);

    // Step 4: Filter by minimum severity
    findings = findings.filter((f) => severityMeetsMinimum(f.severity, minSeverity));

    const summary = computeSummary(findings);
    const result: AuditResult = {
      skillPath: resolvedSkillPath,
      timestamp: new Date().toISOString(),
      sdkVersion: SDK_VERSION,
      findings,
      summary,
      passed: summary.critical === 0 && summary.high === 0,
      status: summary.critical === 0 && summary.high === 0 ? 'passed' : 'failed',
    };

    if (shouldAssessGitHubRisk(options.githubRisk)) {
      const githubRiskOptions = normalizeGitHubRiskOptions(options.githubRisk);
      const owner = githubRiskOptions.owner ?? inferGitHubOwnerFromSkill(resolvedSkillPath);
      result.githubRisk = owner
        ? await assessGitHubUserRisk({ ...githubRiskOptions, owner })
        : {
          owner: 'unknown',
          score: 0,
          level: 'unknown',
          skillThreshold: githubRiskOptions.skillThreshold ?? 20,
          skillLikeRepositoryCount: 0,
          factors: [],
          warnings: ['No GitHub owner could be inferred from skill metadata.'],
        };
    }

    if (outputFile) {
      fs.mkdirSync(path.dirname(path.resolve(outputFile)), { recursive: true });
      if (outputFormat === 'json') {
        writeJsonReport(result, outputFile);
      } else {
        writeSarifReport(result, outputFile);
      }
    }

    return result;
  } finally {
    removeTempDir(tempDir);
  }
}

/**
 * Quick-audit: parse an existing SARIF file without running CodeQL.
 * Useful for CI workflows where CodeQL analysis runs separately.
 */
export function parseSarifFile(sarifFilePath: string, skillPath: string): AuditResult {
  const sarifLog: SarifLog = JSON.parse(fs.readFileSync(sarifFilePath, 'utf-8'));
  const findings = parseSarifResults(sarifLog);
  const summary = computeSummary(findings);

  return {
    skillPath: path.resolve(skillPath),
    timestamp: new Date().toISOString(),
    sdkVersion: SDK_VERSION,
    findings,
    summary,
    passed: summary.critical === 0 && summary.high === 0,
  };
}
