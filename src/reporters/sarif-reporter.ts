/**
 * SARIF reporter — converts AuditResult to SARIF 2.1.0 format.
 * SARIF (Static Analysis Results Interchange Format) is the standard
 * format for security tools and integrates with GitHub Code Scanning.
 */

import * as fs from 'fs';
import {
  AuditFinding,
  AuditResult,
  SarifLog,
  SarifResult,
  SarifRule,
  Severity,
} from '../types';

const SDK_NAME = 'clawhub-codeql-sdk';
const SDK_VERSION = '1.0.0';
const SCHEMA_URI =
  'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json';

function severityToSarifLevel(sev: Severity): 'error' | 'warning' | 'note' | 'none' {
  switch (sev) {
    case 'error': return 'error';
    case 'warning': return 'warning';
    case 'recommendation':
    case 'note': return 'note';
    default: return 'none';
  }
}

function findingToSarifResult(finding: AuditFinding): SarifResult {
  const result: SarifResult = {
    ruleId: finding.ruleId,
    level: severityToSarifLevel(finding.severity),
    message: { text: finding.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: finding.location.file,
            uriBaseId: '%SRCROOT%',
          },
          region: {
            startLine: finding.location.startLine,
            startColumn: finding.location.startColumn,
            endLine: finding.location.endLine,
            endColumn: finding.location.endColumn,
          },
        },
      },
    ],
  };

  if (finding.relatedLocations && finding.relatedLocations.length > 0) {
    result.relatedLocations = finding.relatedLocations.map((loc, idx) => ({
      physicalLocation: {
        artifactLocation: {
          uri: loc.file,
          uriBaseId: '%SRCROOT%',
        },
        region: {
          startLine: loc.startLine,
          startColumn: loc.startColumn,
          endLine: loc.endLine,
          endColumn: loc.endColumn,
        },
      },
      message: { text: `Related location ${idx + 1}` },
    }));
  }

  return result;
}

function buildRuleMap(findings: AuditFinding[]): SarifRule[] {
  const seen = new Set<string>();
  const rules: SarifRule[] = [];

  for (const f of findings) {
    if (seen.has(f.ruleId)) continue;
    seen.add(f.ruleId);

    const rule: SarifRule = {
      id: f.ruleId,
      name: f.ruleName.replace(/\s+/g, ''),
      shortDescription: { text: f.ruleName },
      defaultConfiguration: {
        level: severityToSarifLevel(f.severity),
      },
      properties: {
        'security-severity': scoreFromSecuritySeverity(f.securitySeverity),
        tags: f.cweIds ? ['security', ...f.cweIds] : ['security'],
      },
    };

    if (f.helpUri) {
      rule.helpUri = f.helpUri;
    }

    rules.push(rule);
  }

  return rules;
}

function scoreFromSecuritySeverity(sev: string): string {
  switch (sev) {
    case 'critical': return '9.5';
    case 'high': return '8.0';
    case 'medium': return '5.5';
    case 'low': return '2.5';
    default: return '0.0';
  }
}

export function buildSarifLog(result: AuditResult): SarifLog {
  const rules = buildRuleMap(result.findings);

  const sarifResults: SarifResult[] = result.findings.map(findingToSarifResult);

  return {
    $schema: SCHEMA_URI,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: SDK_NAME,
            version: SDK_VERSION,
            informationUri: 'https://github.com/BunsDev/codeql-sdk',
            rules,
          },
        },
        results: sarifResults,
      },
    ],
  };
}

export function writeSarifReport(result: AuditResult, outputFile?: string): string {
  const sarif = JSON.stringify(buildSarifLog(result), null, 2);
  if (outputFile) {
    fs.writeFileSync(outputFile, sarif, 'utf-8');
  }
  return sarif;
}
