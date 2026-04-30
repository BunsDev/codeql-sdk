/**
 * Tests for the clawhub.ai CodeQL security audit SDK.
 *
 * These tests exercise the SDK logic (result parsing, summary computation,
 * reporting) without requiring an actual CodeQL installation.
 */

import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { auditSkill, parseSarifFile } from '../src/audit';
import { writeJsonReport } from '../src/reporters/json-reporter';
import { buildSarifLog } from '../src/reporters/sarif-reporter';
import { securitySeverityFromScore, AuditFinding, AuditResult } from '../src/types';
import * as codeqlUtils from '../src/utils/codeql';

// -------------------------------------------------------------------------
// Helper factories
// -------------------------------------------------------------------------

function makeFinding(overrides: Partial<AuditFinding> = {}): AuditFinding {
  return {
    ruleId: 'clawhub/prompt-injection',
    ruleName: 'Prompt injection in clawhub.ai skill',
    message: 'User-controlled input flows into an AI prompt.',
    severity: 'error',
    securitySeverity: 'critical',
    location: {
      file: 'examples/vulnerable-skill/index.js',
      startLine: 10,
      startColumn: 1,
      endLine: 10,
      endColumn: 50,
    },
    cweIds: ['CWE-077'],
    ...overrides,
  };
}

function makeAuditResult(findings: AuditFinding[] = []): AuditResult {
  const summary = {
    critical: findings.filter((f) => f.securitySeverity === 'critical').length,
    high: findings.filter((f) => f.securitySeverity === 'high').length,
    medium: findings.filter((f) => f.securitySeverity === 'medium').length,
    low: findings.filter((f) => f.securitySeverity === 'low').length,
    info: findings.filter((f) => f.securitySeverity === 'info').length,
    total: findings.length,
  };

  return {
    skillPath: '/tmp/test-skill',
    timestamp: '2024-01-01T00:00:00.000Z',
    sdkVersion: '1.0.0',
    findings,
    summary,
    passed: summary.critical === 0 && summary.high === 0,
  };
}

function makeSampleSarif(results: unknown[] = [
  {
    ruleId: 'clawhub/prompt-injection',
    level: 'error',
    message: { text: 'User-controlled input flows into an AI model prompt.' },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: 'index.js',
            uriBaseId: '%SRCROOT%',
          },
          region: {
            startLine: 42,
            startColumn: 5,
            endLine: 42,
            endColumn: 80,
          },
        },
      },
    ],
  },
]) {
  return {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'clawhub-codeql-sdk',
            version: '1.0.0',
            informationUri: 'https://github.com/BunsDev/codeql-sdk',
            rules: [
              {
                id: 'clawhub/prompt-injection',
                name: 'PromptInjection',
                shortDescription: { text: 'Prompt injection in clawhub.ai skill' },
                defaultConfiguration: { level: 'error' },
                properties: {
                  'security-severity': '9.0',
                  tags: ['security', 'CWE-077'],
                },
              },
            ],
          },
        },
        results,
      },
    ],
  };
}

// -------------------------------------------------------------------------
// securitySeverityFromScore
// -------------------------------------------------------------------------

describe('securitySeverityFromScore', () => {
  test.each([
    [9.8, 'critical'],
    [9.0, 'critical'],
    [8.9, 'high'],
    [7.0, 'high'],
    [6.9, 'medium'],
    [4.0, 'medium'],
    [3.9, 'low'],
    [1.0, 'low'],
    [0.9, 'info'],
    [0.0, 'info'],
  ])('score %f → %s', (score, expected) => {
    expect(securitySeverityFromScore(score)).toBe(expected);
  });
});

// -------------------------------------------------------------------------
// CodeQL query spec resolution
// -------------------------------------------------------------------------

describe('resolveQuerySpec', () => {
  const sdkRoot = path.join(os.tmpdir(), 'clawhub-sdk-root');

  test('maps known clawhub query IDs to query files', () => {
    expect(codeqlUtils.resolveQuerySpec(sdkRoot, 'clawhub/prompt-injection')).toBe(
      path.join(sdkRoot, 'queries', 'skills', 'PromptInjection.ql')
    );
  });

  test('throws for unknown clawhub query IDs', () => {
    expect(() => codeqlUtils.resolveQuerySpec(sdkRoot, 'clawhub/not-real')).toThrow(
      /Unknown clawhub CodeQL query ID: clawhub\/not-real/
    );
  });

  test('passes raw query specs through unchanged', () => {
    expect(codeqlUtils.resolveQuerySpec(sdkRoot, 'queries/skills/PromptInjection.ql')).toBe(
      'queries/skills/PromptInjection.ql'
    );
    expect(codeqlUtils.resolveQuerySpec(sdkRoot, 'codeql/javascript-queries:Security')).toBe(
      'codeql/javascript-queries:Security'
    );
  });

  test('resolves mixed query spec lists', () => {
    expect(
      codeqlUtils.resolveQuerySpecs(sdkRoot, [
        'clawhub/ssrf',
        'queries/custom.ql',
      ])
    ).toEqual([
      path.join(sdkRoot, 'queries', 'skills', 'SSRF.ql'),
      'queries/custom.ql',
    ]);
  });
});

// -------------------------------------------------------------------------
// JSON reporter
// -------------------------------------------------------------------------

describe('writeJsonReport', () => {
  test('serialises findings and summary', () => {
    const result = makeAuditResult([makeFinding()]);
    const json = writeJsonReport(result);
    const parsed = JSON.parse(json);

    expect(parsed.findings).toHaveLength(1);
    expect(parsed.summary.critical).toBe(1);
    expect(parsed.summary.total).toBe(1);
    expect(parsed.passed).toBe(false);
  });

  test('writes to file when outputFile is provided', () => {
    const tmpFile = path.join(os.tmpdir(), `test-${Date.now()}.json`);
    const result = makeAuditResult([]);
    writeJsonReport(result, tmpFile);

    expect(fs.existsSync(tmpFile)).toBe(true);
    const content = JSON.parse(fs.readFileSync(tmpFile, 'utf-8'));
    expect(content.findings).toHaveLength(0);
    expect(content.passed).toBe(true);

    fs.unlinkSync(tmpFile);
  });
});

// -------------------------------------------------------------------------
// SARIF reporter
// -------------------------------------------------------------------------

describe('buildSarifLog', () => {
  test('builds valid SARIF 2.1.0 structure', () => {
    const result = makeAuditResult([
      makeFinding({ securitySeverity: 'critical', severity: 'error' }),
      makeFinding({
        ruleId: 'clawhub/hardcoded-credentials',
        ruleName: 'Hardcoded credentials',
        securitySeverity: 'critical',
        severity: 'error',
      }),
    ]);

    const sarif = buildSarifLog(result);

    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe('clawhub-codeql-sdk');
    expect(run.results).toHaveLength(2);
    // Deduplicated rules
    expect(run.tool.driver.rules).toHaveLength(2);
  });

  test('maps error severity to SARIF error level', () => {
    const result = makeAuditResult([makeFinding({ severity: 'error' })]);
    const sarif = buildSarifLog(result);
    expect(sarif.runs[0]!.results[0]!.level).toBe('error');
  });

  test('maps warning severity to SARIF warning level', () => {
    const result = makeAuditResult([makeFinding({ severity: 'warning' })]);
    const sarif = buildSarifLog(result);
    expect(sarif.runs[0]!.results[0]!.level).toBe('warning');
  });

  test('maps recommendation severity to SARIF note level', () => {
    const result = makeAuditResult([makeFinding({ severity: 'recommendation' })]);
    const sarif = buildSarifLog(result);
    expect(sarif.runs[0]!.results[0]!.level).toBe('note');
  });

  test('includes related locations when present', () => {
    const result = makeAuditResult([
      makeFinding({
        relatedLocations: [
          {
            file: 'src/skill.js',
            startLine: 5,
            startColumn: 1,
            endLine: 5,
            endColumn: 20,
          },
        ],
      }),
    ]);

    const sarif = buildSarifLog(result);
    expect(sarif.runs[0]!.results[0]!.relatedLocations).toHaveLength(1);
  });
});

// -------------------------------------------------------------------------
// auditSkill output files
// -------------------------------------------------------------------------

describe('auditSkill output files', () => {
  let skillDir: string;

  beforeEach(() => {
    skillDir = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-'));

    jest.spyOn(codeqlUtils, 'assertCodeQLVersion').mockImplementation(() => undefined);
    jest.spyOn(codeqlUtils, 'createDatabase').mockImplementation(() => undefined);
    jest.spyOn(codeqlUtils, 'analyzeDatabase').mockImplementation((_dbPath, _sdkRoot, opts) => {
      fs.writeFileSync(opts.outputFile, JSON.stringify(makeSampleSarif(), null, 2), 'utf-8');
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
    if (fs.existsSync(skillDir)) {
      fs.rmSync(skillDir, { recursive: true, force: true });
    }
  });

  test('writes AuditResult JSON when outputFormat is json', async () => {
    const outputFile = path.join(os.tmpdir(), `audit-${Date.now()}.json`);

    const result = await auditSkill({
      skillPath: skillDir,
      outputFormat: 'json',
      outputFile,
    });

    const output = JSON.parse(fs.readFileSync(outputFile, 'utf-8'));
    expect(output.findings).toHaveLength(1);
    expect(output.summary.critical).toBe(1);
    expect(output.skillPath).toBe(result.skillPath);

    fs.unlinkSync(outputFile);
  });

  test('writes SARIF when outputFormat is sarif', async () => {
    const outputFile = path.join(os.tmpdir(), `audit-${Date.now()}.sarif`);

    await auditSkill({
      skillPath: skillDir,
      outputFormat: 'sarif',
      outputFile,
    });

    const output = JSON.parse(fs.readFileSync(outputFile, 'utf-8'));
    expect(output.version).toBe('2.1.0');
    expect(output.runs[0].tool.driver.name).toBe('clawhub-codeql-sdk');
    expect(output.runs[0].results).toHaveLength(1);

    fs.unlinkSync(outputFile);
  });

  test('rejects outputFile for console output', async () => {
    await expect(
      auditSkill({
        skillPath: skillDir,
        outputFormat: 'console',
        outputFile: path.join(os.tmpdir(), `audit-${Date.now()}.txt`),
      })
    ).rejects.toThrow(/outputFile is only supported with json or sarif/);
  });
});

// -------------------------------------------------------------------------
// parseSarifFile
// -------------------------------------------------------------------------

describe('parseSarifFile', () => {
  const tmpFile = path.join(os.tmpdir(), `test-sarif-${Date.now()}.json`);
  const sampleSarif = makeSampleSarif();

  beforeAll(() => {
    fs.writeFileSync(tmpFile, JSON.stringify(sampleSarif, null, 2), 'utf-8');
  });

  afterAll(() => {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  });

  test('parses findings from SARIF file', () => {
    const result = parseSarifFile(tmpFile, '/tmp/skill');

    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.ruleId).toBe('clawhub/prompt-injection');
    expect(result.findings[0]!.severity).toBe('error');
    expect(result.findings[0]!.securitySeverity).toBe('critical');
    expect(result.findings[0]!.location.startLine).toBe(42);
  });

  test('computes correct summary', () => {
    const result = parseSarifFile(tmpFile, '/tmp/skill');

    expect(result.summary.critical).toBe(1);
    expect(result.summary.total).toBe(1);
    expect(result.passed).toBe(false);
  });

  test('passes when no findings', () => {
    const emptySarif = makeSampleSarif([]);
    const emptyFile = path.join(os.tmpdir(), `empty-sarif-${Date.now()}.json`);
    fs.writeFileSync(emptyFile, JSON.stringify(emptySarif), 'utf-8');

    const result = parseSarifFile(emptyFile, '/tmp/skill');
    expect(result.passed).toBe(true);
    expect(result.summary.total).toBe(0);

    fs.unlinkSync(emptyFile);
  });
});
