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
import { parseClawHubSkillRef, resolveSkillSource } from '../src/utils/skill-source';
import { assessGitHubUserRisk, inferGitHubOwnerFromSkill } from '../src/utils/github-risk';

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
// Remote / CLI skill source resolution
// -------------------------------------------------------------------------

describe('remote and CLI skill source resolution', () => {
  test('parses ClawHub refs and canonical skill URLs', () => {
    expect(parseClawHubSkillRef('clawhub:demo-skill')).toEqual({ slug: 'demo-skill' });
    expect(parseClawHubSkillRef('clawhub:demo-skill@1.2.3')).toEqual({
      slug: 'demo-skill',
      version: '1.2.3',
    });
    expect(parseClawHubSkillRef('https://clawhub.ai/@buns/demo-skill')).toEqual({
      slug: 'demo-skill',
    });
    expect(parseClawHubSkillRef('https://clawhub.ai/api/v1/skills/demo-skill')).toEqual({
      slug: 'demo-skill',
    });
  });

  test('uses the ClawHub CLI to materialize hosted skill refs into a temp workspace', async () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-source-'));
    const commands: Array<{ command: string; args: string[] }> = [];

    const resolved = await resolveSkillSource('clawhub:demo-skill', tempRoot, {
      version: '2.0.0',
      clawhubRegistry: 'https://registry.example.test',
      runCommand: (command, args) => {
        commands.push({ command, args });
        fs.mkdirSync(path.join(tempRoot, 'skills', 'demo-skill'), { recursive: true });
        return { status: 0, stdout: '', stderr: '' };
      },
    });

    expect(resolved.path).toBe(path.join(tempRoot, 'skills', 'demo-skill'));
    expect(resolved.cleanupRoot).toBe(tempRoot);
    expect(commands).toEqual([
      {
        command: 'clawhub',
        args: [
          '--workdir', tempRoot,
          '--dir', 'skills',
          '--registry', 'https://registry.example.test',
          '--no-input',
          'install', 'demo-skill',
          '--force',
          '--version', '2.0.0',
        ],
      },
    ]);

    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  test('runs an explicit source command template for skills hosted by another CLI', async () => {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-source-command-'));
    const commands: string[] = [];

    const resolved = await resolveSkillSource('vendor:skill', tempRoot, {
      sourceCommand: 'vendor-cli export --skill {skill} --output {target}',
      runShellCommand: (command) => {
        commands.push(command);
        fs.mkdirSync(path.join(tempRoot, 'source'), { recursive: true });
        return { status: 0, stdout: '', stderr: '' };
      },
    });

    expect(resolved.path).toBe(path.join(tempRoot, 'source'));
    expect(commands).toEqual([
      `vendor-cli export --skill vendor:skill --output ${path.join(tempRoot, 'source')}`,
    ]);

    fs.rmSync(tempRoot, { recursive: true, force: true });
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
// GitHub user risk scoring
// -------------------------------------------------------------------------

describe('GitHub user risk scoring', () => {
  test('infers GitHub owner from skill metadata', () => {
    const skillDir = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-github-'));
    fs.writeFileSync(
      path.join(skillDir, 'skill.json'),
      JSON.stringify({
        name: 'demo-skill',
        repository: 'https://github.com/acme/demo-skill',
      }),
      'utf-8'
    );

    expect(inferGitHubOwnerFromSkill(skillDir)).toBe('acme');

    fs.rmSync(skillDir, { recursive: true, force: true });
  });

  test('uses GitHub Readme Stats reputation to reduce risk for established users', async () => {
    const skillRepos = Array.from({ length: 32 }, (_, i) => ({
      name: `skill-${i}`,
      description: 'clawhub ai skill',
      topics: ['clawhub', 'skill'],
      fork: false,
    }));

    const assessment = await assessGitHubUserRisk({
      owner: 'trusted-builder',
      skillThreshold: 20,
      fetchJson: async (url) => {
        if (url.includes('/users/trusted-builder/repos')) {
          return skillRepos;
        }
        return {
          login: 'trusted-builder',
          type: 'User',
          created_at: '2017-01-01T00:00:00Z',
          public_repos: 80,
          followers: 500,
        };
      },
      fetchText: async (url) => {
        expect(url).toContain('https://github-readme-stats.vercel.app/api?');
        expect(url).toContain('username=trusted-builder');
        return '<svg><title>Trusted Builder GitHub Stats, Rank: A+</title><desc>Total Stars Earned: 4200, Total Commits (last year) : 850, Total PRs: 120, Total Issues: 35, Contributed to (last year): 12</desc></svg>';
      },
      now: new Date('2026-01-01T00:00:00Z'),
    });

    expect(assessment.reputation?.source).toBe('github-readme-stats');
    expect(assessment.reputation?.rank).toBe('A+');
    expect(assessment.reputation?.stars).toBe(4200);
    expect(assessment.reputationAdjustment).toBeLessThan(0);
    expect(assessment.score).toBeLessThan(70);
    expect(assessment.level).toBe('medium');
  });

  test('raises risk when a GitHub user owns many skill-like repositories', async () => {
    const skillRepos = Array.from({ length: 32 }, (_, i) => ({
      name: `skill-${i}`,
      description: 'clawhub ai skill',
      topics: ['clawhub', 'skill'],
      fork: false,
    }));

    const assessment = await assessGitHubUserRisk({
      owner: 'busy-builder',
      skillThreshold: 20,
      readmeStats: false,
      fetchJson: async (url) => {
        if (url.includes('/users/busy-builder/repos')) {
          return skillRepos;
        }
        if (url.includes('/users/busy-builder')) {
          return {
            login: 'busy-builder',
            type: 'User',
            created_at: '2024-01-01T00:00:00Z',
            public_repos: 80,
            followers: 3,
          };
        }
        throw new Error(`unexpected URL: ${url}`);
      },
      now: new Date('2026-01-01T00:00:00Z'),
    });

    expect(assessment.owner).toBe('busy-builder');
    expect(assessment.skillLikeRepositoryCount).toBe(32);
    expect(assessment.score).toBeGreaterThanOrEqual(70);
    expect(assessment.level).toBe('high');
    expect(assessment.factors.map((f) => f.id)).toContain('skill-proliferation');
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

  test('returns not_applicable when CodeQL reports no analyzable source', async () => {
    const outputFile = path.join(os.tmpdir(), `audit-not-applicable-${Date.now()}.json`);

    (codeqlUtils.createDatabase as jest.Mock).mockImplementation(() => {
      throw new Error('CodeQL database creation failed:\nCodeQL did not detect any code written in languages supported by this CodeQL distribution.');
    });

    const result = await auditSkill({
      skillPath: skillDir,
      outputFormat: 'json',
      outputFile,
      githubRisk: false,
    });

    expect(result.status).toBe('not_applicable');
    expect(result.notApplicableReason).toMatch(/analyzable source code/i);
    expect(result.findings).toHaveLength(0);
    expect(result.passed).toBe(true);
    expect(codeqlUtils.analyzeDatabase).not.toHaveBeenCalled();

    const output = JSON.parse(fs.readFileSync(outputFile, 'utf-8'));
    expect(output.status).toBe('not_applicable');

    fs.unlinkSync(outputFile);
  });

  test('audits a ClawHub-hosted skill ref after materializing it with the CLI', async () => {
    const tempRoots: string[] = [];
    const createdDatabases: string[] = [];

    jest.spyOn(codeqlUtils, 'createTempDir').mockImplementation((prefix) => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
      tempRoots.push(dir);
      return dir;
    });
    (codeqlUtils.createDatabase as jest.Mock).mockImplementation((_dbPath, opts) => {
      createdDatabases.push(opts.sourcePath);
    });

    const result = await auditSkill({
      skillPath: 'clawhub:demo-skill',
      skillVersion: '2.0.0',
      clawhubRegistry: 'https://registry.example.test',
      runSkillSourceCommand: (command, args) => {
        expect(command).toBe('clawhub');
        expect(args).toContain('demo-skill');
        expect(args).toContain('--version');
        expect(args).toContain('2.0.0');
        const workdir = args[args.indexOf('--workdir') + 1]!;
        fs.mkdirSync(path.join(workdir, 'skills', 'demo-skill'), { recursive: true });
        return { status: 0, stdout: '', stderr: '' };
      },
    });

    expect(result.skillPath).toContain(path.join('source', 'skills', 'demo-skill'));
    expect(createdDatabases).toEqual([result.skillPath]);
    for (const tempRoot of tempRoots) {
      expect(fs.existsSync(tempRoot)).toBe(false);
    }
  });

  test('adds GitHub risk assessment when enabled', async () => {
    fs.writeFileSync(
      path.join(skillDir, 'skill.json'),
      JSON.stringify({
        name: 'demo-skill',
        author: 'octo-owner',
      }),
      'utf-8'
    );

    const result = await auditSkill({
      skillPath: skillDir,
      outputFormat: 'json',
      githubRisk: {
        enabled: true,
        skillThreshold: 1,
        readmeStats: false,
        fetchJson: async (url) => {
          if (url.includes('/users/octo-owner/repos')) {
            return [
              { name: 'octo-skill', description: 'AI skill', topics: ['skill'], fork: false },
              { name: 'notes', description: 'not a skill', topics: [], fork: false },
            ];
          }
          return {
            login: 'octo-owner',
            type: 'User',
            created_at: '2020-01-01T00:00:00Z',
            public_repos: 10,
            followers: 1,
          };
        },
        now: new Date('2026-01-01T00:00:00Z'),
      },
    });

    expect(result.githubRisk?.owner).toBe('octo-owner');
    expect(result.githubRisk?.skillLikeRepositoryCount).toBe(1);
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
