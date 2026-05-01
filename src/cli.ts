#!/usr/bin/env node
/**
 * clawhub-audit CLI — Command-line interface for the clawhub.ai CodeQL security audit SDK.
 *
 * Usage:
 *   clawhub-audit audit <skill-path> [options]
 *   clawhub-audit parse <sarif-file> <skill-path>
 *   clawhub-audit version
 */

import { Command } from 'commander';
import * as path from 'path';
import * as fs from 'fs';
import { auditSkill, parseSarifFile } from './audit';
import { writeJsonReport } from './reporters/json-reporter';
import { writeSarifReport } from './reporters/sarif-reporter';
import { printConsoleReport } from './reporters/console-reporter';
import { AuditOptions, Severity } from './types';

const pkg = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf-8')
) as { version: string };

const program = new Command();

program
  .name('clawhub-audit')
  .description('CodeQL security audit SDK for clawhub.ai AI skills')
  .version(pkg.version);

// -------------------------------------------------------------------------
// audit command
// -------------------------------------------------------------------------

program
  .command('audit <skill-path>')
  .description('Run a full CodeQL security audit on a local, ClawHub-hosted, or CLI-accessible skill')
  .option(
    '-f, --format <format>',
    'Output format: console, json, sarif (default: console)',
    'console'
  )
  .option('-o, --output <file>', 'Write results to a file (for json/sarif formats)')
  .option(
    '--min-severity <severity>',
    'Minimum severity to report: error, warning, recommendation, note (default: warning)',
    'warning'
  )
  .option('-q, --queries <queries...>', 'Specific query IDs to run')
  .option('--skill-version <version>', 'Version/tag to install when auditing a hosted ClawHub skill')
  .option('--clawhub-registry <url>', 'ClawHub registry API base URL for hosted skill resolution')
  .option(
    '--source-command <command>',
    'Command template to materialize a non-local skill; supports {skill} and {target}'
  )
  .option('--timeout <ms>', 'Analysis timeout in milliseconds (default: 600000)', '600000')
  .option('--github-risk', 'Enrich results with GitHub maintainer risk scoring')
  .option('--github-owner <owner>', 'GitHub owner override for maintainer risk scoring')
  .option('--github-token <token>', 'GitHub API token (defaults to GITHUB_TOKEN)')
  .option('--github-skill-threshold <count>', 'Skill-like repository threshold for risk scoring', '20')
  .option('--no-github-readme-stats', 'Disable github-readme-stats reputation enrichment')
  .option('--fail-on-high', 'Exit with code 1 if any critical/high issues are found')
  .action(async (skillPath: string, opts) => {
    try {
      const machineReadable = opts.format === 'json' || opts.format === 'sarif';
      const logStatus = machineReadable ? console.error : console.log;
      const githubRiskEnabled = Boolean(opts.githubRisk || opts.githubOwner);
      const options: AuditOptions = {
        skillPath,
        outputFormat: opts.format as 'console' | 'json' | 'sarif',
        outputFile: opts.output,
        minSeverity: opts.minSeverity as Severity,
        queries: opts.queries,
        timeoutMs: parseInt(opts.timeout, 10),
        skillVersion: opts.skillVersion,
        clawhubRegistry: opts.clawhubRegistry,
        sourceCommand: opts.sourceCommand,
        githubRisk: githubRiskEnabled ? {
          enabled: true,
          owner: opts.githubOwner,
          token: opts.githubToken,
          skillThreshold: parseInt(opts.githubSkillThreshold, 10),
          readmeStats: opts.githubReadmeStats,
        } : undefined,
      };

      logStatus(`\n  🔍  Auditing skill: ${fs.existsSync(skillPath) ? path.resolve(skillPath) : skillPath}\n`);

      const result = await auditSkill(options);

      switch (opts.format) {
        case 'json':
          if (opts.output) {
            logStatus(`  ✅  JSON report written to: ${opts.output}`);
          } else {
            console.log(writeJsonReport(result));
          }
          break;

        case 'sarif':
          if (opts.output) {
            logStatus(`  ✅  SARIF report written to: ${opts.output}`);
          } else {
            console.log(writeSarifReport(result));
          }
          break;

        case 'console':
        default:
          printConsoleReport(result);
          break;
      }

      if (opts.failOnHigh && result.status !== 'not_applicable' && !result.passed) {
        process.exit(1);
      }
    } catch (err) {
      console.error(`\n  ❌  Error: ${(err as Error).message}\n`);
      process.exit(2);
    }
  });

// -------------------------------------------------------------------------
// parse command (for existing SARIF files)
// -------------------------------------------------------------------------

program
  .command('parse <sarif-file> <skill-path>')
  .description('Parse an existing SARIF file and display results')
  .option('-f, --format <format>', 'Output format: console, json, sarif (default: console)', 'console')
  .option('-o, --output <file>', 'Write results to a file')
  .action((sarifFile: string, skillPath: string, opts) => {
    try {
      const result = parseSarifFile(sarifFile, skillPath);

      switch (opts.format) {
        case 'json':
          if (opts.output) {
            writeJsonReport(result, opts.output);
          } else {
            console.log(writeJsonReport(result));
          }
          break;
        case 'sarif':
          if (opts.output) {
            writeSarifReport(result, opts.output);
          } else {
            console.log(writeSarifReport(result));
          }
          break;
        default:
          printConsoleReport(result);
          break;
      }
    } catch (err) {
      console.error(`\n  ❌  Error: ${(err as Error).message}\n`);
      process.exit(2);
    }
  });

// -------------------------------------------------------------------------
// version command
// -------------------------------------------------------------------------

program
  .command('version')
  .description('Print SDK version')
  .action(() => {
    console.log(`clawhub-codeql-sdk v${pkg.version}`);
  });

program.parse(process.argv);
