/**
 * Console reporter — prints a human-readable audit summary to stdout.
 */

import chalk from 'chalk';
import { AuditFinding, AuditResult, SecuritySeverity } from '../types';

const SEVERITY_COLORS: Record<SecuritySeverity, chalk.Chalk> = {
  critical: chalk.bgRed.white.bold,
  high: chalk.red.bold,
  medium: chalk.yellow.bold,
  low: chalk.blue,
  info: chalk.gray,
};

const SEVERITY_ICONS: Record<SecuritySeverity, string> = {
  critical: '🚨',
  high: '❗',
  medium: '⚠️ ',
  low: 'ℹ️ ',
  info: '💡',
};

function formatLocation(f: AuditFinding): string {
  return `${f.location.file}:${f.location.startLine}:${f.location.startColumn}`;
}

function formatFinding(f: AuditFinding): string {
  const color = SEVERITY_COLORS[f.securitySeverity] ?? chalk.white;
  const icon = SEVERITY_ICONS[f.securitySeverity] ?? '•';
  const lines: string[] = [
    '',
    `  ${icon} ${color(`[${f.securitySeverity.toUpperCase()}]`)} ${chalk.bold(f.ruleName)}`,
    `     ${chalk.dim('Rule:')}     ${f.ruleId}`,
    `     ${chalk.dim('Location:')} ${chalk.cyan(formatLocation(f))}`,
    `     ${chalk.dim('Message:')}  ${f.message}`,
  ];

  if (f.cweIds && f.cweIds.length > 0) {
    lines.push(`     ${chalk.dim('CWEs:')}     ${f.cweIds.join(', ')}`);
  }

  return lines.join('\n');
}

export function printConsoleReport(result: AuditResult): void {
  const { findings, summary, skillPath, timestamp, passed } = result;

  console.log('');
  console.log(chalk.bold('╔══════════════════════════════════════════════════════════╗'));
  console.log(chalk.bold('║        clawhub.ai CodeQL Security Audit Report           ║'));
  console.log(chalk.bold('╚══════════════════════════════════════════════════════════╝'));
  console.log('');
  console.log(`  ${chalk.dim('Skill path:')} ${chalk.cyan(skillPath)}`);
  console.log(`  ${chalk.dim('Timestamp:')}  ${timestamp}`);
  console.log('');

  if (result.status === 'not_applicable') {
    console.log(chalk.yellow.bold('  ⚪  Audit NOT APPLICABLE — no analyzable source code detected.'));
    if (result.notApplicableReason) {
      console.log(`     ${chalk.dim(result.notApplicableReason)}`);
    }
  } else if (findings.length === 0) {
    console.log(chalk.green.bold('  ✅  No security issues found!'));
  } else {
    console.log(chalk.bold(`  Found ${findings.length} issue(s):`));
    console.log('');

    // Sort by severity (critical first)
    const order: SecuritySeverity[] = ['critical', 'high', 'medium', 'low', 'info'];
    const sorted = [...findings].sort(
      (a, b) => order.indexOf(a.securitySeverity) - order.indexOf(b.securitySeverity)
    );

    sorted.forEach((f) => console.log(formatFinding(f)));
  }

  console.log('');
  console.log(chalk.bold('  Summary:'));
  console.log(`    ${SEVERITY_ICONS.critical} Critical : ${chalk.red.bold(String(summary.critical))}`);
  console.log(`    ${SEVERITY_ICONS.high}    High     : ${chalk.red(String(summary.high))}`);
  console.log(`    ${SEVERITY_ICONS.medium} Medium   : ${chalk.yellow(String(summary.medium))}`);
  console.log(`    ${SEVERITY_ICONS.low} Low      : ${chalk.blue(String(summary.low))}`);
  console.log(`    ${SEVERITY_ICONS.info} Info     : ${chalk.gray(String(summary.info))}`);
  console.log(`       Total    : ${chalk.bold(String(summary.total))}`);
  console.log('');

  if (result.githubRisk) {
    const risk = result.githubRisk;
    const riskColor = risk.level === 'critical' || risk.level === 'high'
      ? chalk.red.bold
      : risk.level === 'medium'
        ? chalk.yellow.bold
        : risk.level === 'unknown'
          ? chalk.gray
          : chalk.green.bold;

    console.log(chalk.bold('  GitHub maintainer risk:'));
    console.log(`    Owner      : ${chalk.cyan(risk.owner)}`);
    console.log(`    Score      : ${riskColor(`${risk.score}/100 ${risk.level.toUpperCase()}`)}`);
    console.log(`    Skill repos: ${risk.skillLikeRepositoryCount} (threshold ${risk.skillThreshold})`);

    if (risk.reputation) {
      const rank = risk.reputation.rank ? `rank ${risk.reputation.rank}` : 'rank unknown';
      console.log(`    Reputation: ${rank}, trust ${risk.reputation.trustScore}/35 (${risk.reputation.source})`);
    }

    for (const factor of risk.factors) {
      console.log(`    • ${factor.label} (+${factor.score}): ${factor.reason}`);
    }

    for (const warning of risk.warnings ?? []) {
      console.log(`    ${chalk.gray('warning:')} ${warning}`);
    }

    console.log('');
  }

  if (result.status === 'not_applicable') {
    console.log(chalk.yellow.bold('  ⚪  Audit NOT APPLICABLE — no analyzable source code detected.'));
  } else if (passed) {
    console.log(chalk.green.bold('  ✅  Audit PASSED — no critical or high severity issues.'));
  } else {
    console.log(chalk.red.bold('  ❌  Audit FAILED — critical or high severity issues found.'));
  }

  console.log('');
}
