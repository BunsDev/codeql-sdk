/**
 * Resolve local, ClawHub-hosted, and CLI-materialized skill sources into a
 * directory that CodeQL can analyze.
 */

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';

export interface CommandResult {
  status: number | null;
  stdout?: string;
  stderr?: string;
}

export interface SkillSourceOptions {
  /** Version/tag to install when resolving ClawHub-hosted skill refs. */
  version?: string;
  /** Registry base URL passed to the ClawHub CLI. */
  clawhubRegistry?: string;
  /** Local command template for non-ClawHub sources. Supports {skill} and {target}. */
  sourceCommand?: string;
  /** Test hook / custom runner for argv-style commands. */
  runCommand?: (command: string, args: string[]) => CommandResult;
  /** Test hook / custom runner for shell command templates. */
  runShellCommand?: (command: string) => CommandResult;
}

export interface ResolvedSkillSource {
  path: string;
  /** Temp root that contains this source, if one was materialized. */
  cleanupRoot?: string;
}

const CLAWHUB_HOSTS = new Set(['clawhub.ai', 'www.clawhub.ai']);
const SAFE_SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/;

function defaultRunCommand(command: string, args: string[]): CommandResult {
  const result = spawnSync(command, args, {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function defaultRunShellCommand(command: string): CommandResult {
  const result = spawnSync(command, {
    encoding: 'utf-8',
    shell: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function ensureCommandSucceeded(label: string, result: CommandResult): void {
  if (result.status === 0) return;
  const detail = (result.stderr || result.stdout || '').trim();
  throw new Error(`${label} failed${detail ? `:\n${detail}` : ''}`);
}

function isSafeClawHubSlug(slug: string): boolean {
  return SAFE_SLUG_RE.test(slug) && !slug.includes('..');
}

function splitVersion(raw: string): { slug: string; version?: string } {
  const at = raw.lastIndexOf('@');
  if (at > 0 && at < raw.length - 1) {
    return { slug: raw.slice(0, at), version: raw.slice(at + 1) };
  }
  return { slug: raw };
}

/**
 * Parses ClawHub skill refs accepted by the audit CLI.
 *
 * Supported examples:
 * - clawhub:demo-skill
 * - clawhub:demo-skill@1.2.3
 * - https://clawhub.ai/@owner/demo-skill
 * - https://clawhub.ai/api/v1/skills/demo-skill
 */
export function parseClawHubSkillRef(value: string): { slug: string; version?: string } | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;

  if (trimmed.startsWith('clawhub:')) {
    const parsed = splitVersion(trimmed.slice('clawhub:'.length));
    return isSafeClawHubSlug(parsed.slug) ? parsed : undefined;
  }

  try {
    const url = new URL(trimmed);
    if (!CLAWHUB_HOSTS.has(url.hostname)) return undefined;
    const parts = url.pathname.split('/').filter(Boolean).map(decodeURIComponent);
    const apiSkillsIndex = parts.findIndex((part, index) => (
      part === 'skills' && parts[index - 1] === 'v1' && parts[index - 2] === 'api'
    ));
    const slug = apiSkillsIndex >= 0 ? parts[apiSkillsIndex + 1] : parts.at(-1);
    if (!slug) return undefined;
    const parsed = splitVersion(slug);
    return isSafeClawHubSlug(parsed.slug) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function buildSourceCommand(template: string, skill: string, target: string): string {
  if (template.includes('{target}')) {
    return template.split('{skill}').join(skill).split('{target}').join(target);
  }

  return template.split('{skill}').join(skill);
}

function resolveCommandOutputPath(result: CommandResult, fallbackTarget: string): string {
  const stdout = (result.stdout ?? '').trim();
  if (!stdout) return fallbackTarget;
  const lastLine = stdout.split(/\r?\n/).map((line) => line.trim()).filter(Boolean).at(-1);
  return lastLine ? path.resolve(lastLine) : fallbackTarget;
}

async function resolveViaSourceCommand(
  skillRef: string,
  tempRoot: string,
  options: SkillSourceOptions
): Promise<ResolvedSkillSource> {
  if (!options.sourceCommand) {
    throw new Error('sourceCommand is required for CLI skill source resolution.');
  }

  const target = path.join(tempRoot, 'source');
  fs.mkdirSync(tempRoot, { recursive: true });
  const command = buildSourceCommand(options.sourceCommand, skillRef, target);
  const result = (options.runShellCommand ?? defaultRunShellCommand)(command);
  ensureCommandSucceeded('Skill source command', result);

  const resolvedPath = resolveCommandOutputPath(result, target);
  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`Skill source command did not create a readable path: ${resolvedPath}`);
  }

  return { path: resolvedPath, cleanupRoot: tempRoot };
}

async function resolveViaClawHub(
  ref: { slug: string; version?: string },
  tempRoot: string,
  options: SkillSourceOptions
): Promise<ResolvedSkillSource> {
  const runCommand = options.runCommand ?? defaultRunCommand;
  const version = options.version ?? ref.version;
  const args = [
    '--workdir', tempRoot,
    '--dir', 'skills',
  ];

  if (options.clawhubRegistry) {
    args.push('--registry', options.clawhubRegistry);
  }

  args.push('--no-input', 'install', ref.slug, '--force');

  if (version) {
    args.push('--version', version);
  }

  fs.mkdirSync(tempRoot, { recursive: true });
  const result = runCommand('clawhub', args);
  ensureCommandSucceeded('ClawHub CLI install', result);

  const resolvedPath = path.join(tempRoot, 'skills', ref.slug);
  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`ClawHub CLI did not create expected skill path: ${resolvedPath}`);
  }

  return { path: resolvedPath, cleanupRoot: tempRoot };
}

/**
 * Resolves a user-provided skill path/ref into a local path for CodeQL.
 * Local paths are left untouched; remote refs are materialized under tempRoot.
 */
export async function resolveSkillSource(
  skillPathOrRef: string,
  tempRoot: string,
  options: SkillSourceOptions = {}
): Promise<ResolvedSkillSource> {
  const localPath = path.resolve(skillPathOrRef);
  if (fs.existsSync(localPath)) {
    return { path: localPath };
  }

  if (options.sourceCommand) {
    return resolveViaSourceCommand(skillPathOrRef, tempRoot, options);
  }

  const clawhubRef = parseClawHubSkillRef(skillPathOrRef) ?? (
    isSafeClawHubSlug(skillPathOrRef.trim()) ? { slug: skillPathOrRef.trim() } : undefined
  );
  if (clawhubRef) {
    return resolveViaClawHub(clawhubRef, tempRoot, options);
  }

  throw new Error(
    `Skill path does not exist and is not a supported remote ref: ${localPath}. ` +
    'Use a local path, clawhub:<slug>, a clawhub.ai URL, or --source-command.'
  );
}
