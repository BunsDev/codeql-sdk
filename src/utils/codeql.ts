/**
 * Utilities for invoking the CodeQL CLI and managing CodeQL databases.
 */

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';

const QUERY_ID_TO_FILE: Record<string, string> = {
  'clawhub/prompt-injection': 'PromptInjection.ql',
  'clawhub/hardcoded-credentials': 'HardcodedCredentials.ql',
  'clawhub/command-injection': 'CommandInjection.ql',
  'clawhub/path-traversal': 'PathTraversal.ql',
  'clawhub/insecure-api-call': 'InsecureAPICall.ql',
  'clawhub/unsafe-deserialization': 'UnsafeDeserialization.ql',
  'clawhub/sensitive-data-exposure': 'SensitiveDataExposure.ql',
  'clawhub/missing-input-validation': 'MissingInputValidation.ql',
  'clawhub/ssrf': 'SSRF.ql',
  'clawhub/missing-rate-limit': 'MissingRateLimit.ql',
  'clawhub/overly-permissive-cors': 'OverlyPermissiveCORS.ql',
};


export function isNoSourceCodeDetectedError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /CodeQL did not detect any code written in languages supported by this CodeQL distribution/i.test(message);
}

// -------------------------------------------------------------------------
// CodeQL CLI detection
// -------------------------------------------------------------------------

/**
 * Finds the `codeql` CLI binary on PATH or common install locations.
 * Throws if not found.
 */
export function findCodeQLBinary(): string {
  // 1. Check PATH
  try {
    const result = spawnSync('codeql', ['version', '--format=terse'], {
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (result.status === 0) return 'codeql';
  } catch {
    // not found on PATH
  }

  // 2. Check common install locations
  const candidates = [
    path.join(os.homedir(), 'codeql', 'codeql'),
    '/opt/codeql/codeql',
    'C:\\Program Files\\CodeQL\\codeql\\codeql.exe',
    path.join(os.homedir(), '.local', 'share', 'codeql', 'codeql'),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }

  throw new Error(
    'CodeQL CLI not found. Install it from https://github.com/github/codeql-action/releases ' +
    'and ensure `codeql` is on your PATH, or set the CODEQL_PATH environment variable.'
  );
}

export function getCodeQLBinary(): string {
  return process.env['CODEQL_PATH'] ?? findCodeQLBinary();
}

// -------------------------------------------------------------------------
// CodeQL version check
// -------------------------------------------------------------------------

export interface CodeQLVersion {
  major: number;
  minor: number;
  patch: number;
  raw: string;
}

export function getCodeQLVersion(): CodeQLVersion {
  const binary = getCodeQLBinary();
  const result = spawnSync(binary, ['version', '--format=terse'], {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (result.status !== 0) {
    throw new Error(`Failed to get CodeQL version: ${result.stderr}`);
  }

  const raw = result.stdout.trim();
  const match = raw.match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!match) throw new Error(`Unexpected CodeQL version format: ${raw}`);

  return {
    major: parseInt(match[1]!, 10),
    minor: parseInt(match[2]!, 10),
    patch: parseInt(match[3]!, 10),
    raw,
  };
}

export const MIN_CODEQL_VERSION = { major: 2, minor: 15, patch: 0 };

export function assertCodeQLVersion(): void {
  const version = getCodeQLVersion();
  const { major, minor, patch } = MIN_CODEQL_VERSION;
  const tooOld =
    version.major < major ||
    (version.major === major && version.minor < minor) ||
    (version.major === major && version.minor === minor && version.patch < patch);

  if (tooOld) {
    throw new Error(
      `CodeQL version ${version.raw} is too old. ` +
      `Minimum required: ${major}.${minor}.${patch}. ` +
      `Update from https://github.com/github/codeql-action/releases`
    );
  }
}

// -------------------------------------------------------------------------
// Database creation
// -------------------------------------------------------------------------

export interface CreateDatabaseOptions {
  sourcePath: string;
  language?: string;
  command?: string;
  timeoutMs?: number;
}

export function createDatabase(dbPath: string, opts: CreateDatabaseOptions): void {
  const binary = getCodeQLBinary();
  const language = opts.language ?? 'javascript';

  const args = [
    'database', 'create',
    dbPath,
    `--language=${language}`,
    `--source-root=${opts.sourcePath}`,
    '--overwrite',
  ];

  if (opts.command) {
    args.push(`--command=${opts.command}`);
  }

  const result = spawnSync(binary, args, {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: opts.timeoutMs ?? 600_000, // 10 min default
  });

  if (result.status !== 0) {
    throw new Error(
      `CodeQL database creation failed:\n${result.stderr || result.stdout}`
    );
  }
}

// -------------------------------------------------------------------------
// Database analysis
// -------------------------------------------------------------------------

export interface AnalyzeDatabaseOptions {
  querySuite?: string;
  queries?: string[];
  outputFile: string;
  format?: string;
  additionalFlags?: string[];
  timeoutMs?: number;
}

export function resolveQuerySpec(sdkRoot: string, query: string): string {
  const queryFile = QUERY_ID_TO_FILE[query];
  if (queryFile) {
    return path.join(sdkRoot, 'queries', 'skills', queryFile);
  }

  if (query.startsWith('clawhub/')) {
    const knownIds = Object.keys(QUERY_ID_TO_FILE).sort().join(', ');
    throw new Error(`Unknown clawhub CodeQL query ID: ${query}. Known query IDs: ${knownIds}`);
  }

  return query;
}

export function resolveQuerySpecs(sdkRoot: string, queries: string[]): string[] {
  return queries.map((query) => resolveQuerySpec(sdkRoot, query));
}

export function analyzeDatabase(
  dbPath: string,
  sdkRoot: string,
  opts: AnalyzeDatabaseOptions
): void {
  const binary = getCodeQLBinary();
  const format = opts.format ?? 'sarif-latest';

  const args = [
    'database', 'analyze',
    dbPath,
    `--format=${format}`,
    `--output=${opts.outputFile}`,
    '--no-rerun',
    `--search-path=${sdkRoot}`,
  ];

  if (opts.querySuite) {
    args.push(opts.querySuite);
  } else if (opts.queries && opts.queries.length > 0) {
    args.push(...resolveQuerySpecs(sdkRoot, opts.queries));
  } else {
    // Default: run the full security suite
    args.push(path.join(sdkRoot, 'queries', 'suites', 'clawhub-security.qls'));
  }

  if (opts.additionalFlags) {
    args.push(...opts.additionalFlags);
  }

  const result = spawnSync(binary, args, {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: opts.timeoutMs ?? 600_000,
  });

  if (result.status !== 0) {
    throw new Error(
      `CodeQL analysis failed:\n${result.stderr || result.stdout}`
    );
  }
}

// -------------------------------------------------------------------------
// Temporary directory helpers
// -------------------------------------------------------------------------

export function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function removeTempDir(dirPath: string): void {
  if (fs.existsSync(dirPath)) {
    fs.rmSync(dirPath, { recursive: true, force: true });
  }
}
