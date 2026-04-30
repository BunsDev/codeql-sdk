/**
 * GitHub maintainer risk enrichment for clawhub.ai skill audits.
 *
 * The score is intentionally heuristic: it does not say a maintainer is
 * malicious. It estimates review priority from public GitHub signals such as
 * skill-like repo sprawl, account age, and social/repository context.
 */

import * as fs from 'fs';
import * as https from 'https';
import * as path from 'path';
import { URL } from 'url';
import {
  GitHubFetchJson,
  GitHubFetchText,
  GitHubReadmeStatsReputation,
  GitHubRiskAssessment,
  GitHubRiskFactor,
  GitHubRiskLevel,
  GitHubRiskOptions,
} from '../types';

interface GitHubUserPayload {
  login?: string;
  type?: string;
  created_at?: string;
  public_repos?: number;
  followers?: number;
}

interface GitHubRepoPayload {
  name?: string;
  description?: string | null;
  topics?: string[];
  fork?: boolean;
}

const DEFAULT_GITHUB_API = 'https://api.github.com';
const DEFAULT_README_STATS_API = 'https://github-readme-stats.vercel.app/api';
const DEFAULT_SKILL_THRESHOLD = 20;
const DEFAULT_MAX_REPO_PAGES = 3;
const GITHUB_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;

function normalizeApiBaseUrl(apiBaseUrl = DEFAULT_GITHUB_API): string {
  return apiBaseUrl.replace(/\/+$/, '');
}

function normalizeOwner(owner: string): string | undefined {
  const trimmed = owner.trim().replace(/^@/, '');
  return GITHUB_OWNER_RE.test(trimmed) ? trimmed : undefined;
}

function extractOwnerFromGitHubUrl(value: string): string | undefined {
  const githubMatch = value.match(/github\.com[:/]([A-Za-z0-9-]{1,39})(?:[/#?]|$)/i);
  if (githubMatch?.[1]) {
    return normalizeOwner(githubMatch[1]);
  }

  return undefined;
}

function extractOwnerFromValue(value: unknown): string | undefined {
  if (typeof value === 'string') {
    return extractOwnerFromGitHubUrl(value) ?? normalizeOwner(value);
  }

  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return (
      extractOwnerFromValue(record.url) ??
      extractOwnerFromValue(record.github) ??
      extractOwnerFromValue(record.name)
    );
  }

  return undefined;
}

function readJsonIfPresent(filePath: string): Record<string, unknown> | undefined {
  if (!fs.existsSync(filePath)) return undefined;

  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf-8')) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

/**
 * Infer a GitHub owner from a skill directory/file without making network calls.
 */
export function inferGitHubOwnerFromSkill(skillPath: string): string | undefined {
  const resolved = path.resolve(skillPath);
  const stat = fs.existsSync(resolved) ? fs.statSync(resolved) : undefined;
  const baseDir = stat?.isDirectory() ? resolved : path.dirname(resolved);

  const candidates: unknown[] = [];
  for (const fileName of ['skill.json', 'package.json']) {
    const metadata = readJsonIfPresent(path.join(baseDir, fileName));
    if (!metadata) continue;

    candidates.push(
      metadata.repository,
      metadata.homepage,
      metadata.github,
      metadata.author,
      metadata.owner,
      metadata.maintainer,
      metadata.maintainers
    );
  }

  for (const candidate of candidates.flat()) {
    const owner = extractOwnerFromValue(candidate);
    if (owner) return owner;
  }

  return undefined;
}

function defaultFetchText(url: string, headers: Record<string, string>): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf-8');
        const status = res.statusCode ?? 0;

        if (status < 200 || status >= 300) {
          reject(new Error(`HTTP ${status}: ${body.slice(0, 200)}`));
          return;
        }

        resolve(body);
      });
    });

    req.on('error', reject);
    req.setTimeout(10_000, () => {
      req.destroy(new Error('HTTP request timed out'));
    });
  });
}

async function defaultFetchJson(url: string, headers: Record<string, string>): Promise<unknown> {
  const body = await defaultFetchText(url, headers);
  return body ? JSON.parse(body) : null;
}

function githubHeaders(token?: string): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'codeql-sdk-risk-enrichment',
    'X-GitHub-Api-Version': '2022-11-28',
  };

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  return headers;
}

function isSkillLikeRepository(repo: GitHubRepoPayload): boolean {
  if (repo.fork) return false;

  const nameAndTopics = [repo.name ?? '', ...(repo.topics ?? [])].join(' ').toLowerCase();
  if (/(^|[\s_-])(clawhub|openclaw|ai[\s_-]?skill|skill|agent[\s_-]?skill)([\s_-]|$)/.test(nameAndTopics)) {
    return true;
  }

  const description = (repo.description ?? '').toLowerCase();
  return /(^|[\s_-])(clawhub|openclaw|ai[\s_-]?skill|agent[\s_-]?skill)([\s_-]|$)/.test(description);
}

function daysBetween(startIso: string | undefined, now: Date): number | undefined {
  if (!startIso) return undefined;
  const created = new Date(startIso);
  if (Number.isNaN(created.getTime())) return undefined;
  return Math.max(0, Math.floor((now.getTime() - created.getTime()) / 86_400_000));
}

function riskLevel(score: number): GitHubRiskLevel {
  if (score >= 85) return 'critical';
  if (score >= 70) return 'high';
  if (score >= 40) return 'medium';
  return 'low';
}

function addFactor(
  factors: GitHubRiskFactor[],
  id: string,
  label: string,
  score: number,
  reason: string
): void {
  if (score <= 0) return;
  factors.push({ id, label, score, reason });
}

function parseNumberFromStatsDescription(desc: string, label: string): number | undefined {
  const match = desc.match(new RegExp(`${label}[^0-9]*([0-9][0-9,]*)`, 'i'));
  return match?.[1] ? Number(match[1].replace(/,/g, '')) : undefined;
}

function trustScoreFromRank(rank: string | undefined): number {
  switch (rank) {
    case 'S': return 30;
    case 'A+': return 25;
    case 'A': return 20;
    case 'A-': return 14;
    case 'B+': return 8;
    case 'B': return 4;
    default: return 0;
  }
}

function trustScoreFromStats(stats: GitHubReadmeStatsReputation): number {
  const starTrust = Math.min(10, Math.floor((stats.stars ?? 0) / 500));
  const prTrust = Math.min(5, Math.floor((stats.pullRequests ?? 0) / 50));
  return Math.min(35, stats.trustScore + starTrust + prTrust);
}

function parseReadmeStatsSvg(svg: string, url: string): GitHubReadmeStatsReputation {
  const title = svg.match(/<title[^>]*>([^<]+)<\/title>/i)?.[1] ?? '';
  const desc = svg.match(/<desc[^>]*>([^<]+)<\/desc>/i)?.[1] ?? '';
  const rank = title.match(/Rank:\s*([^<,]+)/i)?.[1]?.trim();
  const initial: GitHubReadmeStatsReputation = {
    source: 'github-readme-stats',
    url,
    rank,
    stars: parseNumberFromStatsDescription(desc, 'Total Stars Earned'),
    commits: parseNumberFromStatsDescription(desc, 'Total Commits'),
    pullRequests: parseNumberFromStatsDescription(desc, 'Total PRs'),
    issues: parseNumberFromStatsDescription(desc, 'Total Issues'),
    contributedTo: parseNumberFromStatsDescription(desc, 'Contributed to'),
    trustScore: trustScoreFromRank(rank),
  };

  return { ...initial, trustScore: trustScoreFromStats(initial) };
}

function readmeStatsUrl(baseUrl: string, owner: string): string {
  const url = new URL(baseUrl);
  url.searchParams.set('username', owner);
  url.searchParams.set('show_icons', 'true');
  url.searchParams.set('hide_border', 'true');
  url.searchParams.set('rank_icon', 'percentile');
  return url.toString();
}

async function fetchReadmeStatsReputation(params: {
  owner: string;
  baseUrl: string;
  fetchText: GitHubFetchText;
  headers: Record<string, string>;
}): Promise<GitHubReadmeStatsReputation> {
  const url = readmeStatsUrl(params.baseUrl, params.owner);
  const svg = await params.fetchText(url, params.headers);
  return parseReadmeStatsSvg(svg, url);
}

function buildRiskFactors(params: {
  user: GitHubUserPayload;
  skillLikeRepositoryCount: number;
  skillThreshold: number;
  accountAgeDays?: number;
}): GitHubRiskFactor[] {
  const { user, skillLikeRepositoryCount, skillThreshold, accountAgeDays } = params;
  const factors: GitHubRiskFactor[] = [];

  if (skillLikeRepositoryCount > skillThreshold) {
    const excess = skillLikeRepositoryCount - skillThreshold;
    addFactor(
      factors,
      'skill-proliferation',
      'Many skill-like repositories',
      Math.min(60, 35 + excess * 2),
      `${skillLikeRepositoryCount} skill-like repositories exceeds threshold ${skillThreshold}.`
    );
  } else if (skillLikeRepositoryCount > Math.max(3, Math.floor(skillThreshold * 0.6))) {
    addFactor(
      factors,
      'moderate-skill-footprint',
      'Moderate skill repository footprint',
      12,
      `${skillLikeRepositoryCount} skill-like repositories is approaching threshold ${skillThreshold}.`
    );
  }

  const publicRepos = user.public_repos ?? 0;
  if (publicRepos >= 75) {
    addFactor(
      factors,
      'large-repo-footprint',
      'Large public repository footprint',
      15,
      `${publicRepos} public repositories increases review surface area.`
    );
  }

  if (accountAgeDays !== undefined && accountAgeDays < 90) {
    addFactor(
      factors,
      'new-account',
      'New GitHub account',
      20,
      `Account age is ${accountAgeDays} day(s).`
    );
  }

  const followers = user.followers ?? 0;
  if (followers <= 2 && publicRepos >= 10) {
    addFactor(
      factors,
      'low-trust-context',
      'Low follower context for active publisher',
      10,
      `${followers} follower(s) across ${publicRepos} public repositories.`
    );
  }

  if (user.type === 'Organization') {
    addFactor(
      factors,
      'organization-owner',
      'Organization-owned skill',
      5,
      'Organization ownership needs member/release-process review.'
    );
  }

  return factors;
}

/**
 * Query GitHub and compute a bounded 0–100 maintainer risk score.
 */
export async function assessGitHubUserRisk(
  options: GitHubRiskOptions & { owner: string }
): Promise<GitHubRiskAssessment> {
  const owner = normalizeOwner(options.owner);
  if (!owner) {
    return {
      owner: options.owner,
      score: 0,
      level: 'unknown',
      skillThreshold: options.skillThreshold ?? DEFAULT_SKILL_THRESHOLD,
      skillLikeRepositoryCount: 0,
      factors: [],
      warnings: [`Invalid GitHub owner: ${options.owner}`],
    };
  }

  const skillThreshold = options.skillThreshold ?? DEFAULT_SKILL_THRESHOLD;
  const maxRepoPages = options.maxRepoPages ?? DEFAULT_MAX_REPO_PAGES;
  const apiBaseUrl = normalizeApiBaseUrl(options.apiBaseUrl);
  const token = options.token ?? process.env.GITHUB_TOKEN;
  const fetchJson: GitHubFetchJson = options.fetchJson ?? defaultFetchJson;
  const fetchText: GitHubFetchText = options.fetchText ?? defaultFetchText;
  const readmeStatsBaseUrl = options.readmeStatsBaseUrl ?? DEFAULT_README_STATS_API;
  const headers = githubHeaders(token);
  const warnings: string[] = [];

  try {
    const userUrl = `${apiBaseUrl}/users/${encodeURIComponent(owner)}`;
    const user = await fetchJson(userUrl, headers) as GitHubUserPayload;
    const repos: GitHubRepoPayload[] = [];

    for (let page = 1; page <= maxRepoPages; page++) {
      const reposUrl = new URL(`${apiBaseUrl}/users/${encodeURIComponent(owner)}/repos`);
      reposUrl.searchParams.set('type', 'owner');
      reposUrl.searchParams.set('sort', 'updated');
      reposUrl.searchParams.set('per_page', '100');
      reposUrl.searchParams.set('page', String(page));

      const pagePayload = await fetchJson(reposUrl.toString(), headers) as GitHubRepoPayload[];
      if (!Array.isArray(pagePayload) || pagePayload.length === 0) break;
      repos.push(...pagePayload);
      if (pagePayload.length < 100) break;
    }

    const skillLikeRepositoryCount = repos.filter(isSkillLikeRepository).length;
    const accountAgeDays = daysBetween(user.created_at, options.now ?? new Date());
    const factors = buildRiskFactors({ user, skillLikeRepositoryCount, skillThreshold, accountAgeDays });
    let reputation: GitHubReadmeStatsReputation | undefined;
    let reputationAdjustment = 0;

    if (options.readmeStats !== false) {
      try {
        reputation = await fetchReadmeStatsReputation({
          owner,
          baseUrl: readmeStatsBaseUrl,
          fetchText,
          headers: { 'User-Agent': 'codeql-sdk-risk-enrichment' },
        });
        const riskBeforeReputation = factors.reduce((sum, factor) => sum + factor.score, 0);
        reputationAdjustment = -Math.min(reputation.trustScore, Math.floor(riskBeforeReputation * 0.4));
      } catch (err) {
        warnings.push(`GitHub Readme Stats reputation unavailable: ${(err as Error).message}`);
      }
    }

    const rawScore = factors.reduce((sum, factor) => sum + factor.score, 0) + reputationAdjustment;
    const score = Math.max(0, Math.min(100, rawScore));

    return {
      owner: user.login ?? owner,
      score,
      level: riskLevel(score),
      skillThreshold,
      skillLikeRepositoryCount,
      publicRepositoryCount: user.public_repos,
      accountAgeDays,
      followers: user.followers,
      factors,
      reputation,
      reputationAdjustment,
      warnings,
      source: 'github-api',
    };
  } catch (err) {
    return {
      owner,
      score: 0,
      level: 'unknown',
      skillThreshold,
      skillLikeRepositoryCount: 0,
      factors: [],
      warnings: [`GitHub risk assessment unavailable: ${(err as Error).message}`],
      source: 'github-api',
    };
  }
}

export function shouldAssessGitHubRisk(githubRisk: boolean | GitHubRiskOptions | undefined): boolean {
  if (!githubRisk) return false;
  if (githubRisk === true) return true;
  return githubRisk.enabled !== false;
}

export function normalizeGitHubRiskOptions(
  githubRisk: boolean | GitHubRiskOptions | undefined
): GitHubRiskOptions {
  if (!githubRisk || githubRisk === true) return {};
  return githubRisk;
}
