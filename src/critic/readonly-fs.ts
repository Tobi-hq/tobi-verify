import fs from 'node:fs/promises';
import path from 'node:path';
import {
  assertPathWithinRoot,
  WorkspaceSecurityError,
} from '../sandbox/fs-guard.js';

export interface ReadOnlyInspectorOptions {
  projectConfigDir?: string;
  hostDataDir?: string;
  maxReadBytes?: number;
}

export interface ListFilesOptions {
  includeHidden?: boolean;
  includeNodeModules?: boolean;
  maxFiles?: number;
}

export interface ReadFileOptions {
  startLine?: number;
  endLine?: number;
  maxBytes?: number;
}

export interface ReadFileResult {
  path: string;
  content: string;
  truncated: boolean;
  totalLines: number;
}

export interface GrepMatch {
  file: string;
  line: number;
  text: string;
}

export interface GrepOptions {
  subdir?: string;
  maxMatches?: number;
  caseInsensitive?: boolean;
  extensions?: string[];
}

export interface FindCallSitesOptions {
  excludeFiles?: string[];
  maxMatches?: number;
  extensions?: string[];
}

const DEFAULT_MAX_READ_BYTES = 256 * 1024;
const DEFAULT_MAX_FILES = 2000;
const DEFAULT_MAX_MATCHES = 100;

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Read-only filesystem inspector for the L3 Clean-Context Critic.
 * Strictly confines all reads, listings, and searches within `rootDir` using
 * `assertPathWithinRoot` — blocking writes, `..` escapes, `.tobi-verify`,
 * host data directories, and escaping symlinks.
 */
export class ReadOnlyWorkspaceInspector {
  readonly rootDir: string;
  private readonly projectConfigDir?: string;
  private readonly hostDataDir?: string;
  private readonly maxReadBytes: number;

  constructor(rootDir: string, opts?: ReadOnlyInspectorOptions) {
    this.rootDir = path.resolve(rootDir);
    this.projectConfigDir = opts?.projectConfigDir;
    this.hostDataDir = opts?.hostDataDir;
    this.maxReadBytes = opts?.maxReadBytes ?? DEFAULT_MAX_READ_BYTES;
  }

  private guardOpts(allowNonExistent = false) {
    return {
      projectConfigDir: this.projectConfigDir,
      hostDataDir: this.hostDataDir,
      allowNonExistent,
    };
  }

  /**
   * Recursively lists relative file paths inside `rootDir` (or a subdirectory).
   * Never enters `.tobi-verify`, `.git`, or escaping symlinks.
   */
  async listFiles(relSubdir?: string, opts?: ListFilesOptions): Promise<string[]> {
    const startDir = relSubdir
      ? await assertPathWithinRoot(this.rootDir, relSubdir, this.guardOpts(false))
      : await assertPathWithinRoot(this.rootDir, '.', this.guardOpts(false));

    const rootReal = await fs.realpath(this.rootDir);
    const maxFiles = opts?.maxFiles ?? DEFAULT_MAX_FILES;
    const includeHidden = opts?.includeHidden ?? false;
    const includeNodeModules = opts?.includeNodeModules ?? false;
    const results: string[] = [];

    const walk = async (dir: string): Promise<void> => {
      if (results.length >= maxFiles) return;
      const entries = await fs.readdir(dir);
      entries.sort();

      for (const name of entries) {
        if (results.length >= maxFiles) break;
        if (name === '.tobi-verify' || name === '.git') continue;
        if (!includeNodeModules && name === 'node_modules') continue;
        if (!includeHidden && name.startsWith('.')) continue;

        const fullPath = path.join(dir, name);
        let st;
        try {
          st = await fs.lstat(fullPath);
        } catch {
          continue;
        }

        if (st.isSymbolicLink()) {
          // Verify symlink stays inside workspace and is non-sensitive before following
          try {
            const safeTarget = await assertPathWithinRoot(
              this.rootDir,
              fullPath,
              this.guardOpts(false),
            );
            const targetStat = await fs.lstat(safeTarget);
            if (targetStat.isFile()) {
              results.push(path.relative(rootReal, fullPath).split(path.sep).join('/'));
            }
          } catch {
            // Skip escaping or broken symlinks
          }
          continue;
        }

        if (st.isDirectory()) {
          await walk(fullPath);
        } else if (st.isFile()) {
          results.push(path.relative(rootReal, fullPath).split(path.sep).join('/'));
        }
      }
    };

    await walk(startDir);
    return results;
  }

  /**
   * Checks whether `targetPath` exists as a regular file strictly within `rootDir`.
   * Returns `false` if missing or outside the permitted workspace boundary.
   */
  async fileExists(targetPath: string): Promise<boolean> {
    try {
      const safePath = await assertPathWithinRoot(
        this.rootDir,
        targetPath,
        this.guardOpts(false),
      );
      const st = await fs.lstat(safePath);
      return st.isFile();
    } catch {
      return false;
    }
  }

  /**
   * Reads a file strictly within `rootDir`, enforcing `assertPathWithinRoot` and size/line bounds.
   */
  async readFile(targetPath: string, opts?: ReadFileOptions): Promise<ReadFileResult> {
    const safePath = await assertPathWithinRoot(
      this.rootDir,
      targetPath,
      this.guardOpts(false),
    );
    const st = await fs.lstat(safePath);
    if (!st.isFile()) {
      throw new WorkspaceSecurityError([
        {
          kind: 'path_escape',
          path: targetPath,
          message: `Target "${targetPath}" is not a regular file`,
        },
      ]);
    }

    const maxBytes = opts?.maxBytes ?? this.maxReadBytes;
    const rawBuf = await fs.readFile(safePath);
    const truncatedBySize = rawBuf.length > maxBytes;
    const slicedBuf = truncatedBySize ? rawBuf.subarray(0, maxBytes) : rawBuf;
    const fullText = slicedBuf.toString('utf8');
    const lines = fullText.split('\n');

    if (opts?.startLine !== undefined || opts?.endLine !== undefined) {
      const start = Math.max(1, opts.startLine ?? 1);
      const end = Math.min(lines.length, opts.endLine ?? lines.length);
      const subset = lines.slice(start - 1, end).join('\n');
      return {
        path: path.relative(await fs.realpath(this.rootDir), safePath).split(path.sep).join('/'),
        content: subset,
        truncated: truncatedBySize || end < lines.length,
        totalLines: lines.length,
      };
    }

    return {
      path: path.relative(await fs.realpath(this.rootDir), safePath).split(path.sep).join('/'),
      content: fullText,
      truncated: truncatedBySize,
      totalLines: lines.length,
    };
  }

  /**
   * Searches workspace files for a regex or string pattern in read-only mode.
   */
  async grep(pattern: string | RegExp, opts?: GrepOptions): Promise<GrepMatch[]> {
    const maxMatches = opts?.maxMatches ?? DEFAULT_MAX_MATCHES;
    const flags = opts?.caseInsensitive ? 'i' : '';
    const regex =
      pattern instanceof RegExp
        ? new RegExp(pattern.source, pattern.flags.replace(/g/g, ''))
        : new RegExp(escapeRegExp(pattern), flags);

    const files = await this.listFiles(opts?.subdir);
    const extFilter = opts?.extensions ? new Set(opts.extensions) : null;
    const matches: GrepMatch[] = [];

    for (const relFile of files) {
      if (matches.length >= maxMatches) break;
      if (extFilter && !extFilter.has(path.extname(relFile))) continue;

      let fileRes: ReadFileResult;
      try {
        fileRes = await this.readFile(relFile);
      } catch {
        continue;
      }

      const lines = fileRes.content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        if (regex.test(lines[i]!)) {
          matches.push({
            file: relFile,
            line: i + 1,
            text: lines[i]!,
          });
          if (matches.length >= maxMatches) break;
        }
      }
    }

    return matches;
  }

  /**
   * Finds call-sites / references for `symbolName` across workspace files
   * (e.g. unchanged callers outside `changed_paths[]`).
   */
  async findCallSites(
    symbolName: string,
    opts?: FindCallSitesOptions,
  ): Promise<GrepMatch[]> {
    const trimmed = symbolName.trim();
    if (!trimmed) return [];

    const maxMatches = opts?.maxMatches ?? DEFAULT_MAX_MATCHES;
    const excluded = new Set(
      (opts?.excludeFiles ?? []).map((p) => p.replace(/\\/g, '/')),
    );
    const symbolRegex = new RegExp(`\\b${escapeRegExp(trimmed)}\\b`);
    const files = await this.listFiles();
    const extFilter = opts?.extensions ? new Set(opts.extensions) : null;
    const matches: GrepMatch[] = [];

    for (const relFile of files) {
      if (matches.length >= maxMatches) break;
      if (excluded.has(relFile)) continue;
      if (extFilter && !extFilter.has(path.extname(relFile))) continue;

      let fileRes: ReadFileResult;
      try {
        fileRes = await this.readFile(relFile);
      } catch {
        continue;
      }

      const lines = fileRes.content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        if (symbolRegex.test(lines[i]!)) {
          matches.push({
            file: relFile,
            line: i + 1,
            text: lines[i]!,
          });
          if (matches.length >= maxMatches) break;
        }
      }
    }

    return matches;
  }
}
