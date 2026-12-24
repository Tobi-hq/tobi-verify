import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { CleanroomRunner } from '../sandbox/index.js';
import type {
  CleanroomExecOptions,
  CleanroomExecResult,
  DomainProbeFinding,
  DomainProbeInput,
  DomainProbeResult,
  SandboxDriverKind,
} from '../types/index.js';
import {
  buildMissingInputDomainResult,
  deduplicateDomainInputPaths,
  discoverDomainWorkspaceFiles,
} from './domain-packs.js';

export interface WebBoundingBox {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface WebDomElement {
  id?: string;
  parent_id?: string;
  selector: string;
  tag?: string;
  text?: string;
  visible?: boolean;
  allow_overlap?: boolean;
  box: WebBoundingBox;
}

export interface WebAxeViolation {
  id: string;
  impact: 'critical' | 'serious' | 'moderate' | 'minor';
  description?: string;
  nodes?: Array<{ target?: string[] }>;
}

export interface WebTemporalFrame {
  timestamp_s: number;
  dom_length?: number;
  root_text_length?: number;
  visible_elements?: number;
  has_error_overlay?: boolean;
  pageerrors?: string[];
}

export interface WebProbePayload {
  url?: string;
  html?: string;
  html_path?: string;
  input_path?: string;
  trace_path?: string;
  use_playwright?: boolean;
  cleanroom_exec?: (opts: CleanroomExecOptions) => Promise<CleanroomExecResult>;
  viewport?: { width: number; height: number };
  scroll_width?: number;
  client_width?: number;
  pageerrors?: string[];
  console_errors?: string[];
  http_responses?: Array<{ url: string; status: number }>;
  axe_violations?: WebAxeViolation[];
  elements?: WebDomElement[];
  frame_2s?: WebTemporalFrame;
  frame_15s?: WebTemporalFrame;
  local_storage_before_reload?: Record<string, string>;
  local_storage_after_reload?: Record<string, string>;
  expected_persisted_keys?: string[];
  subjective_notes?: string[];
}

const WEB_PAYLOAD_KEYS = new Set([
  'url',
  'html',
  'html_path',
  'use_playwright',
  'viewport',
  'scroll_width',
  'client_width',
  'pageerrors',
  'console_errors',
  'http_responses',
  'axe_violations',
  'elements',
  'frame_2s',
  'frame_15s',
  'local_storage_before_reload',
  'local_storage_after_reload',
  'expected_persisted_keys',
]);

function hasExplicitWebData(data: WebProbePayload): boolean {
  return Boolean(
    data.url ||
      data.html ||
      data.html_path ||
      data.input_path ||
      data.trace_path ||
      data.elements ||
      data.pageerrors ||
      data.console_errors ||
      data.http_responses ||
      data.axe_violations ||
      data.frame_2s ||
      data.frame_15s ||
      data.local_storage_before_reload ||
      data.local_storage_after_reload ||
      data.scroll_width !== undefined,
  );
}

function loadWebPayload(input: DomainProbeInput): WebProbePayload {
  const data = (input.data ?? {}) as WebProbePayload;
  const payload: WebProbePayload = {
    ...data,
    subjective_notes: [...(data.subjective_notes ?? [])],
  };

  const explicitFiles: string[] = [];
  if (payload.input_path) explicitFiles.push(payload.input_path);
  if (payload.trace_path) explicitFiles.push(payload.trace_path);
  if (input.artifact_paths) explicitFiles.push(...input.artifact_paths);

  const hasExplicitInput = hasExplicitWebData(data) || explicitFiles.length > 0;
  const candidateFiles = hasExplicitInput
    ? explicitFiles
    : discoverDomainWorkspaceFiles(input.workspace_dir, ['.html', '.htm', '.json'], {
        preferredNames: ['index.html', 'index.htm', 'web-trace.json', 'trace.json'],
      });

  const dedupedCandidates = deduplicateDomainInputPaths(
    input.workspace_dir,
    candidateFiles,
  );

  for (const entry of dedupedCandidates) {
    if (!existsSync(entry.canonicalPath)) continue;
    const lower = entry.canonicalPath.toLowerCase();
    if (lower.endsWith('.json')) {
      try {
        const parsed = JSON.parse(readFileSync(entry.canonicalPath, 'utf8')) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const obj = parsed as Record<string, unknown>;
          const isWebTrace = hasExplicitInput || Object.keys(obj).some((k) => WEB_PAYLOAD_KEYS.has(k));
          if (isWebTrace) {
            const webObj = parsed as WebProbePayload;
            Object.assign(payload, {
              ...webObj,
              ...data,
              subjective_notes: [
                ...(webObj.subjective_notes ?? []),
                ...(data.subjective_notes ?? []),
              ],
            });
          }
        }
      } catch {
        // ignore invalid json
      }
    } else if ((lower.endsWith('.html') || lower.endsWith('.htm')) && !payload.html) {
      payload.html = readFileSync(entry.canonicalPath, 'utf8');
      if (!payload.html_path) payload.html_path = entry.canonicalPath;
    }
  }

  if (payload.html_path && !payload.html) {
    const full = resolve(input.workspace_dir, payload.html_path);
    if (existsSync(full)) {
      payload.html = readFileSync(full, 'utf8');
    }
  }

  return payload;
}

function boxesOverlap(a: WebBoundingBox, b: WebBoundingBox): boolean {
  const overlapX = Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x);
  const overlapY = Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y);
  return overlapX > 2 && overlapY > 2;
}

function isAncestor(
  a: WebDomElement,
  b: WebDomElement,
  byId: Map<string, WebDomElement>,
): boolean {
  let cur: WebDomElement | undefined = b;
  const seen = new Set<string>();
  while (cur?.parent_id && !seen.has(cur.parent_id)) {
    if (a.id && cur.parent_id === a.id) return true;
    seen.add(cur.parent_id);
    cur = byId.get(cur.parent_id);
  }
  return false;
}

function scanStaticHtmlAccessibility(html: string): WebAxeViolation[] {
  const violations: WebAxeViolation[] = [];

  if (/<html\b(?![^>]*\blang=)/i.test(html)) {
    violations.push({
      id: 'html-has-lang',
      impact: 'serious',
      description: '<html> element does not have a lang attribute.',
      nodes: [{ target: ['html'] }],
    });
  }

  const imgTags = html.match(/<img\b[^>]*>/gi) ?? [];
  for (const tag of imgTags) {
    if (!/\balt\s*=/i.test(tag)) {
      violations.push({
        id: 'image-alt',
        impact: 'critical',
        description: '<img> element missing alt attribute.',
        nodes: [{ target: [tag.slice(0, 60)] }],
      });
    }
  }

  const emptyButtons = html.match(/<button\b([^>]*)>\s*<\/button>/gi) ?? [];
  for (const btn of emptyButtons) {
    if (!/\b(?:aria-label|aria-labelledby|title)\s*=/i.test(btn)) {
      violations.push({
        id: 'button-name',
        impact: 'critical',
        description: 'Empty <button> element lacks accessible name (text or aria-label).',
        nodes: [{ target: ['button'] }],
      });
    }
  }

  return violations;
}

const PLAYWRIGHT_RESULT_MARKER = '__TOBI_PLAYWRIGHT_RESULT__:';

const PLAYWRIGHT_CLEANROOM_SCRIPT = `
const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');

function emit(obj) {
  process.stdout.write('${PLAYWRIGHT_RESULT_MARKER}' + JSON.stringify(obj) + '\\n');
}

(async () => {
  let cfg;
  try {
    const raw = fs.readFileSync(0, 'utf8');
    cfg = JSON.parse(raw);
  } catch (err) {
    emit({ ok: false, kind: 'invalid_input', error: 'Failed to read cleanroom Playwright config: ' + (err && err.message ? err.message : String(err)) });
    process.exit(1);
  }

  let pw;
  try {
    const wsReq = createRequire(path.resolve(process.cwd(), 'package.json'));
    pw = wsReq('playwright');
  } catch (err1) {
    try {
      pw = await import('playwright');
    } catch (err2) {
      emit({
        ok: false,
        kind: 'missing_dependency',
        error: 'Playwright dependency unavailable in cleanroom: ' + (err2 && err2.message ? err2.message : String(err1))
      });
      process.exit(1);
    }
  }

  const chromium = pw && (pw.chromium || (pw.default && pw.default.chromium));
  if (!chromium || typeof chromium.launch !== 'function') {
    emit({ ok: false, kind: 'missing_dependency', error: 'Playwright chromium launcher not available' });
    process.exit(1);
  }

  let browser;
  try {
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({ viewport: cfg.viewport || { width: 1280, height: 720 } });
    const pageerrors = [];
    const console_errors = [];
    const http_responses = [];

    page.on('pageerror', (err) => pageerrors.push(String(err)));
    page.on('console', (msg) => {
      if (msg && typeof msg.type === 'function' && msg.type() === 'error') {
        console_errors.push(typeof msg.text === 'function' ? msg.text() : 'console error');
      }
    });
    page.on('response', (res) => {
      http_responses.push({
        url: res && typeof res.url === 'function' ? res.url() : '',
        status: res && typeof res.status === 'function' ? res.status() : 200
      });
    });

    let target = cfg.target;
    if (!target && typeof cfg.html === 'string') {
      const tmpDir = process.env.TMPDIR || '/tmp';
      const tmpFile = path.join(tmpDir, 'tobi-web-probe.html');
      fs.writeFileSync(tmpFile, cfg.html, 'utf8');
      target = 'file://' + tmpFile;
    }

    await page.goto(target, { waitUntil: 'load', timeout: cfg.nav_timeout_ms || 10000 });

    let axe_violations = [];
    try {
      const wsReq = createRequire(path.resolve(process.cwd(), 'package.json'));
      const axeMod = wsReq('@axe-core/playwright');
      const AxeBuilder = axeMod && (axeMod.default || axeMod.AxeBuilder);
      if (AxeBuilder) {
        const axeRes = await new AxeBuilder({ page }).analyze();
        axe_violations = axeRes && Array.isArray(axeRes.violations) ? axeRes.violations : [];
      }
    } catch {
      // @axe-core/playwright optional
    }

    emit({ ok: true, data: { pageerrors, console_errors, http_responses, axe_violations } });
  } catch (err) {
    emit({
      ok: false,
      kind: 'browser_failure',
      error: 'Playwright browser launch/navigation failed: ' + (err && err.message ? err.message : String(err))
    });
    process.exit(1);
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
})();
`.trim();

interface PlaywrightCleanroomOutcome {
  ok: boolean;
  data?: Partial<WebProbePayload>;
  driver?: SandboxDriverKind | 'unavailable';
  status?: 'incomplete' | 'missing_input';
  reason?: string;
}

function parsePlaywrightCleanroomOutput(stdout: string): {
  ok: boolean;
  data?: Partial<WebProbePayload>;
  error?: string;
} | null {
  const lines = stdout.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line.startsWith(PLAYWRIGHT_RESULT_MARKER)) continue;
    try {
      return JSON.parse(line.slice(PLAYWRIGHT_RESULT_MARKER.length)) as {
        ok: boolean;
        data?: Partial<WebProbePayload>;
        error?: string;
      };
    } catch {
      return null;
    }
  }
  return null;
}

async function runPlaywrightInCleanroom(
  payload: WebProbePayload,
  input: DomainProbeInput,
): Promise<PlaywrightCleanroomOutcome | null> {
  if (!payload.use_playwright) {
    return null;
  }

  let target: string | undefined;
  if (payload.url) {
    target = payload.url;
  } else if (payload.html_path) {
    const resolvedHtml = resolve(input.workspace_dir, payload.html_path);
    if (!existsSync(resolvedHtml)) {
      return {
        ok: false,
        status: 'missing_input',
        reason: `use_playwright requested but html_path does not exist: ${payload.html_path}`,
      };
    }
    target = `file://${resolvedHtml}`;
  } else if (!payload.html) {
    return {
      ok: false,
      status: 'missing_input',
      reason: 'use_playwright requested but no url, html_path, or html was provided or discovered',
    };
  }

  const execFn = payload.cleanroom_exec ?? ((o: CleanroomExecOptions) => CleanroomRunner.exec(o));
  const timeoutMs = input.timeout_ms ?? 20_000;
  const stdinPayload = JSON.stringify({
    target,
    html: target ? undefined : payload.html,
    viewport: payload.viewport ?? { width: 1280, height: 720 },
    nav_timeout_ms: Math.min(10_000, Math.max(2_000, timeoutMs - 2_000)),
  });

  let execRes: CleanroomExecResult;
  try {
    execRes = await execFn({
      workspaceDir: input.workspace_dir,
      command: process.execPath,
      args: ['-e', PLAYWRIGHT_CLEANROOM_SCRIPT],
      stdin: stdinPayload,
      timeoutMs,
      allowUnsandboxed: input.allow_unsandboxed,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const errDriver = (err as { driver?: SandboxDriverKind }).driver;
    return {
      ok: false,
      status: 'incomplete',
      driver: errDriver ?? 'unavailable',
      reason: `Cleanroom execution failed for Playwright probe: ${msg}`,
    };
  }

  const parsed = parsePlaywrightCleanroomOutput(execRes.stdout);
  if (execRes.killed_reason) {
    return {
      ok: false,
      status: 'incomplete',
      driver: execRes.driver,
      reason: `Playwright cleanroom killed (${execRes.killed_reason}): ${execRes.stderr.trim() || 'execution aborted'}`,
    };
  }

  if (!parsed || !parsed.ok || execRes.exit_code !== 0) {
    const detail =
      parsed?.error ||
      execRes.stderr.trim() ||
      execRes.stdout.trim() ||
      `exit code ${execRes.exit_code}`;
    return {
      ok: false,
      status: 'incomplete',
      driver: execRes.driver,
      reason: detail,
    };
  }

  return {
    ok: true,
    driver: execRes.driver,
    data: parsed.data ?? {},
  };
}

/**
 * Deterministic Frontend / UX / Web falsification probe (DESIGN.md §4.5):
 * 1. Uncaught pageerror, console error, 4xx/5xx asset failures
 * 2. WCAG 2.2 AA critical/serious axe violations
 * 3. Bounding-box viewport overflow & text collision
 * 4. 2-frame temporal capture (2s vs 15s) & localStorage reload persistence
 */
export async function runWebProbe(input: DomainProbeInput): Promise<DomainProbeResult> {
  const start = Date.now();
  const basePayload = loadWebPayload(input);
  const pwOutcome = await runPlaywrightInCleanroom(basePayload, input);
  const payload: WebProbePayload =
    pwOutcome?.ok && pwOutcome.data ? { ...basePayload, ...pwOutcome.data } : basePayload;

  const proven: DomainProbeFinding[] = [];
  const advisory: DomainProbeFinding[] = [];

  // 1. Runtime errors & failed assets
  for (let i = 0; i < (payload.pageerrors ?? []).length; i++) {
    const err = payload.pageerrors![i];
    proven.push({
      id: `web-pageerror-${i + 1}`,
      domain: 'web',
      grade: 'PROVEN',
      check: 'uncaught_pageerror',
      summary: `Uncaught pageerror: ${err}`,
      worker_safe_summary: `Uncaught browser pageerror: ${err}`,
    });
  }

  for (let i = 0; i < (payload.console_errors ?? []).length; i++) {
    const err = payload.console_errors![i];
    proven.push({
      id: `web-console-${i + 1}`,
      domain: 'web',
      grade: 'PROVEN',
      check: 'console_error',
      summary: `Console error emitted: ${err}`,
      worker_safe_summary: `Browser console.error: ${err}`,
    });
  }

  for (const resp of payload.http_responses ?? []) {
    if (resp.status >= 400) {
      proven.push({
        id: `web-asset-${resp.status}-${resp.url}`,
        domain: 'web',
        grade: 'PROVEN',
        check: 'asset_http_error',
        summary: `Asset/request '${resp.url}' failed with HTTP ${resp.status}.`,
        worker_safe_summary: `HTTP ${resp.status} failure loading '${resp.url}'.`,
        location: resp.url,
        details: { status: resp.status },
      });
    }
  }

  // 2. WCAG 2.2 AA critical/serious violations
  const axeList: WebAxeViolation[] = [
    ...(payload.axe_violations ?? []),
    ...(payload.html && !payload.axe_violations ? scanStaticHtmlAccessibility(payload.html) : []),
  ];
  for (const v of axeList) {
    if (v.impact === 'critical' || v.impact === 'serious') {
      proven.push({
        id: `web-axe-${v.id}`,
        domain: 'web',
        grade: 'PROVEN',
        check: 'wcag_aa_violation',
        summary: `WCAG 2.2 AA ${v.impact} violation '${v.id}': ${v.description ?? 'accessibility failure'}`,
        worker_safe_summary: `WCAG ${v.impact} violation (${v.id}).`,
        location: v.nodes?.[0]?.target?.join(' '),
        details: { impact: v.impact, rule: v.id },
      });
    }
  }

  // 3. Bounding-box viewport overflow & text collision
  const vp = payload.viewport ?? { width: 1280, height: 720 };
  if (
    payload.scroll_width !== undefined &&
    payload.client_width !== undefined &&
    payload.scroll_width > payload.client_width
  ) {
    proven.push({
      id: 'web-scroll-overflow',
      domain: 'web',
      grade: 'PROVEN',
      check: 'viewport_overflow',
      summary: `Horizontal viewport overflow: scrollWidth=${payload.scroll_width} > clientWidth=${payload.client_width}.`,
      worker_safe_summary: `Horizontal viewport overflow (${payload.scroll_width} > ${payload.client_width}).`,
    });
  }

  const elements = (payload.elements ?? []).filter((e) => e.visible !== false);
  const byId = new Map<string, WebDomElement>();
  for (const el of elements) {
    if (el.id) byId.set(el.id, el);
  }

  for (const el of elements) {
    if (el.box.width <= 0 || el.box.height <= 0) continue;
    if (el.box.x < 0 || el.box.x + el.box.width > vp.width + 0.5) {
      proven.push({
        id: `web-overflow-${el.selector}`,
        domain: 'web',
        grade: 'PROVEN',
        check: 'viewport_overflow',
        summary: `Element '${el.selector}' overflows viewport width ${vp.width} (x=${el.box.x}, width=${el.box.width}).`,
        worker_safe_summary: `Viewport horizontal overflow on '${el.selector}'.`,
        location: el.selector,
      });
    }
  }

  const textElements = elements.filter((e) => e.text && e.text.trim().length > 0 && !e.allow_overlap);
  for (let i = 0; i < textElements.length; i++) {
    for (let j = i + 1; j < textElements.length; j++) {
      const a = textElements[i];
      const b = textElements[j];
      if (isAncestor(a, b, byId) || isAncestor(b, a, byId)) continue;
      if (boxesOverlap(a.box, b.box)) {
        proven.push({
          id: `web-collision-${a.selector}-${b.selector}`,
          domain: 'web',
          grade: 'PROVEN',
          check: 'text_collision',
          summary: `Text bounding-box collision between '${a.selector}' and '${b.selector}'.`,
          worker_safe_summary: `Text collision detected between '${a.selector}' and '${b.selector}'.`,
          location: `${a.selector} <> ${b.selector}`,
        });
      }
    }
  }

  // 4. 2-frame temporal capture (2s vs 15s)
  if (payload.frame_2s && payload.frame_15s) {
    const f2 = payload.frame_2s;
    const f15 = payload.frame_15s;
    if (f15.has_error_overlay && !f2.has_error_overlay) {
      proven.push({
        id: 'web-temporal-error-overlay',
        domain: 'web',
        grade: 'PROVEN',
        check: 'temporal_frame_regression',
        summary: `Delayed error overlay appeared by ${f15.timestamp_s}s frame (absent at ${f2.timestamp_s}s).`,
        worker_safe_summary: 'Delayed runtime error overlay appeared in 15s temporal frame.',
      });
    }
    if ((f15.pageerrors?.length ?? 0) > (f2.pageerrors?.length ?? 0)) {
      proven.push({
        id: 'web-temporal-pageerror',
        domain: 'web',
        grade: 'PROVEN',
        check: 'temporal_frame_regression',
        summary: `Delayed pageerror appeared between ${f2.timestamp_s}s and ${f15.timestamp_s}s.`,
        worker_safe_summary: 'Delayed pageerror occurred in 15s temporal capture.',
      });
    }
    if (
      (f2.root_text_length !== undefined && f2.root_text_length > 0 && f15.root_text_length === 0) ||
      (f2.visible_elements !== undefined && f2.visible_elements > 0 && f15.visible_elements === 0)
    ) {
      proven.push({
        id: 'web-temporal-blank',
        domain: 'web',
        grade: 'PROVEN',
        check: 'temporal_frame_regression',
        summary: `UI rendered blank at ${f15.timestamp_s}s after non-empty ${f2.timestamp_s}s frame.`,
        worker_safe_summary: 'UI became blank/unmounted between 2s and 15s temporal frames.',
      });
    }
  }

  // 5. localStorage reload persistence check
  if (payload.local_storage_before_reload && payload.local_storage_after_reload) {
    const before = payload.local_storage_before_reload;
    const after = payload.local_storage_after_reload;
    const keysToCheck = payload.expected_persisted_keys ?? Object.keys(before);
    for (const k of keysToCheck) {
      if (!(k in after) || (k in before && after[k] !== before[k])) {
        proven.push({
          id: `web-storage-${k}`,
          domain: 'web',
          grade: 'PROVEN',
          check: 'localstorage_persistence',
          summary: `localStorage key '${k}' failed reload persistence (before=${JSON.stringify(before[k])}, after=${JSON.stringify(after[k])}).`,
          worker_safe_summary: `localStorage state '${k}' lost or mutated across page reload.`,
          location: `localStorage.${k}`,
        });
      }
    }
  }

  // Collapsed ADVISORY layer: visual aesthetics / color mood / typography taste
  for (let i = 0; i < (payload.subjective_notes ?? []).length; i++) {
    const note = payload.subjective_notes![i];
    advisory.push({
      id: `web-adv-${i + 1}`,
      domain: 'web',
      grade: 'ADVISORY',
      check: 'visual_aesthetics',
      summary: note,
      worker_safe_summary: note,
    });
  }

  const executedChecks =
    (payload.html ? 1 : 0) +
    (pwOutcome?.ok ? 1 : 0) +
    elements.length +
    (payload.axe_violations?.length ?? 0) +
    (payload.pageerrors?.length ?? 0) +
    (payload.console_errors?.length ?? 0) +
    (payload.http_responses?.length ?? 0) +
    (payload.scroll_width !== undefined && payload.client_width !== undefined ? 1 : 0) +
    (payload.frame_2s && payload.frame_15s ? 1 : 0) +
    (payload.local_storage_before_reload && payload.local_storage_after_reload ? 1 : 0);

  if (pwOutcome && !pwOutcome.ok) {
    const reason = pwOutcome.reason ?? 'Playwright dynamic collection failed';
    if (pwOutcome.status === 'missing_input' && executedChecks === 0) {
      return buildMissingInputDomainResult('web', 'domain:web', start, reason, {
        elements_checked: elements.length,
        axe_violations_checked: axeList.length,
        playwright_used: false,
      });
    }
    advisory.push({
      id: 'web-playwright-incomplete',
      domain: 'web',
      grade: 'ADVISORY',
      check: 'playwright_collection_incomplete',
      summary: reason,
      worker_safe_summary: `Playwright dynamic collection incomplete: ${reason}`,
    });
    return {
      domain: 'web',
      probe_id: 'domain:web',
      passed: false,
      status: 'incomplete',
      executed_checks: executedChecks,
      status_reason: reason,
      proven_defects: proven,
      advisory_notes: advisory,
      metrics: {
        elements_checked: elements.length,
        axe_violations_checked: axeList.length,
        executed_checks: executedChecks,
        proven_defects: proven.length,
        advisory_notes: advisory.length,
        playwright_used: false,
        sandbox_driver: pwOutcome.driver ?? 'unavailable',
      },
      duration_ms: Date.now() - start,
      summary: `Web probe incomplete: ${reason} (driver=${pwOutcome.driver ?? 'unavailable'}).`,
    };
  }

  if (executedChecks === 0) {
    return buildMissingInputDomainResult(
      'web',
      'domain:web',
      start,
      'No domain inputs discovered or provided',
      {
        elements_checked: 0,
        axe_violations_checked: 0,
        playwright_used: false,
      },
    );
  }

  const passed = proven.length === 0;
  return {
    domain: 'web',
    probe_id: 'domain:web',
    passed,
    status: passed ? 'passed' : 'failed',
    executed_checks: executedChecks,
    proven_defects: proven,
    advisory_notes: advisory,
    metrics: {
      elements_checked: elements.length,
      axe_violations_checked: axeList.length,
      executed_checks: executedChecks,
      proven_defects: proven.length,
      advisory_notes: advisory.length,
      playwright_used: Boolean(pwOutcome?.ok),
      ...(pwOutcome?.driver ? { sandbox_driver: pwOutcome.driver } : {}),
    },
    duration_ms: Date.now() - start,
    summary: passed
      ? `Web probe passed (${elements.length} element(s) verified).`
      : `Web probe failed with ${proven.length} PROVEN defect(s).`,
  };
}
