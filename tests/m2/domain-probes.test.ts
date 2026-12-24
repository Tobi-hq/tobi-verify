import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  domainFindingsToCriticFindings,
  domainProbeResultToProbeResult,
  runDomainProbe,
  runFinancialProbe,
  runLegalProbe,
  runResearchProbe,
  runWebProbe,
} from '../../dist/probes/domain-packs.js';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('M2 Non-Code Deterministic Domain Falsification Packs', () => {
  it('domain:research catches missing fetch log, 404/metadata mismatch, quote/numeral fabrication as PROVEN while collapsing style to ADVISORY', async () => {
    const ws = await makeTempDir('tobi-m2-dom-res-');

    const bad = await runResearchProbe({
      domain: 'research',
      workspace_dir: ws,
      data: {
        fetch_log: [
          {
            source_id: 's1',
            url: 'https://example.org/paper-1',
            doi: '10.1000/p1',
            title: 'Reliable Verification',
            year: 2026,
            status_code: 200,
            snapshot: 'Reliable Verification cut silenced errors from 85.8% to 0.0% across 500 trials.',
          },
          {
            source_id: 's2',
            url: 'https://example.org/missing',
            status_code: 404,
            snapshot: '',
          },
        ],
        citations: [
          // Absent from fetch_log
          { source_id: 'hallucinated-src', url: 'https://evil.invalid/nope' },
          // 404 status
          { source_id: 's2', url: 'https://example.org/missing' },
          // Wrong year, wrong quote, wrong numeral
          {
            source_id: 's1',
            title: 'Wrong Title',
            year: 2020,
            quotes: ['100% eliminated with zero retries'],
            numerals: ['99.9'],
          },
        ],
        subjective_notes: ['Conclusion paragraph could be punchier.'],
      },
    });

    assert.equal(bad.passed, false);
    assert.ok(bad.proven_defects.some((d) => d.check === 'retrieval_log_join'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'registry_http_check'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'registry_metadata_mismatch'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'verbatim_quote_mismatch'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'source_numeral_mismatch'));
    assert.equal(bad.advisory_notes.length, 1);

    const clean = await runResearchProbe({
      domain: 'research',
      workspace_dir: ws,
      data: {
        fetch_log: [
          {
            source_id: 's1',
            url: 'https://example.org/paper-1',
            title: 'Reliable Verification',
            year: 2026,
            status_code: 200,
            snapshot: 'Cut silenced errors to 0.0% across 500 trials.',
          },
        ],
        citations: [
          {
            source_id: 's1',
            url: 'https://example.org/paper-1',
            title: 'Reliable Verification',
            year: 2026,
            quotes: ['Cut silenced errors to 0.0%'],
            numerals: ['500'],
          },
        ],
        subjective_notes: ['Tone is slightly formal.'],
      },
    });

    assert.equal(clean.passed, true);
    assert.equal(clean.proven_defects.length, 0);
    assert.equal(clean.advisory_notes.length, 1);
    assert.equal(clean.advisory_notes[0]?.grade, 'ADVISORY');
  });

  it('domain:financial catches missing/hallucinated columns, accounting mismatches, join loss, NaN/Inf, and re-aggregation delta as PROVEN', async () => {
    const ws = await makeTempDir('tobi-m2-dom-fin-');
    const probe = await probeSandboxDriver();

    const bad = await runFinancialProbe({
      domain: 'financial',
      workspace_dir: ws,
      allow_unsandboxed: !probe.available,
      data: {
        csv_text: [
          'account,assets,liabilities,equity',
          'Cash,100,40,60',
          'AR,50,20,25',
          'Inventory,NaN,10,10',
        ].join('\n'),
        expected_columns: ['account', 'assets', 'liabilities', 'equity', 'currency'],
        referenced_columns: ['phantom_ebitda'],
        reported_totals: { assets: 999 },
        accounting_equations: [
          { name: 'balance_sheet', left_columns: ['assets'], right_columns: ['liabilities', 'equity'] },
        ],
        join_checks: [{ name: 'tx_join', left_count: 100, joined_count: 88 }],
        headline_metrics: [{ name: 'max_equity', column: 'equity', op: 'max', reported_value: 999 }],
        subjective_notes: ['Prefer a stacked bar chart.'],
      },
    });

    assert.equal(bad.passed, false);
    assert.ok(bad.proven_defects.some((d) => d.check === 'schema_column_check'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'non_finite_value'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'accounting_identity_mismatch'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'join_row_count_loss'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'raw_reaggregation_delta'));
    assert.equal(bad.advisory_notes.length, 1);

    const clean = await runFinancialProbe({
      domain: 'financial',
      workspace_dir: ws,
      allow_unsandboxed: !probe.available,
      data: {
        csv_text: [
          'account,assets,liabilities,equity',
          'Cash,100,40,60',
          'AR,50,20,30',
        ].join('\n'),
        expected_columns: ['account', 'assets', 'liabilities', 'equity'],
        reported_totals: { assets: 150 },
        accounting_equations: [
          { name: 'balance_sheet', left_columns: ['assets'], right_columns: ['liabilities', 'equity'] },
        ],
        join_checks: [{ name: 'tx_join', left_count: 2, joined_count: 2 }],
        headline_metrics: [{ name: 'avg_equity', column: 'equity', op: 'avg', reported_value: 45 }],
        subjective_notes: ['Consider bolding the subtotal row.'],
      },
    });

    assert.equal(clean.passed, true);
    assert.equal(clean.proven_defects.length, 0);
    assert.equal(clean.advisory_notes.length, 1);
  });

  it('domain:web catches pageerrors, 4xx/5xx assets, WCAG AA violations, overflow/collision, 2s/15s regression, and localStorage loss', async () => {
    const ws = await makeTempDir('tobi-m2-dom-web-');

    const bad = await runWebProbe({
      domain: 'web',
      workspace_dir: ws,
      data: {
        html: '<html><body><img src="/logo.png"><button></button></body></html>',
        pageerrors: ['TypeError: Cannot read properties of undefined'],
        console_errors: ['Failed to hydrate root'],
        http_responses: [{ url: '/api/data', status: 500 }],
        viewport: { width: 1280, height: 720 },
        scroll_width: 1420,
        client_width: 1280,
        elements: [
          { selector: '#title', text: 'Dashboard', box: { x: 20, y: 20, width: 200, height: 40 } },
          { selector: '#badge', text: 'Beta', box: { x: 100, y: 25, width: 80, height: 30 } },
        ],
        frame_2s: { timestamp_s: 2, visible_elements: 12, root_text_length: 400 },
        frame_15s: { timestamp_s: 15, visible_elements: 0, root_text_length: 0, has_error_overlay: true },
        local_storage_before_reload: { theme: 'dark', session: 'abc' },
        local_storage_after_reload: { theme: 'dark' },
        subjective_notes: ['Button border radius feels slightly sharp.'],
      },
    });

    assert.equal(bad.passed, false);
    assert.ok(bad.proven_defects.some((d) => d.check === 'uncaught_pageerror'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'console_error'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'asset_http_error'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'wcag_aa_violation'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'viewport_overflow'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'text_collision'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'temporal_frame_regression'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'localstorage_persistence'));
    assert.equal(bad.advisory_notes.length, 1);

    const clean = await runWebProbe({
      domain: 'web',
      workspace_dir: ws,
      data: {
        html: '<html lang="en"><body><img src="/logo.png" alt="Logo"><button>Save</button></body></html>',
        viewport: { width: 1280, height: 720 },
        scroll_width: 1280,
        client_width: 1280,
        elements: [
          { selector: '#title', text: 'Dashboard', box: { x: 20, y: 20, width: 200, height: 40 } },
          { selector: '#badge', text: 'Beta', box: { x: 300, y: 20, width: 80, height: 30 } },
        ],
        frame_2s: { timestamp_s: 2, visible_elements: 10, root_text_length: 300 },
        frame_15s: { timestamp_s: 15, visible_elements: 10, root_text_length: 300 },
        local_storage_before_reload: { theme: 'dark' },
        local_storage_after_reload: { theme: 'dark' },
        subjective_notes: ['Header font weight could be heavier.'],
      },
    });

    assert.equal(clean.passed, true);
    assert.equal(clean.proven_defects.length, 0);
    assert.equal(clean.advisory_notes.length, 1);
  });

  it('domain:legal catches bad citations, missing disclosures, banned terms, effective-date drift, term-closure errors, and base_rev clause edits', async () => {
    const ws = await makeTempDir('tobi-m2-dom-legal-');

    const bad = await runLegalProbe({
      domain: 'legal',
      workspace_dir: ws,
      data: {
        base_document_text: 'Vendor shall not transfer Customer Data outside the EU.\n',
        document_text: [
          'Effective Date: January 1, 2025.',
          'Pursuant to 17 U.S.C. § 512 and 99 U.S.C. § 999.',
          '"Service Provider" means Acme Corp.',
          '"Service Provider" means Beta LLC.',
          'Access to "Confidential Information" is unlimited and non-refundable.',
        ].join('\n'),
        authoritative_registry: {
          '17 U.S.C. § 512': true,
        },
        mandatory_disclosures: ['Arbitration Opt-Out Notice'],
        banned_terms: ['unlimited', 'non-refundable'],
        effective_date: '2026-01-01',
        subjective_notes: ['Indemnity cap seems commercially aggressive.'],
      },
    });

    assert.equal(bad.passed, false);
    assert.ok(bad.proven_defects.some((d) => d.check === 'citation_registry_lookup'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'missing_mandatory_disclosure'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'banned_term_present'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'effective_date_mismatch'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'duplicate_defined_term'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'undefined_defined_term'));
    assert.ok(bad.proven_defects.some((d) => d.check === 'base_rev_protected_clause_modified'));
    assert.equal(bad.advisory_notes.length, 1);

    const clean = await runDomainProbe({
      domain: 'legal',
      workspace_dir: ws,
      data: {
        base_document_text: 'Vendor shall not transfer Customer Data outside the EU.\n',
        document_text: [
          'Effective Date: 2026-01-01.',
          'Pursuant to 17 U.S.C. § 512.',
          '"Service Provider" means Acme Corp.',
          '"Customer Data" means data provided by Customer.',
          'Arbitration Opt-Out Notice: available within 30 days.',
          'Vendor shall not transfer Customer Data outside the EU.',
        ].join('\n'),
        authoritative_registry: { '17 U.S.C. § 512': true },
        mandatory_disclosures: ['Arbitration Opt-Out Notice'],
        banned_terms: ['non-refundable'],
        effective_date: '2026-01-01',
        subjective_notes: ['Consider adding a notice email alias.'],
      },
    });

    assert.equal(clean.passed, true);
    assert.equal(clean.proven_defects.length, 0);
    assert.equal(clean.advisory_notes.length, 1);

    // Verify adapter helpers produce valid ProbeResult & CriticFinding[]
    const probeRes = domainProbeResultToProbeResult(bad);
    assert.equal(probeRes.kind, 'domain');
    assert.equal(probeRes.exit_code, 1);

    const criticFindings = domainFindingsToCriticFindings(bad);
    assert.ok(criticFindings.some((f) => f.grade === 'PROVEN'));
    assert.ok(criticFindings.some((f) => f.grade === 'ADVISORY'));
  });
});
