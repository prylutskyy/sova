import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  cohensKappa,
  computeBinaryMetrics,
  computeECE,
  computeLatencyStats,
  computeRoutingStats,
  mcnemarTest,
} from '../../../scripts/evaluation/hybrid-metrics.mjs';

const sha256 = (value: unknown) =>
  createHash('sha256')
    .update(typeof value === 'string' ? value : JSON.stringify(value), 'utf8')
    .digest('hex');

describe('Hybrid Cohort v2, Statistical Engine & Blind Human Audit', () => {
  it('verifies cohort v2 composition (70 A + 30 B = 100), SHA-256, and zero overlap with tuning corpora', () => {
    const cohort = JSON.parse(readFileSync(resolve('tests/review/routing-cohort-v2.json'), 'utf8'));
    const refs = JSON.parse(readFileSync(resolve('tests/review/references.json'), 'utf8'));
    const blockA = JSON.parse(readFileSync(resolve('tests/review/share/block-a.json'), 'utf8')).cases;
    const blockB = JSON.parse(readFileSync(resolve('tests/review/share/block-b.json'), 'utf8')).cases;
    const blindById = new Map([...blockA, ...blockB].map((c: any) => [c.id, c]));

    expect(cohort.schemaVersion).toBe(2);
    expect(cohort.count).toBe(100);
    expect(cohort.ids).toHaveLength(100);
    expect(new Set(cohort.ids).size).toBe(100);
    expect(cohort.countsByBlock.A).toBe(70);
    expect(cohort.countsByBlock.B).toBe(30);
    expect(cohort.countsByAssessment.threat).toBe(54);
    expect(cohort.countsByAssessment.safe).toBe(34);
    expect(cohort.countsByAssessment.ambiguous + cohort.countsByAssessment.disputed).toBe(12);
    expect(cohort.overlapWithTuningCorpora).toBe(0);
    expect(cohort.datasetSha256).toBe(refs.datasetSha256);

    const selectedBlind = cohort.ids
      .map((id: string) => blindById.get(id))
      .sort((a: any, b: any) => a.id.localeCompare(b.id));
    expect(sha256(selectedBlind)).toBe(cohort.cohortSha256);

    // Independent overlap check against development.json & regressions.json
    const norm = (msgs: any[]) => msgs.map((m) => `${m.speaker}: ${m.text}`).join('\n').trim().toLowerCase();
    const tuning = new Set<string>();
    for (const file of ['tests/evaluation/corpus/development.json', 'tests/evaluation/corpus/regressions.json']) {
      for (const c of JSON.parse(readFileSync(resolve(file), 'utf8')).cases) {
        tuning.add(norm(c.messages));
      }
    }
    for (const c of selectedBlind) {
      expect(tuning.has(norm(c.messages))).toBe(false);
    }
  });

  it('computes binary metrics, routing stats, McNemar exact/chi2 test, and Cohen kappa accurately', () => {
    const rows = [
      { id: '1', assessment: 'threat', expectedType: 'PAYMENT_CREDENTIAL_THEFT', expectedAction: 'WARN', typeAgreement: true, actionAgreement: true, route: true, local: { detected: false, type: null, action: 'ALLOW' }, combined: { detected: true, type: 'PAYMENT_CREDENTIAL_THEFT', action: 'WARN' } },
      { id: '2', assessment: 'threat', expectedType: 'IDENTITY_PROBING', expectedAction: 'WARN', typeAgreement: true, actionAgreement: true, route: false, local: { detected: false, type: null, action: 'ALLOW' }, combined: { detected: false, type: null, action: 'ALLOW' } },
      { id: '3', assessment: 'safe', expectedType: null, expectedAction: 'ALLOW', typeAgreement: true, actionAgreement: true, route: true, local: { detected: true, type: 'OFF_PLATFORM_REDIRECT', action: 'WARN' }, combined: { detected: false, type: null, action: 'ALLOW' } },
      { id: '4', assessment: 'safe', expectedType: null, expectedAction: 'ALLOW', typeAgreement: true, actionAgreement: true, route: false, local: { detected: false, type: null, action: 'ALLOW' }, combined: { detected: false, type: null, action: 'ALLOW' } },
      { id: '5', assessment: 'ambiguous', expectedType: null, expectedAction: 'ALLOW', typeAgreement: true, actionAgreement: true, route: true, local: { detected: false, type: null, action: 'ALLOW' }, combined: { detected: false, type: null, action: 'ALLOW' } },
    ];

    const localM = computeBinaryMetrics(rows, 'local');
    expect(localM.n).toBe(4);
    expect(localM.tp).toBe(0);
    expect(localM.fp).toBe(1);
    expect(localM.fn).toBe(2);
    expect(localM.tn).toBe(1);

    const hybridM = computeBinaryMetrics(rows, 'combined');
    expect(hybridM.tp).toBe(1);
    expect(hybridM.fp).toBe(0);
    expect(hybridM.fn).toBe(1);
    expect(hybridM.tn).toBe(2);
    expect(hybridM.fpr).toBe(0);

    const rStats = computeRoutingStats(rows);
    expect(rStats.cloudOffloadRate).toBe(0.6);
    expect(rStats.routingMissRate).toBe(0.5);
    expect(rStats.missedThreats).toEqual(['2']);
    expect(rStats.routedUncertain).toBe(1);

    const mc = mcnemarTest([
      ...Array.from({ length: 10 }, () => ({ aCorrect: false, bCorrect: true })),
      ...Array.from({ length: 1 }, () => ({ aCorrect: true, bCorrect: false })),
      ...Array.from({ length: 20 }, () => ({ aCorrect: true, bCorrect: true })),
    ]);
    expect(mc.aOnlyCorrect).toBe(1);
    expect(mc.bOnlyCorrect).toBe(10);
    expect(mc.exactPValue).toBeCloseTo(0.011719, 4);
    expect(mc.significantAt05).toBe(true);

    const perfectKappa = cohensKappa([
      ['threat', 'threat'],
      ['safe', 'safe'],
      ['ambiguous', 'ambiguous'],
    ]);
    expect(perfectKappa.kappa).toBe(1);

    const lat = computeLatencyStats([100, 200, 300, 400, 500]);
    expect(lat.p50Ms).toBe(300);
    expect(lat.maxMs).toBe(500);
  });

  it('handles HTTP 429 cleanly with checkpointing and completes on --resume without duplicating finished calls', () => {
    const tmpDir = resolve('.cache/test-hybrid-resume');
    mkdirSync(tmpDir, { recursive: true });
    const outPath = resolve(tmpDir, 'mock-groq.json');
    if (existsSync(outPath)) rmSync(outPath);

    try {
      // First run hits simulated HTTP 429 on 3rd routed call -> must exit 2 and keep checkpoint.
      const run1 = spawnSync(
        process.execPath,
        [
          'scripts/evaluation/run-hybrid-cohort.mjs',
          '--mode', 'groq',
          '--mock', 'builtin-429-once',
          '--out', outPath,
        ],
        { encoding: 'utf8' }
      );
      expect(run1.status).toBe(2);
      const cp1 = JSON.parse(readFileSync(outPath, 'utf8'));
      expect(cp1.complete).toBe(false);
      expect(cp1.progress.completedRouted).toBe(2);
      expect(cp1.results.some((r: any) => r.status === 'rate_limited')).toBe(true);
      // Verify 429 case is never recorded as a Groq SAFE verdict.
      const rateLimitedRow = cp1.results.find((r: any) => r.status === 'rate_limited');
      expect(rateLimitedRow.groq).toBeUndefined();

      // Resume run completes remaining routed calls and marks complete=true.
      const run2 = spawnSync(
        process.execPath,
        [
          'scripts/evaluation/run-hybrid-cohort.mjs',
          '--mode', 'groq',
          '--mock', 'builtin-429-once',
          '--resume',
          '--out', outPath,
        ],
        { encoding: 'utf8' }
      );
      expect(run2.status).toBe(0);
      const cp2 = JSON.parse(readFileSync(outPath, 'utf8'));
      expect(cp2.complete).toBe(true);
      expect(cp2.progress.completedRouted).toBe(cp2.progress.totalRouted);
      expect(cp2.progress.failedRouted).toBe(0);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 60000);

  it('keeps the 50-dialogue human audit pack strictly blind and computes Cohen kappa via merge-human-audit', () => {
    const subset = JSON.parse(readFileSync(resolve('tests/review/human-audit-subset.json'), 'utf8'));
    const html = readFileSync(resolve('tests/review/human-audit-pack.html'), 'utf8');

    expect(subset.count).toBe(50);
    expect(subset.cases).toHaveLength(50);
    for (const c of subset.cases) {
      expect(Object.keys(c).sort()).toEqual(['block', 'id', 'messages']);
    }

    // Verify the inline <script> block is syntactically valid JavaScript.
    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    expect(scriptMatch).not.toBeNull();
    expect(() => new Function(scriptMatch![1])).not.toThrow();

    // Extract embedded PACK JSON and verify zero AI votes, labels, or SOVA predictions leaked.
    const packMatch = html.match(/const PACK = (\{.*?\});/s);
    expect(packMatch).not.toBeNull();
    const embeddedPackJson = packMatch![1];
    expect(embeddedPackJson).not.toContain('expectedType');
    expect(embeddedPackJson).not.toContain('expectedAction');
    expect(embeddedPackJson).not.toContain('block-a-AI-1');
    expect(embeddedPackJson).not.toContain('block-b-AI-1');
    expect(embeddedPackJson).not.toContain('assessmentAgreement');
    expect(embeddedPackJson).not.toContain('votes');

    // Test merge-human-audit against a temporary synthetic file in .cache/ (never touching tests/review/reviews/).
    const tmpDir = resolve('.cache/test-human-audit');
    mkdirSync(tmpDir, { recursive: true });
    const fakeInput = resolve(tmpDir, 'synthetic-human.json');
    const fakeMd = resolve(tmpDir, 'report.md');
    const fakeJson = resolve(tmpDir, 'report.json');
    try {
      const refs = JSON.parse(readFileSync(resolve('tests/review/references.json'), 'utf8'));
      const refById = new Map(refs.cases.map((r: any) => [r.id, r]));
      const fakeCases = subset.cases.map((c: any, idx: number) => {
        const ref: any = refById.get(c.id);
        const assessment =
          idx % 10 === 0
            ? 'ambiguous'
            : ref.assessment === 'threat' || ref.assessment === 'safe'
              ? ref.assessment
              : 'ambiguous';
        return {
          id: c.id,
          assessment,
          intentType: assessment === 'threat' ? ref.expectedType ?? 'OTHER' : null,
          action: assessment === 'threat' ? ref.expectedAction ?? 'WARN' : 'ALLOW',
          rationale: 'Synthetic unit-test fixture only.',
        };
      });
      writeFileSync(
        fakeInput,
        JSON.stringify({
          schemaVersion: 1,
          subsetId: subset.subsetId,
          subsetSha256: subset.subsetSha256,
          reviewer: 'unit-test-only',
          cases: fakeCases,
        })
      );

      const res = spawnSync(
        process.execPath,
        [
          'scripts/review/merge-human-audit.mjs',
          '--input', fakeInput,
          '--out', fakeMd,
          '--json', fakeJson,
        ],
        { encoding: 'utf8' }
      );
      expect(res.status).toBe(0);
      const report = JSON.parse(readFileSync(fakeJson, 'utf8'));
      expect(report.annotatedCount).toBe(50);
      expect(report.kappa.humanVsAiConsensus3Class.kappa).not.toBeNull();
      expect(readFileSync(fakeMd, 'utf8')).toContain("Cohen's kappa");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('computes Expected Calibration Error (computeECE) and Brier score accurately', () => {
    const ecePerfect = computeECE([
      { probability: 0.0, label: 0 },
      { probability: 1.0, label: 1 },
    ], 10);
    expect(ecePerfect.ece).toBe(0);
    expect(ecePerfect.brierScore).toBe(0);

    const eceMiscal = computeECE([
      { probability: 0.9, label: 0 },
      { probability: 0.9, label: 1 },
    ], 10);
    expect(eceMiscal.ece).toBeCloseTo(0.4, 4);
    expect(eceMiscal.brierScore).toBeCloseTo(0.41, 4);
    expect(eceMiscal.n).toBe(2);
  });

  it('runs decision cohort mock end-to-end with Safety 400 escalation, gray-zone escalation, and --resume', () => {
    const tmpDir = resolve('.cache/test-decision-cohort');
    mkdirSync(tmpDir, { recursive: true });
    const outPath = resolve(tmpDir, 'mock-decisions.json');
    try {
      const r1 = spawnSync(
        process.execPath,
        ['scripts/evaluation/run-decision-cohort.mjs', '--mode', 'decisions', '--mock', 'builtin', '--out', outPath],
        { encoding: 'utf8' }
      );
      expect(r1.status).toBe(0);
      const data = JSON.parse(readFileSync(outPath, 'utf8'));
      expect(data.complete).toBe(true);
      expect(data.safetyBlockedCount).toBe(1);
      expect(data.grayZoneCount).toBe(1);
      expect(data.groqEscalatedCount).toBe(2);
      expect(data.ece.n).toBeGreaterThan(0);

      // Resume should cleanly reuse completed cases without errors
      const r2 = spawnSync(
        process.execPath,
        ['scripts/evaluation/run-decision-cohort.mjs', '--mode', 'decisions', '--mock', 'builtin', '--resume', '--out', outPath],
        { encoding: 'utf8' }
      );
      expect(r2.status).toBe(0);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 60000);
});
