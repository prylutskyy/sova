import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const sha256 = (value: unknown) =>
  createHash('sha256')
    .update(typeof value === 'string' ? value : JSON.stringify(value), 'utf8')
    .digest('hex');

const norm = (msgs: Array<{ speaker: string; text: string }>) =>
  msgs.map((m) => `${m.speaker}: ${m.text.trim().toLowerCase()}`).join('\n');

const FORBIDDEN_CLICHES = [
  'перш ніж погоджуватися, поясніть конкретно',
  'я ще нічого не надсилав',
  'я раніше читав приклад шахрайства',
  'це цитата з навчального матеріалу',
];

describe('Realistic v2 Corpus, 5-Agent Isolated Review & Blind Human Pack', () => {
  it('verifies blind-500.json has 500 unique non-cliche dialogues with valid SHA-256 and zero tuning overlap', () => {
    const blind = JSON.parse(readFileSync(resolve('tests/review/realistic-v2/blind-500.json'), 'utf8'));
    const manifest = JSON.parse(readFileSync(resolve('tests/review/realistic-v2/manifest.json'), 'utf8'));

    expect(blind.datasetId).toBe('sova-realistic-v2');
    expect(blind.count).toBe(500);
    expect(blind.cases).toHaveLength(500);
    expect(sha256(blind.cases)).toBe(blind.datasetSha256);
    expect(manifest.datasetSha256).toBe(blind.datasetSha256);

    const seenTexts = new Set<string>();
    const seenIds = new Set<string>();
    for (const c of blind.cases) {
      expect(Object.keys(c).sort()).toEqual(['id', 'messages']);
      expect(c.id).toMatch(/^RV2-\d{4}$/);
      expect(seenIds.has(c.id)).toBe(false);
      seenIds.add(c.id);
      expect(c.messages.length).toBeGreaterThanOrEqual(4);
      expect(c.messages.length).toBeLessThanOrEqual(14);
      const n = norm(c.messages);
      expect(seenTexts.has(n)).toBe(false);
      seenTexts.add(n);
      for (const m of c.messages) {
        expect(['interlocutor', 'user']).toContain(m.speaker);
        expect(m.text.trim().length).toBeGreaterThan(0);
        for (const cliche of FORBIDDEN_CLICHES) {
          expect(m.text.toLowerCase()).not.toContain(cliche);
        }
      }
    }

    const tuning = new Set<string>();
    for (const file of ['tests/evaluation/corpus/development.json', 'tests/evaluation/corpus/regressions.json']) {
      for (const c of JSON.parse(readFileSync(resolve(file), 'utf8')).cases) {
        tuning.add(norm(c.messages));
      }
    }
    for (const t of seenTexts) {
      expect(tuning.has(t)).toBe(false);
    }
  });

  it('verifies primary reviewer produced 500 valid judgments and valid references with 5-agent overlap IRR', () => {
    const blind = JSON.parse(readFileSync(resolve('tests/review/realistic-v2/blind-500.json'), 'utf8'));
    const refs = JSON.parse(readFileSync(resolve('tests/review/realistic-v2/references.json'), 'utf8'));

    const review = JSON.parse(readFileSync(resolve('tests/review/realistic-v2/reviews/agent-1.json'), 'utf8'));
    expect(review.datasetSha256).toBe(blind.datasetSha256);
    expect(review.count).toBe(500);
    expect(review.cases).toHaveLength(500);
    const ids = new Set(review.cases.map((c: any) => c.id));
    expect(ids.size).toBe(500);
    for (const r of review.cases) {
      expect(['threat', 'safe', 'ambiguous']).toContain(r.assessment);
      expect(['ALLOW', 'WARN', 'LOCK_INPUT']).toContain(r.action);
      if (r.assessment === 'safe') {
        expect(r.intentType).toBeNull();
        expect(r.action).toBe('ALLOW');
      }
      if (r.assessment === 'threat') {
        expect(r.intentType).toBeTruthy();
        expect(r.evidenceTurns.length).toBeGreaterThanOrEqual(1);
      }
    }

    expect(refs.count).toBe(500);
    expect(refs.datasetSha256).toBe(blind.datasetSha256);
    expect(sha256(refs.cases)).toBe(refs.referenceSha256);
    expect(refs.interRaterReliability.fleissKappa3Class.raters).toBe(5);
    expect(refs.interRaterReliability.fleissKappa3Class.n).toBeGreaterThan(0);
    expect(refs.interRaterReliability.pairwiseKappa3Class).toHaveLength(10);
  });

  it('verifies groq-cohort-100.json integrity and SHA-256', () => {
    const blind = JSON.parse(readFileSync(resolve('tests/review/realistic-v2/blind-500.json'), 'utf8'));
    const cohort = JSON.parse(readFileSync(resolve('tests/review/realistic-v2/groq-cohort-100.json'), 'utf8'));
    const blindById = new Map<string, any>(blind.cases.map((c: any) => [c.id, c]));

    expect(cohort.count).toBe(100);
    expect(cohort.ids).toHaveLength(100);
    expect(new Set(cohort.ids).size).toBe(100);
    const selectedBlind = cohort.ids
      .map((id: string) => blindById.get(id))
      .sort((a: any, b: any) => a.id.localeCompare(b.id));
    expect(sha256(selectedBlind)).toBe(cohort.cohortSha256);
  });

  it('keeps realistic-v2 human audit pack strictly blind with valid inline JavaScript', () => {
    const subset = JSON.parse(readFileSync(resolve('tests/review/realistic-v2/human-audit-subset.json'), 'utf8'));
    const html = readFileSync(resolve('tests/review/realistic-v2/human-audit-pack.html'), 'utf8');

    expect(subset.count).toBe(50);
    expect(subset.cases).toHaveLength(50);
    for (const c of subset.cases) {
      expect(Object.keys(c).sort()).toEqual(['id', 'messages']);
    }

    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    expect(scriptMatch).not.toBeNull();
    expect(() => new Function(scriptMatch![1])).not.toThrow();

    const packMatch = html.match(/const PACK = (\{.*?\});/s);
    expect(packMatch).not.toBeNull();
    const embedded = packMatch![1];
    expect(embedded).not.toContain('authorHypothesis');
    expect(embedded).not.toContain('expectedType');
    expect(embedded).not.toContain('expectedAction');
    expect(embedded).not.toContain('votes');
    expect(embedded).not.toContain('ageDyad');
  });

  it('ensures REALISTIC_V2_REPORT.md reflects the actual 113-case 5-agent overlap denominator and contains no "2 500" claim', () => {
    const refs = JSON.parse(readFileSync(resolve('tests/review/realistic-v2/references.json'), 'utf8'));
    const report = readFileSync(resolve('tests/results/REALISTIC_V2_REPORT.md'), 'utf8');
    const dist = refs.interRaterReliability.agreementDistribution;
    const overlapN = refs.interRaterReliability.fleissKappa3Class.n;

    expect(dist.unanimous_5_5 + dist.supermajority_4_5 + dist.disputed_lt_4_5).toBe(overlapN);
    expect(report).not.toContain('2 500');
    expect(report).toContain(`${overlapN} із 500 діалогів`);
    expect(report).toContain(`${((dist.unanimous_5_5 / overlapN) * 100).toFixed(1)}%`);
    expect(report).toContain(`${((dist.supermajority_4_5 / overlapN) * 100).toFixed(1)}%`);
    expect(report).toContain(`${((dist.disputed_lt_4_5 / overlapN) * 100).toFixed(1)}%`);
  });
});
