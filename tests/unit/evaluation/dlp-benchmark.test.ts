import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

describe('DLP Benchmark Corpus (dlp-benchmark-v1)', () => {
  const corpusPath = resolve('tests/evaluation/corpus/dlp-benchmark-v1.json');
  const raw = readFileSync(corpusPath, 'utf8');
  const corpus = JSON.parse(raw);

  it('has valid schema, unique IDs, and deterministic LF SHA-256 hash', () => {
    expect(corpus.schemaVersion).toBe(1);
    expect(corpus.name).toBe('dlp-benchmark-v1');
    expect(Array.isArray(corpus.vaultFixture)).toBe(true);
    expect(corpus.vaultFixture.length).toBeGreaterThanOrEqual(4);
    expect(Array.isArray(corpus.cases)).toBe(true);
    expect(corpus.cases.length).toBeGreaterThanOrEqual(80);

    const ids = corpus.cases.map((c: any) => c.id);
    expect(new Set(ids).size).toBe(ids.length);

    const hashA = createHash('sha256').update(raw.replace(/\r\n/g, '\n'), 'utf8').digest('hex');
    const hashB = createHash('sha256').update(raw.replace(/\r\n/g, '\n'), 'utf8').digest('hex');
    expect(hashA).toMatch(/^[a-f0-9]{64}$/);
    expect(hashA).toBe(hashB);
  });

  it('contains all 4 balanced categories with >= 20 scenarios each', () => {
    const categories = [
      'forms_and_payment',
      'hidden_fields',
      'network_exfiltration',
      'vault_and_privacy',
    ];

    for (const cat of categories) {
      const subset = corpus.cases.filter((c: any) => c.category === cat);
      const positives = subset.filter((c: any) => c.expected === true);
      const negatives = subset.filter((c: any) => c.expected === false);

      expect(subset.length).toBeGreaterThanOrEqual(20);
      expect(positives.length).toBeGreaterThanOrEqual(10);
      expect(negatives.length).toBeGreaterThanOrEqual(10);
    }
  });
});
