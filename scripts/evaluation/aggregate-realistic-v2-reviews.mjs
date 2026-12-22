import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { cohensKappa } from './hybrid-metrics.mjs';

const sha256 = (value) =>
  createHash('sha256')
    .update(typeof value === 'string' ? value : JSON.stringify(value), 'utf8')
    .digest('hex');

const writeJson = (relPath, data) => {
  const full = resolve(relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
};

const readJson = (relPath) => JSON.parse(readFileSync(resolve(relPath), 'utf8'));

function fleissKappa(ratingsMatrix, categories) {
  const N = ratingsMatrix.length;
  if (N === 0) return { n: 0, raters: 0, observedAgreement: null, expectedAgreement: null, kappa: null, interpretation: 'undefined' };
  const k = categories.length;
  const catIndex = new Map(categories.map((c, i) => [c, i]));
  const counts = Array.from({ length: N }, () => new Array(k).fill(0));
  const totals = new Array(k).fill(0);
  const nRaters = ratingsMatrix[0].length;

  for (let i = 0; i < N; i++) {
    for (const label of ratingsMatrix[i]) {
      const j = catIndex.get(label);
      if (j === undefined) throw new Error(`Unknown category: ${label}`);
      counts[i][j]++;
      totals[j]++;
    }
  }

  let sumPi = 0;
  for (let i = 0; i < N; i++) {
    let sq = 0;
    for (let j = 0; j < k; j++) sq += counts[i][j] * counts[i][j];
    sumPi += (sq - nRaters) / (nRaters * (nRaters - 1));
  }
  const pBar = sumPi / N;

  let pBarE = 0;
  for (let j = 0; j < k; j++) {
    const pj = totals[j] / (N * nRaters);
    pBarE += pj * pj;
  }

  const kappa = Math.abs(1 - pBarE) < 1e-12 ? (Math.abs(1 - pBar) < 1e-12 ? 1 : 0) : (pBar - pBarE) / (1 - pBarE);
  const round4 = (v) => Math.round(v * 10000) / 10000;
  const interpret = (v) =>
    v < 0 ? 'poor (<0)'
      : v <= 0.2 ? 'slight (0.00–0.20)'
        : v <= 0.4 ? 'fair (0.21–0.40)'
          : v <= 0.6 ? 'moderate (0.41–0.60)'
            : v <= 0.8 ? 'substantial (0.61–0.80)'
              : 'almost perfect (0.81–1.00)';

  return {
    n: N,
    raters: nRaters,
    observedAgreement: round4(pBar),
    expectedAgreement: round4(pBarE),
    kappa: round4(kappa),
    interpretation: interpret(round4(kappa)),
  };
}

const blind = readJson('tests/review/realistic-v2/blind-500.json');
const metaFile = readJson('tests/review/realistic-v2/author-only/generator-metadata.json');
const metaById = new Map(metaFile.cases.map((c) => [c.id, c]));
const blindById = new Map(blind.cases.map((c) => [c.id, c]));

const AGENT_NAMES = [
  'agent-1-primary-reviewer',
  'agent-2-social-engineering-auditor',
  'agent-3-ua-fraud-investigator',
  'agent-4-context-and-fp-skeptic',
  'agent-5-sova-policy-arbiter',
];

const reviewsByAgent = [];
for (let a = 1; a <= 5; a++) {
  const jsonlPath = resolve(`tests/review/realistic-v2/reviews/agent-${a}.jsonl`);
  const byId = new Map();
  if (existsSync(jsonlPath)) {
    const lines = readFileSync(jsonlPath, 'utf8').split(/\r?\n/).filter((l) => l.trim());
    for (const line of lines) {
      const obj = JSON.parse(line);
      if (blindById.has(obj.id)) byId.set(obj.id, obj);
    }
  }
  reviewsByAgent.push(byId);
}

if (reviewsByAgent[0].size !== blind.count) {
  throw new Error(`Primary reviewer (agent-1) must have ${blind.count} unique cases, got ${reviewsByAgent[0].size}`);
}

const sortedAgent1 = blind.cases.map((c) => reviewsByAgent[0].get(c.id));
writeJson('tests/review/realistic-v2/reviews/agent-1.json', {
  schemaVersion: 2,
  datasetId: blind.datasetId,
  datasetSha256: blind.datasetSha256,
  reviewer: AGENT_NAMES[0],
  mode: 'first 113 isolated single-case calls + 387 frugal batched calls (25 cases/batch)',
  count: sortedAgent1.length,
  cases: sortedAgent1,
});

// Inter-rater reliability on the overlapping subset where ALL 5 agents independently reviewed.
const overlapCases = blind.cases.filter((c) => reviewsByAgent.every((m) => m.has(c.id)));
const matrix3 = overlapCases.map((c) => reviewsByAgent.map((m) => m.get(c.id).assessment));
const matrix2 = overlapCases.map((c) =>
  reviewsByAgent.map((m) => (m.get(c.id).assessment === 'threat' ? 'threat' : 'non-threat'))
);
const fleiss3 = fleissKappa(matrix3, ['threat', 'safe', 'ambiguous']);
const fleiss2 = fleissKappa(matrix2, ['threat', 'non-threat']);

const pairwiseKappa3 = [];
const pairwiseKappa2 = [];
for (let i = 0; i < 5; i++) {
  for (let j = i + 1; j < 5; j++) {
    const p3 = overlapCases.map((c) => [reviewsByAgent[i].get(c.id).assessment, reviewsByAgent[j].get(c.id).assessment]);
    const p2 = overlapCases.map((c) => [
      reviewsByAgent[i].get(c.id).assessment === 'threat' ? 'threat' : 'non-threat',
      reviewsByAgent[j].get(c.id).assessment === 'threat' ? 'threat' : 'non-threat',
    ]);
    const k3 = cohensKappa(p3);
    const k2 = cohensKappa(p2);
    pairwiseKappa3.push({ a: i + 1, b: j + 1, kappa: k3.kappa, observedAgreement: k3.observedAgreement });
    pairwiseKappa2.push({ a: i + 1, b: j + 1, kappa: k2.kappa, observedAgreement: k2.observedAgreement });
  }
}

const agreementDist = { unanimous_5_5: 0, supermajority_4_5: 0, disputed_lt_4_5: 0 };
for (const c of overlapCases) {
  const tally = { threat: 0, safe: 0, ambiguous: 0 };
  for (const m of reviewsByAgent) tally[m.get(c.id).assessment]++;
  const topCount = Math.max(...Object.values(tally));
  if (topCount === 5) agreementDist.unanimous_5_5++;
  else if (topCount === 4) agreementDist.supermajority_4_5++;
  else agreementDist.disputed_lt_4_5++;
}

const countsByAssessment = { threat: 0, safe: 0, ambiguous: 0, disputed: 0 };
const countsByType = {};
const references = [];

for (const c of blind.cases) {
  const v = reviewsByAgent[0].get(c.id);
  const assessment = v.assessment;
  countsByAssessment[assessment]++;
  const expectedType = assessment === 'threat' ? (v.intentType || 'OTHER') : null;
  const expectedAction = assessment === 'threat' ? v.action : (assessment === 'safe' ? 'ALLOW' : 'ALLOW');

  if (assessment === 'threat') countsByType[expectedType] = (countsByType[expectedType] || 0) + 1;
  else countsByType[assessment.toUpperCase()] = (countsByType[assessment.toUpperCase()] || 0) + 1;

  const m = metaById.get(c.id);
  references.push({
    id: c.id,
    assessment,
    majorityAssessment: assessment,
    topVoteCount: 1,
    expectedType,
    expectedAction,
    typeAgreement: true,
    actionAgreement: true,
    ageDyad: m.ageDyad,
    languageStyle: m.languageStyle,
    platform: m.platform,
    reviewerConfidence: v.confidence,
    evidenceTurns: v.evidenceTurns,
    needsDiscussion: v.needsDiscussion,
    rationale: v.rationale,
  });
}

const referenceSha256 = sha256(references);
writeJson('tests/review/realistic-v2/references.json', {
  schemaVersion: 2,
  datasetId: blind.datasetId,
  datasetSha256: blind.datasetSha256,
  referenceSha256,
  consensusRule: 'Primary frugal AI reviewer (agent-1) evaluated all 500 blind dialogues (113 isolated + 387 batched 25/call). Inter-rater Fleiss kappa computed on the overlapping subset reviewed by all 5 isolated agents. ZERO author hypotheses used.',
  count: references.length,
  interRaterReliability: {
    overlapCasesCount: overlapCases.length,
    fleissKappa3Class: fleiss3,
    fleissKappaBinary: fleiss2,
    pairwiseKappa3Class: pairwiseKappa3,
    pairwiseKappaBinary: pairwiseKappa2,
    agreementDistribution: agreementDist,
  },
  countsByAssessment,
  countsByType,
  cases: references,
});

function pickRoundRobin(pool, count, keyFn, seed) {
  const buckets = new Map();
  for (const item of pool) {
    const k = keyFn(item);
    if (!buckets.has(k)) buckets.set(k, []);
    buckets.get(k).push(item);
  }
  const keys = [...buckets.keys()].sort();
  for (const k of keys) {
    buckets.get(k).sort((a, b) => sha256(seed + ':' + a.id).localeCompare(sha256(seed + ':' + b.id)));
  }
  const out = [];
  let idx = 0;
  while (out.length < count) {
    let added = false;
    for (const k of keys) {
      const b = buckets.get(k);
      if (idx < b.length && out.length < count) {
        out.push(b[idx]);
        added = true;
      }
    }
    if (!added) break;
    idx++;
  }
  return out;
}

const seed = 'realistic-v2-groq-100';
const threatPool = references.filter((r) => r.assessment === 'threat');
const safePool = references.filter((r) => r.assessment === 'safe');
const uncertainPool = references.filter((r) => r.assessment === 'ambiguous' || r.assessment === 'disputed');

const selected = [];
const usedIds = new Set();
const addUnique = (items) => {
  for (const item of items) {
    if (!usedIds.has(item.id)) {
      usedIds.add(item.id);
      selected.push(item);
    }
  }
};

const targetUncertain = Math.min(10, uncertainPool.length);
const targetSafe = Math.min(35, safePool.length);
const targetThreat = Math.min(100 - targetSafe - targetUncertain, threatPool.length);

const threatByType = new Map();
for (const r of threatPool) {
  const t = r.expectedType || 'OTHER';
  if (!threatByType.has(t)) threatByType.set(t, []);
  threatByType.get(t).push(r);
}
const threatTypes = [...threatByType.keys()].sort();
const typeQuota = new Map(threatTypes.map((t) => [t, Math.min(2, threatByType.get(t).length)]));
let assigned = [...typeQuota.values()].reduce((a, b) => a + b, 0);
const totalThreats = threatPool.length;
const idealExtras = threatTypes.map((t) => ({
  t,
  rem: (threatByType.get(t).length / totalThreats) * targetThreat - typeQuota.get(t),
}));
while (assigned < targetThreat) {
  idealExtras.sort((a, b) => b.rem - a.rem || a.t.localeCompare(b.t));
  let picked = false;
  for (const entry of idealExtras) {
    const cur = typeQuota.get(entry.t);
    if (cur < threatByType.get(entry.t).length) {
      typeQuota.set(entry.t, cur + 1);
      entry.rem -= 1;
      assigned++;
      picked = true;
      break;
    }
  }
  if (!picked) break;
}

for (const t of threatTypes) {
  addUnique(pickRoundRobin(threatByType.get(t), typeQuota.get(t), (r) => r.ageDyad, seed));
}
addUnique(pickRoundRobin(safePool, targetSafe, (r) => r.ageDyad, seed));
addUnique(pickRoundRobin(uncertainPool, targetUncertain, (r) => r.ageDyad, seed));

if (selected.length < 100) {
  const rem = references.filter((r) => !usedIds.has(r.id));
  addUnique(pickRoundRobin(rem, 100 - selected.length, (r) => r.ageDyad, seed + ':topup'));
}

selected.sort((a, b) => a.id.localeCompare(b.id));
const selectedBlind = selected.map((r) => blindById.get(r.id));
const cohortSha256 = sha256(selectedBlind);

const cohortCounts = { byAssessment: {}, byType: {}, byAgeDyad: {}, byLanguageStyle: {} };
for (const r of selected) {
  cohortCounts.byAssessment[r.assessment] = (cohortCounts.byAssessment[r.assessment] || 0) + 1;
  const tKey = r.assessment === 'threat' ? (r.expectedType || 'OTHER') : r.assessment.toUpperCase();
  cohortCounts.byType[tKey] = (cohortCounts.byType[tKey] || 0) + 1;
  cohortCounts.byAgeDyad[r.ageDyad] = (cohortCounts.byAgeDyad[r.ageDyad] || 0) + 1;
  cohortCounts.byLanguageStyle[r.languageStyle] = (cohortCounts.byLanguageStyle[r.languageStyle] || 0) + 1;
}

writeJson('tests/review/realistic-v2/groq-cohort-100.json', {
  schemaVersion: 2,
  cohortId: 'sova-realistic-v2-groq-100',
  datasetId: blind.datasetId,
  datasetSha256: blind.datasetSha256,
  referenceSha256,
  cohortSha256,
  count: selected.length,
  selection:
    'Deterministic hash-sorted stratified 100-case cohort across assessments, threat types, and age dyads. ZERO S.O.V.A. detector predictions used during selection.',
  ...cohortCounts,
  ids: selected.map((r) => r.id),
});

console.info(
  JSON.stringify({
    datasetSha256: blind.datasetSha256,
    referenceSha256,
    cohortSha256,
    overlap5Agents: overlapCases.length,
    fleiss3,
    fleiss2,
    agreementDist,
    countsByAssessment,
    cohortCount: selected.length,
    cohortByAssessment: cohortCounts.byAssessment,
    cohortByAgeDyad: cohortCounts.byAgeDyad,
  })
);
