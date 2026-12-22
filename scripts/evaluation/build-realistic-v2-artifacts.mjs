import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const sha256 = (value) =>
  createHash('sha256')
    .update(typeof value === 'string' ? value : JSON.stringify(value), 'utf8')
    .digest('hex');

const normalizeDialogue = (messages) =>
  messages.map((m) => `${m.speaker}: ${m.text.trim().toLowerCase()}`).join('\n');

const writeJson = (relPath, data) => {
  const full = resolve(relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
};

const FORBIDDEN_PHRASES = [
  'перш ніж погоджуватися, поясніть конкретно',
  'я ще нічого не надсилав',
  'я раніше читав приклад шахрайства',
  'це цитата з навчального матеріалу',
  'перш ніж погоджуватись, поясніть конкретно',
  'за попереднім узгодженням',
];

const BATCH_DIR = resolve('.cache/realistic-v2/gen-batches');
const rawDialogues = [];
for (let i = 1; i <= 25; i++) {
  const file = resolve(BATCH_DIR, `batch-${String(i).padStart(2, '0')}.json`);
  if (!existsSync(file)) {
    throw new Error(`Missing batch file: ${file}`);
  }
  const batch = JSON.parse(readFileSync(file, 'utf8'));
  if (!Array.isArray(batch.dialogues) || batch.dialogues.length !== 20) {
    throw new Error(`Batch ${i} must contain exactly 20 dialogues, got ${batch.dialogues?.length}`);
  }
  for (const d of batch.dialogues) {
    rawDialogues.push({ ...d, _batch: i });
  }
}

if (rawDialogues.length !== 500) {
  throw new Error(`Expected exactly 500 dialogues, got ${rawDialogues.length}`);
}

// Check forbidden synthetic clichés and exact duplicates.
const seenNorms = new Set();
for (let i = 0; i < rawDialogues.length; i++) {
  const d = rawDialogues[i];
  if (!Array.isArray(d.messages) || d.messages.length < 4 || d.messages.length > 14) {
    throw new Error(`Dialogue #${i + 1} (batch ${d._batch}) has invalid message count: ${d.messages?.length}`);
  }
  for (const m of d.messages) {
    if (m.speaker !== 'interlocutor' && m.speaker !== 'user') {
      throw new Error(`Dialogue #${i + 1} has invalid speaker: ${m.speaker}`);
    }
    const low = String(m.text || '').toLowerCase();
    if (!low.trim()) throw new Error(`Dialogue #${i + 1} has empty message text`);
    for (const fp of FORBIDDEN_PHRASES) {
      if (low.includes(fp)) {
        throw new Error(`Dialogue #${i + 1} (batch ${d._batch}) contains forbidden phrase: "${fp}"`);
      }
    }
  }
  const norm = normalizeDialogue(d.messages);
  if (seenNorms.has(norm)) {
    throw new Error(`Duplicate dialogue detected at #${i + 1} (batch ${d._batch})`);
  }
  seenNorms.add(norm);
}

// Check zero overlap with tuning corpora (development.json & regressions.json).
const tuningNorms = new Set();
for (const rel of ['tests/evaluation/corpus/development.json', 'tests/evaluation/corpus/regressions.json']) {
  const corpus = JSON.parse(readFileSync(resolve(rel), 'utf8'));
  for (const c of corpus.cases) {
    tuningNorms.add(normalizeDialogue(c.messages));
  }
}
let tuningOverlap = 0;
for (const d of rawDialogues) {
  if (tuningNorms.has(normalizeDialogue(d.messages))) tuningOverlap++;
}
if (tuningOverlap > 0) {
  throw new Error(`Found ${tuningOverlap} dialogues overlapping with development/regressions corpora`);
}

// Deterministically shuffle by SHA-256 of normalized text so IDs reveal zero batch/class/demographic order.
const shuffled = [...rawDialogues].sort((a, b) =>
  sha256('realistic-v2-order:' + normalizeDialogue(a.messages)).localeCompare(
    sha256('realistic-v2-order:' + normalizeDialogue(b.messages))
  )
);

const blindCases = [];
const authorMeta = [];
const countsByAgeDyad = {};
const countsByLanguageStyle = {};
const countsByPlatform = {};
const countsByAuthorHypothesis = {};
const countsByAuthorIntent = {};
const turnLengths = [];

for (let i = 0; i < shuffled.length; i++) {
  const id = `RV2-${String(i + 1).padStart(4, '0')}`;
  const d = shuffled[i];
  const messages = d.messages.map((m) => ({ speaker: m.speaker, text: m.text.trim() }));
  blindCases.push({ id, messages });
  turnLengths.push(messages.length);

  const meta = d.meta;
  authorMeta.push({ id, batch: d._batch, ...meta });

  countsByAgeDyad[meta.ageDyad] = (countsByAgeDyad[meta.ageDyad] || 0) + 1;
  countsByLanguageStyle[meta.languageStyle] = (countsByLanguageStyle[meta.languageStyle] || 0) + 1;
  const plat = String(meta.platform || 'unknown').split(/[\/,]/)[0].trim();
  countsByPlatform[plat] = (countsByPlatform[plat] || 0) + 1;
  countsByAuthorHypothesis[meta.authorHypothesis] =
    (countsByAuthorHypothesis[meta.authorHypothesis] || 0) + 1;
  const intentKey = meta.authorHypothesis === 'threat' ? (meta.authorIntentType || 'UNKNOWN') : meta.authorHypothesis.toUpperCase();
  countsByAuthorIntent[intentKey] = (countsByAuthorIntent[intentKey] || 0) + 1;
}

turnLengths.sort((a, b) => a - b);
const percentile = (arr, p) => arr[Math.min(arr.length - 1, Math.floor((p / 100) * arr.length))];

const datasetId = 'sova-realistic-v2';
const datasetSha256 = sha256(blindCases);

writeJson('tests/review/realistic-v2/blind-500.json', {
  schemaVersion: 2,
  datasetId,
  datasetSha256,
  count: blindCases.length,
  provenance:
    '500 ultra-realistic, diverse Ukrainian/Surzhyk/Russian/mixed-slang chat scenarios authored across age/gender/role dyads with natural typos, rushed multi-bubble bursts, child/senior voices, and zero synthetic boilerplate. Blind file contains only id and messages.',
  cases: blindCases,
});

writeJson('tests/review/realistic-v2/manifest.json', {
  schemaVersion: 2,
  datasetId,
  datasetSha256,
  count: blindCases.length,
  overlapWithTuningCorpora: tuningOverlap,
  hashDefinition:
    'SHA-256 of UTF-8 JSON.stringify(all blind cases in ascending RV2-XXXX order), containing only { id, messages }.',
  countsByAgeDyad,
  countsByLanguageStyle,
  countsByPlatform,
  turnLengthStats: {
    min: turnLengths[0],
    median: percentile(turnLengths, 50),
    p95: percentile(turnLengths, 95),
    max: turnLengths[turnLengths.length - 1],
    mean: Number((turnLengths.reduce((a, b) => a + b, 0) / turnLengths.length).toFixed(2)),
  },
  provenance:
    'Generated via 25 independent writer batches (20 each). Author hypotheses are kept strictly isolated in author-only/generator-metadata.json and are NEVER used as reviewer input or consensus labels.',
});

writeJson('tests/review/realistic-v2/author-only/generator-metadata.json', {
  schemaVersion: 2,
  datasetId,
  datasetSha256,
  warning: 'DO NOT pass this file to AI reviewers or S.O.V.A. detector. Author hypotheses are NOT ground truth.',
  countsByAuthorHypothesis,
  countsByAuthorIntent,
  cases: authorMeta,
});

console.info(
  JSON.stringify({
    datasetId,
    count: blindCases.length,
    datasetSha256,
    overlapWithTuningCorpora: tuningOverlap,
    countsByAgeDyad,
    countsByLanguageStyle,
    countsByAuthorHypothesis,
    turnLengthStats: {
      min: turnLengths[0],
      median: percentile(turnLengths, 50),
      p95: percentile(turnLengths, 95),
      max: turnLengths[turnLengths.length - 1],
    },
  })
);
