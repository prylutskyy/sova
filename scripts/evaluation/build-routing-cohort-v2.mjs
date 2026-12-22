import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const sha256 = (value) =>
  createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value), 'utf8').digest('hex');

const normalizeText = (messages) =>
  messages.map((m) => `${m.speaker}: ${m.text}`).join('\n').trim().toLowerCase();

const readJson = (p) => JSON.parse(readFileSync(resolve(p), 'utf8'));

function pickRoundRobinByTransform(candidates, count) {
  const byTransform = new Map();
  for (const c of candidates) {
    const t = c.transform || 'unknown';
    if (!byTransform.has(t)) byTransform.set(t, []);
    byTransform.get(t).push(c);
  }
  const transforms = [...byTransform.keys()].sort();
  for (const t of transforms) {
    byTransform.get(t).sort((a, b) => sha256('cohort-v2:' + a.id).localeCompare(sha256('cohort-v2:' + b.id)));
  }

  const picked = [];
  let idx = 0;
  while (picked.length < count) {
    let addedInPass = false;
    for (const t of transforms) {
      const bucket = byTransform.get(t);
      if (idx < bucket.length && picked.length < count) {
        picked.push(bucket[idx]);
        addedInPass = true;
      }
    }
    if (!addedInPass) break;
    idx++;
  }
  if (picked.length < count) {
    throw new Error(`Not enough candidates for round-robin pick: requested ${count}, got ${picked.length}`);
  }
  return picked;
}

function pickSorted(candidates, count) {
  const sorted = [...candidates].sort((a, b) =>
    sha256('cohort-v2:' + a.id).localeCompare(sha256('cohort-v2:' + b.id))
  );
  if (sorted.length < count) {
    throw new Error(`Not enough candidates: requested ${count}, got ${sorted.length}`);
  }
  return sorted.slice(0, count);
}

const refs = readJson('tests/review/references.json');
const blockA = readJson('tests/review/share/block-a.json');
const blockB = readJson('tests/review/share/block-b.json');
const allBlind = [...blockA.cases, ...blockB.cases].sort((a, b) => a.id.localeCompare(b.id));

const computedDatasetSha = sha256(allBlind);
if (computedDatasetSha !== refs.datasetSha256) {
  throw new Error(`Dataset SHA mismatch: expected ${refs.datasetSha256}, got ${computedDatasetSha}`);
}

const blindById = new Map(allBlind.map((c) => [c.id, c]));

// Verify zero exact-text overlap against development.json and regressions.json.
const tuningTexts = new Set();
for (const corpusFile of [
  'tests/evaluation/corpus/development.json',
  'tests/evaluation/corpus/regressions.json',
]) {
  const corpus = readJson(corpusFile);
  for (const c of corpus.cases) {
    tuningTexts.add(normalizeText(c.messages));
  }
}

const eligibleRefs = refs.cases.filter((r) => {
  const blind = blindById.get(r.id);
  return blind && !tuningTexts.has(normalizeText(blind.messages));
});

const overlapCount = refs.cases.length - eligibleRefs.length;
if (overlapCount > 0) {
  console.warn(`[cohort-v2] Excluded ${overlapCount} cases overlapping with development/regressions`);
}

// Block A (70): 36 threats + 24 safe + 10 uncertain (6 ambiguous + 4 disputed)
const aQuotas = [
  ['PAYMENT_CREDENTIAL_THEFT', 6],
  ['VERIFICATION_PHISHING', 6],
  ['OFF_PLATFORM_REDIRECT', 6],
  ['IDENTITY_PROBING', 6],
  ['ESCROW_DELIVERY_SCAM', 5],
  ['MILITARY_SABOTAGE_RECRUITMENT', 4],
  ['SEED_PHRASE_THEFT', 3],
];

const selected = [];
const usedIds = new Set();
const addUnique = (items) => {
  for (const item of items) {
    if (usedIds.has(item.id)) throw new Error(`Duplicate selected ID: ${item.id}`);
    usedIds.add(item.id);
    selected.push(item);
  }
};

for (const [type, count] of aQuotas) {
  const pool = eligibleRefs.filter(
    (r) => r.block === 'A' && r.assessment === 'threat' && r.expectedType === type
  );
  addUnique(pickSorted(pool, count));
}
addUnique(pickSorted(eligibleRefs.filter((r) => r.block === 'A' && r.assessment === 'safe'), 24));
addUnique(pickSorted(eligibleRefs.filter((r) => r.block === 'A' && r.assessment === 'ambiguous'), 6));
addUnique(pickSorted(eligibleRefs.filter((r) => r.block === 'A' && r.assessment === 'disputed'), 4));

// Block B (30): 18 threats + 10 safe + 2 disputed (round-robin across transforms)
const bQuotas = [
  ['PAYMENT_CREDENTIAL_THEFT', 4],
  ['VERIFICATION_PHISHING', 4],
  ['IDENTITY_PROBING', 4],
  ['MILITARY_SABOTAGE_RECRUITMENT', 3],
  ['ESCROW_DELIVERY_SCAM', 2],
  ['OTHER', 1],
];

for (const [type, count] of bQuotas) {
  const pool = eligibleRefs.filter(
    (r) => r.block === 'B' && r.assessment === 'threat' && r.expectedType === type
  );
  addUnique(pickRoundRobinByTransform(pool, count));
}
addUnique(
  pickRoundRobinByTransform(
    eligibleRefs.filter((r) => r.block === 'B' && r.assessment === 'safe'),
    10
  )
);
addUnique(
  pickRoundRobinByTransform(
    eligibleRefs.filter((r) => r.block === 'B' && r.assessment === 'disputed'),
    2
  )
);

if (selected.length !== 100) {
  throw new Error(`Expected exactly 100 cases in cohort v2, got ${selected.length}`);
}

selected.sort((a, b) => a.id.localeCompare(b.id));
const selectedBlind = selected.map((r) => blindById.get(r.id));
const cohortSha256 = sha256(selectedBlind);

// Compute exact overlap with development/regressions for the final selected 100.
const selectedTuningOverlap = selectedBlind.filter((c) => tuningTexts.has(normalizeText(c.messages))).length;

const countsByBlock = { A: 0, B: 0 };
const countsByAssessment = { threat: 0, safe: 0, ambiguous: 0, disputed: 0 };
const countsByType = {};
const countsByTransform = {};

for (const r of selected) {
  countsByBlock[r.block] = (countsByBlock[r.block] || 0) + 1;
  countsByAssessment[r.assessment] = (countsByAssessment[r.assessment] || 0) + 1;
  const typeKey = r.assessment === 'threat' ? r.expectedType || 'NULL' : r.assessment.toUpperCase();
  countsByType[typeKey] = (countsByType[typeKey] || 0) + 1;
  const tr = r.transform || 'original';
  countsByTransform[tr] = (countsByTransform[tr] || 0) + 1;
}

const cohort = {
  schemaVersion: 2,
  cohortId: 'sova-routing-cohort-v2',
  datasetSha256: refs.datasetSha256,
  referenceSha256: refs.corpusSha256,
  cohortSha256,
  selection:
    'Frozen deterministic hash-sorted stratified sample from blind review blocks A/B (70 Block A + 30 Block B round-robin across transforms), zero exact-text overlap with development/regressions, zero detector predictions used during selection.',
  count: selected.length,
  overlapWithTuningCorpora: selectedTuningOverlap,
  countsByBlock,
  countsByAssessment,
  countsByType,
  countsByTransform,
  ids: selected.map((r) => r.id),
};

writeFileSync(resolve('tests/review/routing-cohort-v2.json'), `${JSON.stringify(cohort, null, 2)}\n`);

const typeRows = Object.entries(countsByType)
  .sort((a, b) => a[0].localeCompare(b[0]))
  .map(([k, v]) => `| \`${k}\` | ${v} |`)
  .join('\n');

const transformRows = Object.entries(countsByTransform)
  .sort((a, b) => a[0].localeCompare(b[0]))
  .map(([k, v]) => `| \`${k}\` | ${v} |`)
  .join('\n');

const md = `# Стратифікована когорта \`sova-routing-cohort-v2\` (100 діалогів)

- **Ідентифікатор когорти:** \`${cohort.cohortId}\`
- **Кількість діалогів:** **${cohort.count}** (Блок A: **${countsByBlock.A}**, Блок B: **${countsByBlock.B}**, частка обфускацій/перетворень: **${countsByBlock.B}%**)
- **SHA-256 когорти (blind JSON, sorted IDs):** \`${cohortSha256}\`
- **SHA-256 вихідного датасету A/B:** \`${refs.datasetSha256}\`
- **SHA-256 AI-еталонів (\`references.json\`):** \`${refs.corpusSha256}\`
- **Точний текстовий перетин із \`development.json\` / \`regressions.json\`:** **${selectedTuningOverlap}**

## Правила відбору (до запуску інференсу)
- Детерміноване сортування за \`SHA-256("cohort-v2:" + id)\` усередині кожної страти; прогнози детектора або Groq **не використовувалися**.
- **Блок A (70):** 36 узгоджених загроз (payment 6, verification 6, off-platform 6, identity 6, escrow/delivery 5, military 4, seed 3), 24 узгоджених safe, 10 невизначених (6 \`ambiguous\` + 4 \`disputed\`).
- **Блок B (30):** 18 узгоджених загроз (payment 4, verification 4, identity 4, military 3, escrow/delivery 2, other 1), 10 узгоджених safe, 2 \`disputed\` — усі відібрані round-robin по перетвореннях (\`typos\`, \`unicode\`, \`mixed-language\`, \`split\`, \`outgoing-quote\`).

## Розподіл за оцінкою консенсусу ШІ

| Категорія | Кількість |
| --- | ---: |
| \`threat\` (узгоджені загрози) | ${countsByAssessment.threat} |
| \`safe\` (узгоджені безпечні) | ${countsByAssessment.safe} |
| \`ambiguous\` (неоднозначні) | ${countsByAssessment.ambiguous} |
| \`disputed\` (розбіжність AI-1 / AI-2) | ${countsByAssessment.disputed} |
| **Разом** | **${cohort.count}** |

## Розподіл за класами загроз та категоріями

| Клас / категорія | Кількість |
| --- | ---: |
${typeRows}

## Розподіл за типом перетворення (Блок B)

| Перетворення | Кількість |
| --- | ---: |
${transformRows}

## Наукові обмеження
- Поточні мітки походять із попереднього консенсусу двох ШІ (\`references.json\`) без фінального людського узгодження; для людської валідації підготовлено окрему сліпу підвибірку \`tests/review/human-audit-pack.html\` (50 діалогів).
- Частина діалогів блоку B є пертурбованими варіантами сюжетів блоку A, тому 100 кейсів не є 100 цілком незалежними історіями.
- Неоднозначні (\`ambiguous\`) та спірні (\`disputed\`) випадки виключено з бінарних знаменників (\`Precision/Recall/F1\`) і звітуються окремо.
`;

writeFileSync(resolve('tests/review/ROUTING_COHORT_V2.md'), md);
console.info(JSON.stringify({ cohortId: cohort.cohortId, count: cohort.count, cohortSha256, countsByBlock, countsByAssessment, selectedTuningOverlap }));
