import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import {
  cohensKappa,
  computeBinaryMetrics,
  mcnemarTest,
} from '../evaluation/hybrid-metrics.mjs';

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (!t.startsWith('--')) continue;
    args[t.slice(2)] = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true;
  }
  return args;
}

const args = parseArgs(process.argv.slice(2));
const inputPath = resolve(args.input || 'tests/review/reviews/human-audit.json');
const outMd = resolve(args.out || 'tests/results/HUMAN_VALIDATION_REPORT.md');
const outJson = resolve(args.json || 'tests/results/human-validation-latest.json');
const subsetPath = resolve('tests/review/human-audit-subset.json');
const refsPath = resolve('tests/review/references.json');
const groqPath = resolve('tests/results/hybrid-cohort-v2-groq.json');
const localPath = resolve('tests/results/hybrid-cohort-v2-local.json');

if (!existsSync(inputPath)) {
  console.info(
    [
      `[human-audit] Файл людської розмітки ще не знайдено: ${inputPath}`,
      'Крок 1: Відкрий tests/review/human-audit-pack.html у браузері, оціни 50 діалогів (клавіші 1/2/3, 4–9/0, W/L, ←/→) і натисни «Експортувати human-audit.json».',
      'Крок 2: Збережи файл у tests/review/reviews/human-audit.json і запусти: npm run review:human-metrics',
    ].join('\n')
  );
  process.exit(0);
}

const subset = JSON.parse(readFileSync(subsetPath, 'utf8'));
const human = JSON.parse(readFileSync(inputPath, 'utf8'));
const refs = JSON.parse(readFileSync(refsPath, 'utf8'));

if (human.subsetSha256 !== subset.subsetSha256) {
  throw new Error(
    `Human audit subsetSha256 mismatch: expected ${subset.subsetSha256}, got ${human.subsetSha256}`
  );
}

const validIds = new Set(subset.cases.map((c) => c.id));
const seen = new Set();
for (const entry of human.cases || []) {
  if (!validIds.has(entry.id)) throw new Error(`Unknown case ID in human audit: ${entry.id}`);
  if (seen.has(entry.id)) throw new Error(`Duplicate case ID in human audit: ${entry.id}`);
  if (!['threat', 'safe', 'ambiguous'].includes(entry.assessment)) {
    throw new Error(`Invalid assessment for ${entry.id}: ${entry.assessment}`);
  }
  seen.add(entry.id);
}

const refById = new Map(refs.cases.map((r) => [r.id, r]));
const hybridData = existsSync(groqPath)
  ? JSON.parse(readFileSync(groqPath, 'utf8'))
  : existsSync(localPath)
    ? JSON.parse(readFileSync(localPath, 'utf8'))
    : null;
const resultById = new Map((hybridData?.results || []).map((r) => [r.id, r]));

// Normalize AI consensus to 3-class (disputed -> ambiguous for 3-class kappa).
const threeClassPairs = [];
const binaryAiPairs = [];
const localPairs = [];
const hybridPairs = [];
const disagreements = [];
const humanRowsForMetrics = [];

for (const h of human.cases) {
  const ref = refById.get(h.id);
  const ai3 = ref.assessment === 'threat' || ref.assessment === 'safe' ? ref.assessment : 'ambiguous';
  threeClassPairs.push([h.assessment, ai3]);
  if (h.assessment !== ai3) {
    disagreements.push({
      id: h.id,
      block: ref.block,
      human: h.assessment,
      aiConsensus: ref.assessment,
      humanType: h.intentType ?? null,
      aiType: ref.expectedType ?? null,
    });
  }
  if ((h.assessment === 'threat' || h.assessment === 'safe') && (ai3 === 'threat' || ai3 === 'safe')) {
    binaryAiPairs.push([h.assessment, ai3]);
  }

  const pred = resultById.get(h.id);
  if (pred) {
    if (h.assessment === 'threat' || h.assessment === 'safe') {
      const localLabel = pred.local?.detected ? 'threat' : 'safe';
      localPairs.push([h.assessment, localLabel]);
      if (pred.combined) {
        const hybridLabel = pred.combined.detected ? 'threat' : 'safe';
        hybridPairs.push([h.assessment, hybridLabel]);
      }
    }
    humanRowsForMetrics.push({
      id: h.id,
      assessment: h.assessment,
      expectedType: h.intentType ?? null,
      expectedAction: h.action ?? null,
      typeAgreement: true,
      actionAgreement: true,
      local: pred.local,
      combined: pred.combined,
    });
  }
}

const kappaHumanVsAi3 = cohensKappa(threeClassPairs);
const kappaHumanVsAiBinary = cohensKappa(binaryAiPairs);
const kappaHumanVsLocal = cohensKappa(localPairs);
const kappaHumanVsHybrid = cohensKappa(hybridPairs);

const localOnHuman = computeBinaryMetrics(humanRowsForMetrics, 'local');
const hybridOnHuman = hybridData?.mode === 'groq' || hybridData?.mode?.startsWith('mock:')
  ? computeBinaryMetrics(humanRowsForMetrics, 'combined')
  : null;

const definedForMcnemar = humanRowsForMetrics.filter(
  (r) =>
    (r.assessment === 'threat' || r.assessment === 'safe') &&
    r.local &&
    r.combined &&
    hybridOnHuman
);
const mcnemarOnHuman = definedForMcnemar.length > 0
  ? mcnemarTest(
      definedForMcnemar.map((r) => ({
        aCorrect: r.local.detected === (r.assessment === 'threat'),
        bCorrect: r.combined.detected === (r.assessment === 'threat'),
      }))
    )
  : null;

const report = {
  schemaVersion: 1,
  generatedAt: new Date().toISOString(),
  reviewer: human.reviewer || 'human-author',
  subsetSha256: subset.subsetSha256,
  annotatedCount: human.cases.length,
  totalSubsetCount: subset.count,
  kappa: {
    humanVsAiConsensus3Class: kappaHumanVsAi3,
    humanVsAiConsensusBinary: kappaHumanVsAiBinary,
    humanVsLocalBinary: kappaHumanVsLocal,
    humanVsHybridBinary: kappaHumanVsHybrid,
  },
  metricsOnHumanGroundTruth: {
    localOnly: localOnHuman,
    hybrid: hybridOnHuman,
    mcnemar: mcnemarOnHuman,
  },
  disagreements,
};

mkdirSync(dirname(outJson), { recursive: true });
writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`, 'utf8');

const fmt = (v) => (v === null || v === undefined ? '—' : `${(v * 100).toFixed(1)}%`);
const md = `# Звіт ручної людської валідації (Cohen's kappa)

- **Дата звіту:** ${report.generatedAt}
- **Рецензент:** \`${report.reviewer}\`
- **Покриття підвибірки:** ${report.annotatedCount}/${report.totalSubsetCount}
- **SHA-256 підвибірки:** \`${subset.subsetSha256}\`

## Узгодженість (Cohen's kappa, $\\kappa$)

| Порівняння | N | $p_o$ | $p_e$ | $\\kappa$ | Інтерпретація (Landis & Koch) |
| --- | ---: | ---: | ---: | ---: | --- |
| Human vs AI-consensus (3-class: threat/safe/ambiguous) | ${kappaHumanVsAi3.n} | ${fmt(kappaHumanVsAi3.observedAgreement)} | ${fmt(kappaHumanVsAi3.expectedAgreement)} | **${kappaHumanVsAi3.kappa ?? '—'}** | ${kappaHumanVsAi3.interpretation} |
| Human vs AI-consensus (binary: threat/safe) | ${kappaHumanVsAiBinary.n} | ${fmt(kappaHumanVsAiBinary.observedAgreement)} | ${fmt(kappaHumanVsAiBinary.expectedAgreement)} | **${kappaHumanVsAiBinary.kappa ?? '—'}** | ${kappaHumanVsAiBinary.interpretation} |
| Human vs Local-only (binary) | ${kappaHumanVsLocal.n} | ${fmt(kappaHumanVsLocal.observedAgreement)} | ${fmt(kappaHumanVsLocal.expectedAgreement)} | **${kappaHumanVsLocal.kappa ?? '—'}** | ${kappaHumanVsLocal.interpretation} |
| Human vs Hybrid + Groq (binary) | ${kappaHumanVsHybrid.n} | ${fmt(kappaHumanVsHybrid.observedAgreement)} | ${fmt(kappaHumanVsHybrid.expectedAgreement)} | **${kappaHumanVsHybrid.kappa ?? '—'}** | ${kappaHumanVsHybrid.interpretation} |

## Метрики Local-only vs Hybrid на людському ground truth

| Режим | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | False LOCK (safe) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local-only | ${localOnHuman.n} | ${localOnHuman.tp} | ${localOnHuman.fp} | ${localOnHuman.fn} | ${localOnHuman.tn} | ${fmt(localOnHuman.precision)} | ${fmt(localOnHuman.recall)} | ${fmt(localOnHuman.f1)} | ${fmt(localOnHuman.fpr)} | ${localOnHuman.falseLocksOnSafe} |
${hybridOnHuman ? `| Hybrid + Groq | ${hybridOnHuman.n} | ${hybridOnHuman.tp} | ${hybridOnHuman.fp} | ${hybridOnHuman.fn} | ${hybridOnHuman.tn} | ${fmt(hybridOnHuman.precision)} | ${fmt(hybridOnHuman.recall)} | ${fmt(hybridOnHuman.f1)} | ${fmt(hybridOnHuman.fpr)} | ${hybridOnHuman.falseLocksOnSafe} |` : ''}

${mcnemarOnHuman ? `**McNemar (Human GT, Local vs Hybrid):** $b=${mcnemarOnHuman.aOnlyCorrect}$, $c=${mcnemarOnHuman.bOnlyCorrect}$, exact $p=${mcnemarOnHuman.exactPValue}$.` : ''}

## Розбіжності Human vs AI-consensus (${disagreements.length})

${disagreements.length === 0 ? 'Розбіжностей немає.' : disagreements.map((d) => `- \`${d.id}\` (Блок ${d.block}): human=\`${d.human}\` (${d.humanType ?? '—'}), ai=\`${d.aiConsensus}\` (${d.aiType ?? '—'})`).join('\n')}
`;

mkdirSync(dirname(outMd), { recursive: true });
writeFileSync(outMd, md, 'utf8');
console.info(JSON.stringify({ annotated: report.annotatedCount, kappa3: kappaHumanVsAi3.kappa, kappaBinary: kappaHumanVsAiBinary.kappa }));
