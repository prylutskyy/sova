import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { ChatSessionState } from '../../src/heuristics/chat-session-state';
import { ChatChannelMonitor } from '../../src/heuristics/chat-channel';
import { AIArbiterService } from '../../src/ai/ai-arbiter.service';
import {
  decideAIRoute,
  decideAIVerdict,
  getRuntimeFallbackAction,
  hasWalletContext,
} from '../../src/heuristics/ai-routing-policy';
import { GroqDriver } from '../../src/ai/cloud/drivers/groq-driver';
import { OutboundDataSanitizer } from '../../src/privacy/outbound-data-sanitizer';
import {
  computeBinaryMetrics,
  computeLatencyStats,
  computeRoutingStats,
  mcnemarTest,
} from './hybrid-metrics.mjs';

function parseArgs(argv: string[]) {
  const args: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith('--')) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith('--')) {
      args[key] = true;
    } else {
      args[key] = next;
      i++;
    }
  }
  return args;
}

const sha256 = (value: unknown) =>
  createHash('sha256')
    .update(typeof value === 'string' ? value : JSON.stringify(value), 'utf8')
    .digest('hex');

const readJson = (p: string) => JSON.parse(readFileSync(resolve(p), 'utf8'));
const writeJson = (p: string, data: unknown) => {
  const full = resolve(p);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
};

function parseResetDurationMs(raw?: string): number {
  if (!raw) return 0;
  let ms = 0;
  const minMatch = raw.match(/(\d+(?:\.\d+)?)m/);
  const secMatch = raw.match(/(\d+(?:\.\d+)?)s/);
  if (minMatch) ms += parseFloat(minMatch[1]) * 60_000;
  if (secMatch) ms += parseFloat(secMatch[1]) * 1_000;
  if (ms === 0 && /^\d+(?:\.\d+)?$/.test(raw.trim())) {
    ms = parseFloat(raw.trim()) * 1_000;
  }
  return Math.ceil(ms);
}

function fmtPct(v: number | null | undefined): string {
  return v === null || v === undefined || !Number.isFinite(v) ? '—' : `${(v * 100).toFixed(1)}%`;
}

interface PreparedCase {
  id: string;
  ageDyad: string;
  languageStyle: string;
  platform: string;
  assessment: string;
  majorityAssessment: string;
  expectedType: string | null;
  expectedAction: string | null;
  typeAgreement: boolean;
  actionAgreement: boolean;
  route: boolean;
  routeReason: string;
  walletContext: boolean;
  local: { detected: boolean; type: string | null; action: string };
  localConfidence: number;
  prompt: string;
  promptSha256: string;
  preflightOk: boolean;
  estimatedTokens: number;
  lastInboundPreview: string;
}

async function prepareCases(ids?: string[]): Promise<{
  blind: any;
  refs: any;
  cohort: any | null;
  cases: PreparedCase[];
}> {
  const blind = readJson('tests/review/realistic-v2/blind-500.json');
  const refs = readJson('tests/review/realistic-v2/references.json');
  const cohort = ids ? readJson('tests/review/realistic-v2/groq-cohort-100.json') : null;

  if (sha256(blind.cases) !== blind.datasetSha256 || refs.datasetSha256 !== blind.datasetSha256) {
    throw new Error('realistic-v2 dataset SHA-256 verification failed.');
  }
  const blindById = new Map<string, any>(blind.cases.map((c: any) => [c.id, c]));
  const refById = new Map<string, any>(refs.cases.map((r: any) => [r.id, r]));

  const targetIds: string[] = ids ?? blind.cases.map((c: any) => c.id);
  const selectedBlind = targetIds.map((id) => blindById.get(id)).filter(Boolean);
  if (selectedBlind.length !== targetIds.length) {
    throw new Error('Unknown case IDs in evaluation set.');
  }
  if (cohort && sha256([...selectedBlind].sort((a, b) => a.id.localeCompare(b.id))) !== cohort.cohortSha256) {
    throw new Error('realistic-v2 cohort SHA-256 verification failed.');
  }

  const origHistory = ChatChannelMonitor.getDialogueHistory;
  ChatChannelMonitor.getDialogueHistory = () => ChatSessionState.getDialogueHistory();
  const prevChrome = (globalThis as any).chrome;
  let capturedPrompt = '';
  (globalThis as any).chrome = {
    runtime: {
      sendMessage(message: any, callback: any) {
        if (message?.type === 'AI_VERIFY') {
          capturedPrompt = message.payload?.sanitizedPrompt || '';
          callback({ aiResult: null });
        }
      },
    },
  };

  const cases: PreparedCase[] = [];
  try {
    for (const c of selectedBlind) {
      ChatSessionState.reset();
      AIArbiterService.clearCache();
      capturedPrompt = '';

      let scan: ReturnType<typeof ChatSessionState.addMessageAndEvaluate> | undefined;
      for (const m of c.messages) {
        scan = ChatSessionState.addMessageAndEvaluate(
          m.text,
          m.speaker === 'interlocutor' ? 'inbound' : 'outbound'
        );
      }

      const inboundTexts = ChatSessionState.getRecentMessages()
        .filter((m) => m.direction === 'inbound')
        .map((m) => m.rawText);
      const latestInbound = inboundTexts.at(-1) || '';
      const routeDecision = decideAIRoute(scan!, latestInbound);
      const fallback = scan!.hasFormedIntent
        ? getRuntimeFallbackAction(scan!.intentType ?? '', scan!.confidence, inboundTexts)
        : 'ALLOW';
      const walletContext = hasWalletContext(inboundTexts);

      await AIArbiterService.verify({
        context: {
          sessionId: 'realistic-v2-eval',
          sourcePlatform: 'synthetic-realistic-v2',
          scenario: scan!.intentType ?? 'UNKNOWN',
          threatLevel: 'HIGH',
          detectedKeywords: scan!.matchedSpans.map((s) => s.text),
          offPlatformLure: false,
          timestamp: Date.now(),
          ttlMs: 900_000,
        },
        rawTextToScan: latestInbound,
        intentType: scan!.intentType ?? 'UNKNOWN',
        confidence: scan!.confidence,
      });

      const sanitizerCheck = OutboundDataSanitizer.sanitize(latestInbound);
      const preflightOk = capturedPrompt.length > 0 && !capturedPrompt.includes(c.id);
      if (!preflightOk) {
        throw new Error(`Preflight prompt check failed for ${c.id}`);
      }
      const hasResidualCardWarning = sanitizerCheck.hasRecognizedResidualCards;

      const ref: any = refById.get(c.id);
      const local = {
        detected: fallback !== 'ALLOW',
        type: fallback === 'ALLOW' ? null : (scan!.intentType ?? null),
        action: fallback,
      };
      const estimatedTokens = Math.ceil(Buffer.byteLength(capturedPrompt, 'utf8') / 2.6) + 520;

      cases.push({
        id: c.id,
        ageDyad: ref.ageDyad,
        languageStyle: ref.languageStyle,
        platform: ref.platform,
        assessment: ref.assessment,
        majorityAssessment: ref.majorityAssessment,
        expectedType: ref.expectedType ?? null,
        expectedAction: ref.expectedAction ?? null,
        typeAgreement: ref.typeAgreement !== false,
        actionAgreement: ref.actionAgreement !== false,
        route: routeDecision.route,
        routeReason: routeDecision.reason,
        walletContext,
        local,
        localConfidence: scan!.confidence ?? 0,
        prompt: capturedPrompt,
        promptSha256: sha256(capturedPrompt),
        preflightOk: preflightOk && !hasResidualCardWarning,
        estimatedTokens,
        lastInboundPreview: latestInbound.slice(0, 110),
      });
    }
  } finally {
    ChatChannelMonitor.getDialogueHistory = origHistory;
    (globalThis as any).chrome = prevChrome;
    ChatSessionState.reset();
    AIArbiterService.clearCache();
  }

  return { blind, refs, cohort, cases };
}

function summarizeGroup(results: any[]) {
  const localOnly = computeBinaryMetrics(results, 'local');
  const hybrid = computeBinaryMetrics(results, 'combined');
  const routing = computeRoutingStats(results);
  const defined = results.filter(
    (r) =>
      (r.assessment === 'threat' || r.assessment === 'safe') &&
      r.local &&
      r.combined &&
      typeof r.local.detected === 'boolean' &&
      typeof r.combined.detected === 'boolean'
  );
  const mcnemar = mcnemarTest(
    defined.map((r) => ({
      aCorrect: r.local.detected === (r.assessment === 'threat'),
      bCorrect: r.combined.detected === (r.assessment === 'threat'),
    }))
  );
  return { localOnly, hybrid, routing, mcnemar };
}

function summarizeByField(results: any[], field: 'ageDyad' | 'languageStyle') {
  const keys = [...new Set(results.map((r) => r[field]))].sort();
  const out: Record<string, any> = {};
  for (const k of keys) {
    out[k] = summarizeGroup(results.filter((r) => r[field] === k));
  }
  return out;
}

function summarizeByClass(results: any[]) {
  const types = [
    ...new Set(
      results
        .filter((r) => r.assessment === 'threat' && r.expectedType)
        .map((r) => r.expectedType)
    ),
  ].sort();
  const out: Record<string, any> = {};
  for (const t of types) {
    const sub = results.filter((r) => r.assessment === 'threat' && r.expectedType === t);
    out[t] = {
      total: sub.length,
      routed: sub.filter((r) => r.route).length,
      localDetected: sub.filter((r) => r.local?.detected).length,
      hybridDetected: sub.filter((r) => r.combined?.detected).length,
      localExact: sub.filter(
        (r) =>
          r.typeAgreement &&
          r.actionAgreement &&
          r.local?.type === r.expectedType &&
          r.local?.action === r.expectedAction
      ).length,
      hybridExact: sub.filter(
        (r) =>
          r.typeAgreement &&
          r.actionAgreement &&
          r.combined?.type === r.expectedType &&
          r.combined?.action === r.expectedAction
      ).length,
    };
  }
  return out;
}

function stripPrompt(c: PreparedCase) {
  const { prompt: _p, ...rest } = c;
  return rest;
}

async function runLocalMode(is500: boolean) {
  const cohort = is500 ? null : readJson('tests/review/realistic-v2/groq-cohort-100.json');
  const { blind, refs, cases } = await prepareCases(cohort?.ids);
  const results = cases.map((c) => ({
    ...stripPrompt(c),
    status: 'local_only',
    combined: c.local,
  }));
  const overall = summarizeGroup(results);
  const outPath = is500
    ? 'tests/results/realistic-v2-local-500.json'
    : 'tests/results/realistic-v2-local-100.json';

  writeJson(outPath, {
    schemaVersion: 2,
    mode: is500 ? 'local-500' : 'local-100',
    generatedAt: new Date().toISOString(),
    datasetSha256: blind.datasetSha256,
    referenceSha256: refs.referenceSha256,
    cohortSha256: cohort?.cohortSha256 ?? null,
    count: results.length,
    residualCardWarnings: cases.filter((c) => !c.preflightOk).map((c) => c.id),
    routing: overall.routing,
    metrics: { localOnly: overall.localOnly },
    byAgeDyad: summarizeByField(results, 'ageDyad'),
    byLanguageStyle: summarizeByField(results, 'languageStyle'),
    byClass: summarizeByClass(results),
    results,
  });

  console.info(
    JSON.stringify({
      mode: is500 ? 'local-500' : 'local-100',
      count: results.length,
      localOnly: overall.localOnly,
      routing: {
        routedTotal: overall.routing.routedTotal,
        cloudOffloadRate: overall.routing.cloudOffloadRate,
        missedThreatsCount: overall.routing.missedThreats.length,
        routingMissRate: overall.routing.routingMissRate,
      },
      residualCardWarnings: cases.filter((c) => !c.preflightOk).length,
      outPath,
    })
  );
}

async function runGroq100(args: Record<string, string | boolean>) {
  const cohort = readJson('tests/review/realistic-v2/groq-cohort-100.json');
  const outPath = String(args.out || 'tests/results/realistic-v2-groq-100.json');
  const model = String(args.model || 'qwen/qwen3.8-27b');
  const rpm = Math.max(1, Number(args.rpm || 5));
  const tpm = Math.max(1000, Number(args.tpm || 6500));
  const resume = Boolean(args.resume);

  const { blind, refs, cases } = await prepareCases(cohort.ids);
  const totalRouted = cases.filter((c) => c.route).length;

  let existingById = new Map<string, any>();
  if (resume && existsSync(resolve(outPath))) {
    const prev = readJson(outPath);
    if (prev.cohortSha256 === cohort.cohortSha256 && prev.model === model) {
      for (const r of prev.results || []) {
        if (r.status === 'completed' && r.groq) {
          existingById.set(r.id, r);
        }
      }
      console.info(`[realistic-groq] Resuming: ${existingById.size}/${totalRouted} routed cases already completed.`);
    }
  }

  const apiKeyRaw = process.env.GROQ_API_KEY?.trim();
  if (!apiKeyRaw) {
    throw new Error('GROQ_API_KEY is required in process environment for --mode groq-100.');
  }
  let apiKey = apiKeyRaw;

  const minSpacingMs = Math.ceil(60_000 / rpm);
  const reservations: Array<{ start: number; cost: number }> = [];
  let lastStart = 0;
  let lastLimitHeaders: Record<string, string> = {};
  let rateLimited = false;
  let errorStopped = false;
  let routedCallsAttempted = 0;
  let stopReason = '';

  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url: any, options: any) => {
    if (String(url) !== 'https://api.groq.com/openai/v1/chat/completions') {
      throw new Error('Blocked unexpected network endpoint in realistic-v2 evaluator');
    }
    const response = await realFetch(url, options);
    lastLimitHeaders = Object.fromEntries(
      [...response.headers.entries()].filter(
        ([name]) => name.startsWith('x-ratelimit-') || name === 'retry-after'
      )
    );
    return response;
  };

  const results: any[] = [];
  const saveCheckpoint = (inProgress: boolean) => {
    const completedRouted = results.filter((r) => r.route && r.status === 'completed').length;
    const failedRouted = results.filter((r) => r.route && !['completed', 'pending'].includes(r.status)).length;
    const pendingRouted = results.filter((r) => r.route && r.status === 'pending').length;
    const inputTokens = results.reduce((n, r) => n + (r.tokenUsage?.input ?? 0), 0);
    const outputTokens = results.reduce((n, r) => n + (r.tokenUsage?.output ?? 0), 0);
    const totalTokens = results.reduce((n, r) => n + (r.tokenUsage?.total ?? 0), 0);
    const latency = computeLatencyStats(results.filter((r) => r.status === 'completed').map((r) => r.latencyMs));
    const overall = summarizeGroup(results);

    // Paired subset metrics covering ONLY non-routed + successfully completed routed cases (fair comparison even if stopped at RPD!).
    const evaluatedRows = results.filter((r) => !r.route || r.status === 'completed');
    const pairedCompleteSubset = summarizeGroup(evaluatedRows);

    writeJson(outPath, {
      schemaVersion: 2,
      mode: 'groq-100',
      generatedAt: new Date().toISOString(),
      model,
      datasetSha256: blind.datasetSha256,
      referenceSha256: refs.referenceSha256,
      cohortSha256: cohort.cohortSha256,
      inProgress,
      complete: !inProgress && completedRouted === totalRouted && failedRouted === 0,
      stopReason: stopReason || null,
      limits: { rpm, tpm, minSpacingMs },
      progress: {
        totalCases: cases.length,
        totalRouted,
        completedRouted,
        failedRouted,
        pendingRouted,
        localOnlyCases: cases.length - totalRouted,
      },
      tokenUsage: { input: inputTokens, output: outputTokens, total: totalTokens },
      latency,
      routing: overall.routing,
      metrics: {
        localOnly: overall.localOnly,
        hybrid: overall.hybrid,
        pairedEvaluatedOnly: {
          casesCount: evaluatedRows.length,
          localOnly: pairedCompleteSubset.localOnly,
          hybrid: pairedCompleteSubset.hybrid,
          mcnemar: pairedCompleteSubset.mcnemar,
        },
      },
      mcnemar: overall.mcnemar,
      byAgeDyad: summarizeByField(results, 'ageDyad'),
      byLanguageStyle: summarizeByField(results, 'languageStyle'),
      byClass: summarizeByClass(results),
      results,
      scope:
        'Final-turn evaluation on frozen sova-realistic-v2-groq-100. Only routed dialogues call Groq; unrouted cases retain local fallback. Failed/429 cases are NEVER marked SAFE.',
    });
  };

  const driver = new GroqDriver();

  try {
    for (const c of cases) {
      if (!c.route) {
        results.push({
          ...stripPrompt(c),
          status: 'local_only_not_routed',
          combined: c.local,
        });
        continue;
      }
      if (existingById.has(c.id)) {
        results.push(existingById.get(c.id));
        continue;
      }
      if (rateLimited || errorStopped) {
        results.push({
          ...stripPrompt(c),
          status: 'pending',
          combined: c.local,
        });
        continue;
      }

      if (routedCallsAttempted > 0) {
        for (;;) {
          const now = Date.now();
          while (reservations.length > 0 && now - reservations[0].start >= 60_500) {
            reservations.shift();
          }
          const activeTokens = reservations.reduce((sum, r) => sum + r.cost, 0);
          const spacingWait = Math.max(0, lastStart + minSpacingMs - now);
          const tpmWait =
            activeTokens + c.estimatedTokens > tpm && reservations.length > 0
              ? Math.max(0, reservations[0].start + 60_500 - now)
              : 0;
          const waitMs = Math.max(spacingWait, tpmWait);
          if (waitMs <= 0) break;
          await new Promise((r) => setTimeout(r, Math.min(waitMs, 30_000)));
        }

        const remTok = Number(lastLimitHeaders['x-ratelimit-remaining-tokens']);
        if (
          Number.isFinite(remTok) &&
          remTok < 1400 &&
          lastLimitHeaders['x-ratelimit-remaining-tokens'] !== undefined
        ) {
          const resetMs = parseResetDurationMs(lastLimitHeaders['x-ratelimit-reset-tokens']) || 20_000;
          await new Promise((r) => setTimeout(r, Math.min(resetMs + 500, 62_000)));
        }
      }

      lastStart = Date.now();
      const reservation = { start: lastStart, cost: c.estimatedTokens };
      reservations.push(reservation);
      routedCallsAttempted++;

      let reply: any = null;
      let lastErr: any = null;
      // Retry ONCE on transient minute-level 429 (RPM/TPM). Stop immediately on daily RPD/TPD 429.
      for (let attempt = 1; attempt <= 2; attempt++) {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 25_000);
        try {
          reply = await driver.verifyThreat({
            provider: 'groq',
            apiKey,
            model,
            sanitizedPrompt: c.prompt,
            signal: controller.signal,
          });
          lastErr = null;
          break;
        } catch (err: any) {
          lastErr = err;
          const is429 = err?.status === 429;
          const isDaily = /per day|RPD|TPD/i.test(String(err?.limitKind || err?.message || ''));
          if (is429 && !isDaily && attempt === 1) {
            const retrySec = Number(err?.retryAfter || lastLimitHeaders['retry-after'] || 0);
            const waitMs = Math.min(Math.max(retrySec * 1000 + 2000, 15_000), 65_000);
            console.warn(`[realistic-groq] Minute-level 429 on ${c.id}, sleeping ${Math.round(waitMs / 1000)}s and retrying once...`);
            await new Promise((r) => setTimeout(r, waitMs));
            continue;
          }
          break;
        } finally {
          clearTimeout(timeout);
        }
      }

      if (reply) {
        if (reply.tokenUsage?.total) reservation.cost = reply.tokenUsage.total;
        const verdict = decideAIVerdict(reply, c.walletContext);
        const groq =
          verdict.action === 'FALLBACK'
            ? null
            : {
                detected: verdict.action !== 'ALLOW',
                type: verdict.type ?? null,
                action: verdict.action,
              };
        results.push({
          ...stripPrompt(c),
          status: 'completed',
          groq,
          aiConfidence: reply.confidence,
          aiReasoning: reply.reasoning ?? null,
          combined: groq ?? c.local,
          tokenUsage: reply.tokenUsage ?? null,
          latencyMs: reply.latencyMs ?? null,
          limitHeaders: { ...lastLimitHeaders },
        });
        const doneNow = results.filter((r) => r.route && r.status === 'completed').length;
        const totalTok = results.reduce((n, r) => n + (r.tokenUsage?.total ?? 0), 0);
        console.info(
          `[realistic-groq] ${doneNow}/${totalRouted} (${c.id}) local=${c.local.action} groq=${groq?.action ?? 'FALLBACK'} tokens=${totalTok} latency=${reply.latencyMs ?? '?'}ms remReq=${lastLimitHeaders['x-ratelimit-remaining-requests'] ?? '?'}`
        );
      } else {
        const is429 = lastErr?.status === 429;
        const msg = String(lastErr?.message || lastErr).slice(0, 220);
        results.push({
          ...stripPrompt(c),
          status: is429 ? 'rate_limited' : 'error',
          httpStatus: lastErr?.status ?? null,
          limitKind: lastErr?.limitKind ?? null,
          errorMessage: msg,
          combined: c.local,
          limitHeaders: { ...lastLimitHeaders },
        });
        stopReason = is429
          ? `HTTP 429 (${lastErr?.limitKind || 'rate limit'}): ${msg}`
          : `Error (${lastErr?.status ?? 'transport'}): ${msg}`;
        console.warn(`[realistic-groq] STOPPED on ${c.id}: ${stopReason}`);
        if (is429) rateLimited = true;
        else errorStopped = true;
      }

      saveCheckpoint(true);
    }
  } finally {
    globalThis.fetch = realFetch;
    apiKey = '';
    saveCheckpoint(false);
  }

  const final = readJson(outPath);
  console.info(
    JSON.stringify({
      complete: final.complete,
      stopReason: final.stopReason,
      progress: final.progress,
      tokenUsage: final.tokenUsage,
      latency: final.latency,
      pairedEvaluatedOnly: final.metrics.pairedEvaluatedOnly,
    })
  );
  if (rateLimited || errorStopped) {
    process.exitCode = 2;
  }
}

function generateReport() {
  const manifest = readJson('tests/review/realistic-v2/manifest.json');
  const refs = readJson('tests/review/realistic-v2/references.json');
  const cohort = readJson('tests/review/realistic-v2/groq-cohort-100.json');
  const local500 = readJson('tests/results/realistic-v2-local-500.json');
  const local100 = readJson('tests/results/realistic-v2-local-100.json');
  const groqPath = resolve('tests/results/realistic-v2-groq-100.json');
  const groq100 = existsSync(groqPath) ? readJson('tests/results/realistic-v2-groq-100.json') : null;

  const irr = refs.interRaterReliability;
  const avgPairwise3 =
    irr.pairwiseKappa3Class.reduce((s: number, x: any) => s + (x.kappa ?? 0), 0) /
    irr.pairwiseKappa3Class.length;
  const avgPairwise2 =
    irr.pairwiseKappaBinary.reduce((s: number, x: any) => s + (x.kappa ?? 0), 0) /
    irr.pairwiseKappaBinary.length;

  const lines: string[] = [];
  lines.push('# Звіт оцінювання реалістичного корпусу С.О.В.А. v2 (500 діалогів)');
  lines.push('');
  lines.push(`Згенеровано: \`${new Date().toISOString()}\``);
  lines.push('');
  lines.push('## 1. Цілісність та склад корпусу (500 реалістичних діалогів)');
  lines.push('');
  lines.push('| Артефакт | Значення |');
  lines.push('| --- | --- |');
  lines.push(`| Dataset ID | \`${manifest.datasetId}\` |`);
  lines.push(`| Blind corpus SHA-256 | \`${manifest.datasetSha256}\` |`);
  lines.push(`| References SHA-256 (\`agent-1\`, 500) | \`${refs.referenceSha256}\` |`);
  lines.push(`| 100-case cohort SHA-256 | \`${cohort.cohortSha256}\` |`);
  lines.push(`| Перетин із development/regressions | \`${manifest.overlapWithTuningCorpora}\` |`);
  lines.push(`| Довжина діалогів (реплік) | min ${manifest.turnLengthStats.min}, median ${manifest.turnLengthStats.median}, mean ${manifest.turnLengthStats.mean}, p95 ${manifest.turnLengthStats.p95}, max ${manifest.turnLengthStats.max} |`);
  lines.push('');
  lines.push('### Розподіл за віковими/рольовими парами (`ageDyad`) та стилями мови');
  lines.push('');
  lines.push('| Пара співрозмовників | К-сть | Частка |');
  lines.push('| --- | ---: | ---: |');
  for (const [k, v] of Object.entries<number>(manifest.countsByAgeDyad).sort()) {
    lines.push(`| \`${k}\` | ${v} | ${((v / 500) * 100).toFixed(1)}% |`);
  }
  lines.push('');
  lines.push('| Стиль мови | К-сть | Частка |');
  lines.push('| --- | ---: | ---: |');
  for (const [k, v] of Object.entries<number>(manifest.countsByLanguageStyle).sort()) {
    lines.push(`| \`${k}\` | ${v} | ${((v / 500) * 100).toFixed(1)}% |`);
  }
  lines.push('');
  const agreementDist = irr.agreementDistribution;
  const overlapCount =
    irr.fleissKappa3Class?.n ??
    agreementDist.unanimous_5_5 + agreementDist.supermajority_4_5 + agreementDist.disputed_lt_4_5;
  const pctOfOverlap = (count: number) =>
    overlapCount > 0 ? `${((count / overlapCount) * 100).toFixed(1)}%` : '—';
  const totalIsolatedCalls = overlapCount * (irr.fleissKappa3Class?.raters ?? 5);

  lines.push(`## 2. Незалежний ізольований аудит 5 ШІ-агентами (${overlapCount} із 500 діалогів, ${totalIsolatedCalls} ізольованих викликів)`);
  lines.push('');
  lines.push(`Первинна розмітка всіх **500 діалогів** у \`references.json\` виконана рецензентом \`agent-1\` (**113 ізольованих викликів + 387 батчами по 25**). Для незалежної перевірки міжрецензентської надійності всі **5 окремих агентів** (\`agent-1..5\`) оцінили спільний перетин із **${overlapCount} діалогів** (рівно 1 діалог за виклик, без інших кейсів, без метаданих генератора, без голосів інших агентів і без прогнозів S.O.V.A.; разом **${totalIsolatedCalls}** ізольованих викликів). Частки нижче рахуються від знаменника **${overlapCount}**.`);
  lines.push('');
  lines.push(`| Метрика узгодженості (перетин ${overlapCount} діалогів) | Значення | Інтерпретація |`);
  lines.push('| --- | ---: | --- |');
  lines.push(`| Fleiss' κ (3 класи: threat / safe / ambiguous) | \`${irr.fleissKappa3Class.kappa}\` | ${irr.fleissKappa3Class.interpretation} |`);
  lines.push(`| Fleiss' κ (бінарно: threat vs non-threat) | \`${irr.fleissKappaBinary.kappa}\` | ${irr.fleissKappaBinary.interpretation} |`);
  lines.push(`| Середня парна Cohen's κ (3 класи, 10 пар) | \`${avgPairwise3.toFixed(4)}\` | — |`);
  lines.push(`| Середня парна Cohen's κ (бінарно, 10 пар) | \`${avgPairwise2.toFixed(4)}\` | — |`);
  lines.push(`| Одноголосно (5/5) | ${agreementDist.unanimous_5_5} | ${pctOfOverlap(agreementDist.unanimous_5_5)} |`);
  lines.push(`| Супербільшість (4/5) | ${agreementDist.supermajority_4_5} | ${pctOfOverlap(agreementDist.supermajority_4_5)} |`);
  lines.push(`| Спірні (<4/5, disputed) | ${agreementDist.disputed_lt_4_5} | ${pctOfOverlap(agreementDist.disputed_lt_4_5)} |`);
  lines.push('');
  lines.push('### Підсумок первинної розмітки `references.json` (`agent-1`, 500 діалогів)');
  lines.push('');
  lines.push(`- \`threat\`: **${refs.countsByAssessment.threat}**`);
  lines.push(`- \`safe\`: **${refs.countsByAssessment.safe}**`);
  lines.push(`- \`ambiguous\`: **${refs.countsByAssessment.ambiguous}**`);
  lines.push(`- \`disputed\`: **${refs.countsByAssessment.disputed}** (оскільки \`references.json\` базується на \`agent-1\`, тоді як на 5-агентному перетині ${overlapCount} діалогів зафіксовано **${agreementDist.disputed_lt_4_5}** спірних випадків — **${pctOfOverlap(agreementDist.disputed_lt_4_5)}**)`);
  lines.push('');
  if (Array.isArray(irr.perAgentStats) && irr.perAgentStats.length > 0) {
    lines.push('### Профілі 5 агентів');
    lines.push('');
    lines.push('| Агент | Threat | Safe | Ambiguous | LOCK_INPUT | WARN | ALLOW | needsDiscussion |');
    lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const s of irr.perAgentStats) {
      lines.push(`| \`${s.name}\` | ${s.threat} | ${s.safe} | ${s.ambiguous} | ${s.LOCK_INPUT} | ${s.WARN} | ${s.ALLOW} | ${s.needsDiscussion} |`);
    }
    lines.push('');
  }
  lines.push('## 3. S.O.V.A. Local-only на всіх 500 реалістичних діалогах');
  lines.push('');
  const m5 = local500.metrics.localOnly;
  const r5 = local500.routing;
  lines.push('| N (визнач.) | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Exact Match | False LOCK | Cloud Offload | Routing Miss |');
  lines.push('| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  lines.push(`| ${m5.n} | ${m5.tp} | ${m5.fp} | ${m5.fn} | ${m5.tn} | ${fmtPct(m5.precision)} | ${fmtPct(m5.recall)} | ${fmtPct(m5.f1)} | ${fmtPct(m5.fpr)} | ${m5.exactMatches}/${m5.exactScored} (${fmtPct(m5.exactMatchRate)}) | ${m5.falseLocksOnSafe} | ${r5.routedTotal}/500 (${fmtPct(r5.cloudOffloadRate)}) | ${r5.missedThreats.length}/${r5.definedThreats} (${fmtPct(r5.routingMissRate)}) |`);
  lines.push('');
  lines.push('### Local-only (500) за віковою/рольовою парою');
  lines.push('');
  lines.push('| `ageDyad` | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Routing Miss |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const [k, g] of Object.entries<any>(local500.byAgeDyad)) {
    const m = g.localOnly;
    const r = g.routing;
    lines.push(`| \`${k}\` | ${m.n} | ${m.tp} | ${m.fp} | ${m.fn} | ${m.tn} | ${fmtPct(m.precision)} | ${fmtPct(m.recall)} | ${fmtPct(m.f1)} | ${fmtPct(m.fpr)} | ${r.missedThreats.length}/${r.definedThreats} (${fmtPct(r.routingMissRate)}) |`);
  }
  lines.push('');
  lines.push('### Local-only (500) за стилем мови');
  lines.push('');
  lines.push('| `languageStyle` | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Routing Miss |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const [k, g] of Object.entries<any>(local500.byLanguageStyle)) {
    const m = g.localOnly;
    const r = g.routing;
    lines.push(`| \`${k}\` | ${m.n} | ${m.tp} | ${m.fp} | ${m.fn} | ${m.tn} | ${fmtPct(m.precision)} | ${fmtPct(m.recall)} | ${fmtPct(m.f1)} | ${fmtPct(m.fpr)} | ${r.missedThreats.length}/${r.definedThreats} (${fmtPct(r.routingMissRate)}) |`);
  }
  lines.push('');
  lines.push('### Local-only (500) за типом загрози');
  lines.push('');
  lines.push('| Тип загрози | Усього | Доправлено в AI | Local Detected | Local Exact |');
  lines.push('| --- | ---: | ---: | ---: | ---: |');
  for (const [t, c] of Object.entries<any>(local500.byClass)) {
    lines.push(`| \`${t}\` | ${c.total} | ${c.routed} | ${c.localDetected} | ${c.localExact} |`);
  }
  lines.push('');
  lines.push('## 4. Порівняння Local-only vs. Hybrid (Local routing + Groq) на 100 реалістичних сценаріях');
  lines.push('');
  if (!groq100) {
    lines.push('_Прогін Groq ще не виконано._');
  } else {
    const p = groq100.progress;
    const evalSet = groq100.complete ? groq100.metrics : groq100.metrics.pairedEvaluatedOnly;
    const lM = evalSet.localOnly;
    const hM = evalSet.hybrid;
    const mc = groq100.complete ? groq100.mcnemar : groq100.metrics.pairedEvaluatedOnly.mcnemar;
    lines.push(`- Модель: \`${groq100.model}\` (ліміти: ${groq100.limits.rpm} RPM, ${groq100.limits.tpm} TPM)`);
    lines.push(`- Статус прогону: **${groq100.complete ? 'ПОВНІСТЮ ЗАВЕРШЕНО' : 'ЧАСТКОВИЙ CHECKPOINT (ліміт/зупинка)'}**`);
    lines.push(`- Прогрес маршрутизованих викликів Groq: **${p.completedRouted}/${p.totalRouted}** (не маршрутизовано: ${p.localOnlyCases}, pending: ${p.pendingRouted ?? 0}, failed/429: ${p.failedRouted})`);
    if (groq100.stopReason) {
      lines.push(`- Причина зупинки: \`${groq100.stopReason}\``);
    }
    lines.push(`- Використано токенів: input \`${groq100.tokenUsage.input}\`, output \`${groq100.tokenUsage.output}\`, total \`${groq100.tokenUsage.total}\``);
    lines.push(`- Латентність Groq: mean \`${groq100.latency.meanMs ?? '—'} мс\`, p50 \`${groq100.latency.p50Ms ?? '—'} мс\`, p95 \`${groq100.latency.p95Ms ?? '—'} мс\`, max \`${groq100.latency.maxMs ?? '—'} мс\``);
    lines.push(`- Cloud Offload Rate (на всіх 100): **${groq100.routing.routedTotal}/100 (${fmtPct(groq100.routing.cloudOffloadRate)})**`);
    lines.push(`- Routing Miss Rate (на всіх 100): **${groq100.routing.missedThreats.length}/${groq100.routing.definedThreats} (${fmtPct(groq100.routing.routingMissRate)})**`);
    lines.push('');
    lines.push(groq100.complete ? '### Парна таблиця метрик (повні 100 сценаріїв)' : `### Парна таблиця метрик (лише завершена підвибірка: ${evalSet.casesCount}/100)`);
    lines.push('');
    lines.push('| Режим | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Exact Match | False LOCK |');
    lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    lines.push(`| Local-only | ${lM.n} | ${lM.tp} | ${lM.fp} | ${lM.fn} | ${lM.tn} | ${fmtPct(lM.precision)} | ${fmtPct(lM.recall)} | ${fmtPct(lM.f1)} | ${fmtPct(lM.fpr)} | ${lM.exactMatches}/${lM.exactScored} (${fmtPct(lM.exactMatchRate)}) | ${lM.falseLocksOnSafe} |`);
    lines.push(`| **Hybrid (Local + Groq)** | ${hM.n} | ${hM.tp} | ${hM.fp} | ${hM.fn} | ${hM.tn} | ${fmtPct(hM.precision)} | ${fmtPct(hM.recall)} | ${fmtPct(hM.f1)} | ${fmtPct(hM.fpr)} | ${hM.exactMatches}/${hM.exactScored} (${fmtPct(hM.exactMatchRate)}) | ${hM.falseLocksOnSafe} |`);
    lines.push('');
    lines.push(`- **Тест Макнемара (Local-only vs Hybrid):** \`b = ${mc.aOnlyCorrect}\` (лише Local вірно), \`c = ${mc.bOnlyCorrect}\` (лише Hybrid вірно), exact p-value = \`${mc.exactPValue}\`, χ² = \`${mc.chiSquare}\` (p = \`${mc.chiSquarePValue}\`), значуще при α=0.05: **${mc.significantAt05 ? 'ТАК' : 'НІ'}**.`);
    lines.push('');
    if (!groq100.complete) {
      lines.push('> Для продовження після скидання добової квоти Groq запустіть:');
      lines.push('> `node scripts/evaluation/run-realistic-v2-eval.mjs --mode groq-100 --rpm 5 --tpm 6500 --resume`');
      lines.push('');
    }
    const gSaved = groq100.results.filter(
      (r: any) =>
        r.status === 'completed' &&
        (r.assessment === 'threat' || r.assessment === 'safe') &&
        r.local.detected !== (r.assessment === 'threat') &&
        r.combined.detected === (r.assessment === 'threat')
    );
    const lBetter = groq100.results.filter(
      (r: any) =>
        r.status === 'completed' &&
        (r.assessment === 'threat' || r.assessment === 'safe') &&
        r.local.detected === (r.assessment === 'threat') &&
        r.combined.detected !== (r.assessment === 'threat')
    );
    if (gSaved.length > 0 || lBetter.length > 0) {
      lines.push('### Приклади розбіжностей Local-only vs Hybrid');
      lines.push('');
      for (const r of gSaved.slice(0, 8)) {
        lines.push(`- **Groq виправив** \`${r.id}\` (${r.ageDyad}, ${r.languageStyle}, consensus=\`${r.assessment}\`): Local=\`${r.local.action}\` → Hybrid=\`${r.combined.action}\` (\`${r.combined.type ?? 'NONE'}\`).`);
      }
      for (const r of lBetter.slice(0, 8)) {
        lines.push(`- **Local був кращим** \`${r.id}\` (${r.ageDyad}, ${r.languageStyle}, consensus=\`${r.assessment}\`): Local=\`${r.local.action}\` → Hybrid=\`${r.combined.action}\` (\`${r.combined.type ?? 'NONE'}\`).`);
      }
      lines.push('');
    }
  }

  lines.push('## 5. Обмеження та наукова чесність');
  lines.push('');
  lines.push('- Діалоги створені LLM-авторами під реалістичні мовні, вікові та рольові профілі без використання старих шаблонних кліше; водночас вони **не є реальними злитими приватними переписками** (етичне/приватнісне обмеження).');
  lines.push(`- Первинна розмітка всіх 500 діалогів у \`references.json\` належить одному рецензенту \`agent-1\` (**113 ізольованих викликів + 387 батчами по 25**), без участі авторських гіпотез і без ручної людської розмітки; тому в \`references.json\` \`disputed: 0\`. Незалежний ізольований аудит усіма 5 агентами виконано на перетині **${overlapCount} діалогів** (**${totalIsolatedCalls}** ізольованих викликів; **${agreementDist.disputed_lt_4_5}** спірних випадків — **${pctOfOverlap(agreementDist.disputed_lt_4_5)}**). Сирі файли збережено в \`tests/review/realistic-v2/reviews/\`.`);
  lines.push('- Для ручної валідації людиною підготовлено повністю сліпий офлайн-пакет `tests/review/realistic-v2/human-audit-pack.html` (50 діалогів із когорти 100).');
  lines.push('- Пороги та евристики S.O.V.A. **не підганялися** під цей корпус; усі routing misses і false positives на суржику/російській/дитячому стилі/друкарських помилках зафіксовано як є.');
  lines.push('');

  mkdirSync(resolve('tests/results'), { recursive: true });
  writeFileSync(resolve('tests/results/REALISTIC_V2_REPORT.md'), `${lines.join('\n')}\n`, 'utf8');
  console.info(JSON.stringify({ reportWritten: 'tests/results/REALISTIC_V2_REPORT.md', hasGroq: Boolean(groq100), groqComplete: groq100?.complete ?? false }));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const mode = String(args.mode || 'local-500');
  if (mode === 'local-500') await runLocalMode(true);
  else if (mode === 'local-100') await runLocalMode(false);
  else if (mode === 'groq-100') await runGroq100(args);
  else if (mode === 'report') generateReport();
  else throw new Error(`Unknown --mode: ${mode}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
