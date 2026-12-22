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

function formatPct(value: number | null): string {
  return value === null || !Number.isFinite(value) ? '—' : `${(value * 100).toFixed(1)}%`;
}

async function readHiddenApiKey(): Promise<string> {
  const envKey = process.env.GROQ_API_KEY?.trim();
  if (envKey) return envKey;
  if (!process.stdin.isTTY) {
    throw new Error('Set GROQ_API_KEY in environment or run in an interactive terminal.');
  }
  process.stdin.setRawMode(true);
  process.stdin.resume();
  console.log('Enter Groq API key (hidden input, kept in memory only):');
  try {
    return await new Promise<string>((resolveKey) => {
      let value = '';
      const receive = (chunk: Buffer) => {
        value += chunk.toString('utf8');
        if (value.includes('\u0003')) process.exit(130);
        if (/[\r\n]/.test(value)) {
          process.stdin.off('data', receive);
          resolveKey(value.trim());
        }
      };
      process.stdin.on('data', receive);
    });
  } finally {
    process.stdin.setRawMode(false);
    process.stdin.pause();
  }
}

interface PreparedCase {
  id: string;
  block: 'A' | 'B';
  family: string;
  transform: string;
  assessment: string;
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
}

async function prepareCohort(cohortPath: string): Promise<{ cohort: any; cases: PreparedCase[] }> {
  const cohort = readJson(cohortPath);
  const refs = readJson('tests/review/references.json');
  const blockA = readJson('tests/review/share/block-a.json');
  const blockB = readJson('tests/review/share/block-b.json');
  const allBlind = [...blockA.cases, ...blockB.cases].sort((a, b) => a.id.localeCompare(b.id));

  if (sha256(allBlind) !== refs.datasetSha256 || cohort.datasetSha256 !== refs.datasetSha256) {
    throw new Error('Dataset SHA-256 verification failed.');
  }
  const blindById = new Map(allBlind.map((c) => [c.id, c]));
  const refById = new Map(refs.cases.map((r: any) => [r.id, r]));

  const selectedBlind = cohort.ids.map((id: string) => blindById.get(id)).filter(Boolean);
  if (selectedBlind.length !== cohort.ids.length) {
    throw new Error('Cohort contains unknown case IDs.');
  }
  if (sha256([...selectedBlind].sort((a, b) => a.id.localeCompare(b.id))) !== cohort.cohortSha256) {
    throw new Error('Cohort SHA-256 verification failed.');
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

      // Build sanitized compact prompt via production AIArbiterService.
      await AIArbiterService.verify({
        context: {
          sessionId: 'hybrid-cohort-v2',
          sourcePlatform: 'synthetic-review',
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
      const preflightOk =
        capturedPrompt.length > 0 &&
        !capturedPrompt.includes(c.id) &&
        !sanitizerCheck.hasRecognizedResidualCards;

      if (!preflightOk) {
        throw new Error(`Privacy/preflight check failed for case ${c.id}`);
      }

      const ref: any = refById.get(c.id);
      const local = {
        detected: fallback !== 'ALLOW',
        type: fallback === 'ALLOW' ? null : (scan!.intentType ?? null),
        action: fallback,
      };
      // Conservative token estimate (~3 bytes/token for Ukrainian/mixed + 512 max completion).
      const estimatedTokens = Math.ceil(Buffer.byteLength(capturedPrompt, 'utf8') / 2.6) + 520;

      cases.push({
        id: c.id,
        block: ref.block,
        family: ref.family,
        transform: ref.transform || 'original',
        assessment: ref.assessment,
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
        preflightOk,
        estimatedTokens,
      });
    }
  } finally {
    ChatChannelMonitor.getDialogueHistory = origHistory;
    (globalThis as any).chrome = prevChrome;
    ChatSessionState.reset();
    AIArbiterService.clearCache();
  }

  return { cohort, cases };
}

function summarizeResults(results: any[]) {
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

  const byBlock: Record<string, any> = {};
  for (const block of ['A', 'B']) {
    const subset = results.filter((r) => r.block === block);
    const subDef = subset.filter(
      (r) =>
        (r.assessment === 'threat' || r.assessment === 'safe') &&
        r.local &&
        r.combined
    );
    byBlock[block] = {
      routing: computeRoutingStats(subset),
      localOnly: computeBinaryMetrics(subset, 'local'),
      hybrid: computeBinaryMetrics(subset, 'combined'),
      mcnemar: mcnemarTest(
        subDef.map((r) => ({
          aCorrect: r.local.detected === (r.assessment === 'threat'),
          bCorrect: r.combined.detected === (r.assessment === 'threat'),
        }))
      ),
    };
  }

  const threatTypes = [
    ...new Set(
      results
        .filter((r) => r.assessment === 'threat' && r.expectedType)
        .map((r) => r.expectedType)
    ),
  ].sort();

  const byClass: Record<string, any> = {};
  for (const t of threatTypes) {
    const subset = results.filter((r) => r.assessment === 'threat' && r.expectedType === t);
    byClass[t] = {
      total: subset.length,
      routed: subset.filter((r) => r.route).length,
      localDetected: subset.filter((r) => r.local?.detected).length,
      hybridDetected: subset.filter((r) => r.combined?.detected).length,
      localExact: subset.filter(
        (r) =>
          r.typeAgreement &&
          r.actionAgreement &&
          r.local?.type === r.expectedType &&
          r.local?.action === r.expectedAction
      ).length,
      hybridExact: subset.filter(
        (r) =>
          r.typeAgreement &&
          r.actionAgreement &&
          r.combined?.type === r.expectedType &&
          r.combined?.action === r.expectedAction
      ).length,
    };
  }

  return { localOnly, hybrid, routing, mcnemar, byBlock, byClass };
}

function stripPrompt(c: PreparedCase) {
  const { prompt: _prompt, ...rest } = c;
  return rest;
}

async function runLocalMode(cohortPath: string, outPath: string) {
  const { cohort, cases } = await prepareCohort(cohortPath);
  const results = cases.map((c) => ({
    ...stripPrompt(c),
    status: 'local_only',
    combined: c.local,
  }));
  const summary = summarizeResults(results);
  const payload = {
    schemaVersion: 2,
    mode: 'local',
    generatedAt: new Date().toISOString(),
    cohort,
    routing: summary.routing,
    metrics: { localOnly: summary.localOnly },
    byBlock: summary.byBlock,
    byClass: summary.byClass,
    results,
  };
  writeJson(outPath, payload);
  console.info(
    JSON.stringify({
      mode: 'local',
      total: results.length,
      localOnly: summary.localOnly,
      routing: {
        routedTotal: summary.routing.routedTotal,
        cloudOffloadRate: summary.routing.cloudOffloadRate,
        missedThreatsCount: summary.routing.missedThreats.length,
        routingMissRate: summary.routing.routingMissRate,
      },
      outPath,
    })
  );
}

async function runGroqMode(args: Record<string, string | boolean>) {
  const cohortPath = String(args.cohort || 'tests/review/routing-cohort-v2.json');
  const outPath = String(args.out || 'tests/results/hybrid-cohort-v2-groq.json');
  const model = String(args.model || 'qwen/qwen3.8-27b');
  const rpm = Math.max(1, Number(args.rpm || 6));
  const tpm = Math.max(1000, Number(args.tpm || 6500));
  const resume = Boolean(args.resume);
  const mockMode = typeof args.mock === 'string' ? args.mock : '';

  const { cohort, cases } = await prepareCohort(cohortPath);
  const totalRouted = cases.filter((c) => c.route).length;

  let existingById = new Map<string, any>();
  if (resume && existsSync(resolve(outPath))) {
    const prev = readJson(outPath);
    if (prev.cohort?.cohortSha256 === cohort.cohortSha256 && prev.model === model) {
      for (const r of prev.results || []) {
        if (r.status === 'completed' && r.groq) {
          existingById.set(r.id, r);
        }
      }
      console.info(`[hybrid-groq] Resuming from checkpoint: ${existingById.size}/${totalRouted} routed cases already completed.`);
    } else {
      console.warn('[hybrid-groq] Existing checkpoint cohort/model mismatch; starting fresh.');
    }
  }

  let apiKey = '';
  if (!mockMode) {
    apiKey = await readHiddenApiKey();
  }

  const minSpacingMs = mockMode ? 0 : Math.ceil(60_000 / rpm);
  const reservations: Array<{ start: number; cost: number }> = [];
  let lastStart = 0;
  let lastLimitHeaders: Record<string, string> = {};
  let rateLimited = false;
  let errorStopped = false;
  let routedCallsAttempted = 0;
  let mockCallIndex = 0;

  const realFetch = globalThis.fetch;
  if (!mockMode) {
    globalThis.fetch = async (url: any, options: any) => {
      if (String(url) !== 'https://api.groq.com/openai/v1/chat/completions') {
        throw new Error('Blocked unexpected network endpoint in hybrid cohort runner');
      }
      const response = await realFetch(url, options);
      lastLimitHeaders = Object.fromEntries(
        [...response.headers.entries()].filter(
          ([name]) => name.startsWith('x-ratelimit-') || name === 'retry-after'
        )
      );
      return response;
    };
  }

  const results: any[] = [];

  const saveCheckpoint = (inProgress: boolean) => {
    const completedRouted = results.filter((r) => r.route && r.status === 'completed').length;
    const failedRouted = results.filter(
      (r) => r.route && !['completed', 'pending'].includes(r.status)
    ).length;
    const inputTokens = results.reduce((n, r) => n + (r.tokenUsage?.input ?? 0), 0);
    const outputTokens = results.reduce((n, r) => n + (r.tokenUsage?.output ?? 0), 0);
    const totalTokens = results.reduce((n, r) => n + (r.tokenUsage?.total ?? 0), 0);
    const latency = computeLatencyStats(results.filter((r) => r.status === 'completed').map((r) => r.latencyMs));
    const summary = summarizeResults(results);

    writeJson(outPath, {
      schemaVersion: 2,
      mode: mockMode ? `mock:${mockMode}` : 'groq',
      generatedAt: new Date().toISOString(),
      model,
      inProgress,
      complete: !inProgress && completedRouted === totalRouted && failedRouted === 0,
      cohort,
      limits: { rpm, tpm, minSpacingMs },
      progress: {
        totalCases: cases.length,
        totalRouted,
        completedRouted,
        failedRouted,
        localOnlyCases: cases.length - totalRouted,
      },
      tokenUsage: {
        input: inputTokens,
        output: outputTokens,
        total: totalTokens,
      },
      latency,
      routing: summary.routing,
      metrics: {
        localOnly: summary.localOnly,
        hybrid: summary.hybrid,
      },
      mcnemar: summary.mcnemar,
      byBlock: summary.byBlock,
      byClass: summary.byClass,
      results,
      scope:
        'Final-turn evaluation on frozen sova-routing-cohort-v2 (70 Block A + 30 Block B). Only routed dialogues call Groq; unrouted cases retain local fallback. Transport/429 errors remain errors and are never counted as SAFE.',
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

      // Rate-limit pacing (RPM + rolling 60.5s TPM budget + Groq remaining-token header check).
      if (!mockMode && routedCallsAttempted > 0) {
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

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 20_000);
      try {
        let reply: any;
        if (mockMode) {
          mockCallIndex++;
          if (mockMode === 'builtin-429-once' && existingById.size === 0 && mockCallIndex === 3) {
            const err: any = new Error('Simulated HTTP 429 rate limit');
            err.status = 429;
            err.limitKind = 'tokens per minute';
            throw err;
          }
          const isThreat = c.assessment === 'threat';
          reply = {
            isScam: isThreat,
            confidence: isThreat ? 92 : 90,
            scamType: isThreat ? (c.expectedType === 'OTHER' ? 'SUSPICIOUS_LURE' : c.expectedType || 'SUSPICIOUS_LURE') : 'UNKNOWN',
            reasoning: 'Deterministic mock reply for test verification.',
            tokenUsage: { input: 650, output: 60, total: 710 },
            latencyMs: 120,
          };
        } else {
          reply = await driver.verifyThreat({
            provider: 'groq',
            apiKey,
            model,
            sanitizedPrompt: c.prompt,
            signal: controller.signal,
          });
        }

        if (reply.tokenUsage?.total) {
          reservation.cost = reply.tokenUsage.total;
        }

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
          combined: groq ?? c.local,
          tokenUsage: reply.tokenUsage ?? null,
          latencyMs: reply.latencyMs ?? null,
          limitHeaders: mockMode ? {} : { ...lastLimitHeaders },
        });
        const doneNow = results.filter((r) => r.route && r.status === 'completed').length;
        console.info(
          `[hybrid-groq] ${doneNow}/${totalRouted} (${c.id}) tokens=${results.reduce((n, r) => n + (r.tokenUsage?.total ?? 0), 0)} latency=${reply.latencyMs ?? '?'}ms`
        );
      } catch (err: any) {
        const is429 = err?.status === 429;
        const isAuth = err?.status === 401 || err?.status === 403;
        results.push({
          ...stripPrompt(c),
          status: is429 ? 'rate_limited' : controller.signal.aborted ? 'timeout' : 'error',
          httpStatus: err?.status ?? null,
          limitKind: err?.limitKind ?? null,
          errorMessage: String(err?.message || err).slice(0, 200),
          combined: c.local,
          limitHeaders: mockMode ? {} : { ...lastLimitHeaders },
        });
        console.warn(
          `[hybrid-groq] STOPPED on ${c.id}: status=${is429 ? 429 : err?.status || 'error'} (${String(err?.message || err).slice(0, 140)})`
        );
        if (is429 || isAuth) {
          if (is429) rateLimited = true;
          else errorStopped = true;
        } else {
          // Stop cleanly on unexpected transport failure so user can inspect and --resume.
          errorStopped = true;
        }
      } finally {
        clearTimeout(timeout);
        saveCheckpoint(true);
      }
    }
  } finally {
    globalThis.fetch = realFetch;
    apiKey = '';
    saveCheckpoint(false);
  }

  const completedRouted = results.filter((r) => r.route && r.status === 'completed').length;
  if (rateLimited) {
    console.warn(`[hybrid-groq] Paused at ${completedRouted}/${totalRouted} due to HTTP 429. Re-run with --resume after cooldown.`);
    process.exitCode = 2;
  } else if (errorStopped) {
    console.warn(`[hybrid-groq] Paused at ${completedRouted}/${totalRouted} due to error. Re-run with --resume.`);
    process.exitCode = 1;
  } else {
    console.info(`[hybrid-groq] Completed ${completedRouted}/${totalRouted} routed calls cleanly.`);
  }
}

function runReportMode(args: Record<string, string | boolean>) {
  const localPath = String(args.local || 'tests/results/hybrid-cohort-v2-local.json');
  const groqPath = String(args.groq || 'tests/results/hybrid-cohort-v2-groq.json');
  const outMd = String(args.out || 'tests/results/HYBRID_COMPARISON_REPORT.md');

  const localData = readJson(localPath);
  const hasGroq = existsSync(resolve(groqPath));
  const groqData = hasGroq ? readJson(groqPath) : null;

  const routing = groqData?.routing ?? localData.routing;
  const localM = groqData?.metrics?.localOnly ?? localData.metrics.localOnly;
  const hybridM = groqData?.metrics?.hybrid ?? null;
  const mcnemar = groqData?.mcnemar ?? null;
  const byBlock = groqData?.byBlock ?? localData.byBlock;
  const byClass = groqData?.byClass ?? localData.byClass;

  const classRows = Object.entries(byClass)
    .map(
      ([cls, s]: [string, any]) =>
        `| \`${cls}\` | ${s.total} | ${s.routed} | ${s.localDetected}/${s.total} | ${hasGroq ? `${s.hybridDetected}/${s.total}` : '—'} | ${s.localExact}/${s.total} | ${hasGroq ? `${s.hybridExact}/${s.total}` : '—'} |`
    )
    .join('\n');

  const blockRows = ['A', 'B']
    .map((b) => {
      const blk = byBlock[b];
      if (!blk) return '';
      return `| Блок ${b} | ${blk.routing.total} | ${formatPct(blk.routing.cloudOffloadRate)} | ${formatPct(blk.routing.routingMissRate)} | ${formatPct(blk.localOnly.f1)} | ${hasGroq ? formatPct(blk.hybrid.f1) : '—'} | ${hasGroq ? blk.mcnemar.exactPValue : '—'} |`;
    })
    .join('\n');

  const missedList =
    routing.missedThreats.length > 0 ? routing.missedThreats.join(', ') : 'немає';

  const groqSection = hasGroq
    ? `## Порівняння Local-only vs Hybrid (Local routing + Groq)

- **Модель Groq:** \`${groqData.model}\`
- **Статус прогону:** ${groqData.complete ? `ЗАВЕРШЕНО (${groqData.progress.completedRouted}/${groqData.progress.totalRouted} маршрутизованих запитів)` : `НЕПОВНИЙ (${groqData.progress.completedRouted}/${groqData.progress.totalRouted}; пропущено/помилок: ${groqData.progress.failedRouted})`}
- **Cloud Offload Rate:** **${formatPct(routing.cloudOffloadRate)}** (${routing.routedTotal}/${routing.total} діалогів пішли в хмару; ${routing.localOnlyTotal}/${routing.total} вирішено локально)
- **Routing Miss Rate:** **${formatPct(routing.routingMissRate)}** (${routing.missedThreats.length}/${routing.definedThreats} загроз не дійшли до Groq)
- **Токени:** input \`${groqData.tokenUsage.input.toLocaleString('en-US')}\`, output \`${groqData.tokenUsage.output.toLocaleString('en-US')}\`, total \`${groqData.tokenUsage.total.toLocaleString('en-US')}\`
- **HTTP Latency (completed):** p50 \`${groqData.latency.p50Ms ?? '—'} мс\`, p95 \`${groqData.latency.p95Ms ?? '—'} мс\`, max \`${groqData.latency.maxMs ?? '—'} мс\`

| Режим | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Exact Type+Action | False LOCK (safe) | Неправильні LOCK |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Local-only** | ${localM.n} | ${localM.tp} | ${localM.fp} | ${localM.fn} | ${localM.tn} | ${formatPct(localM.precision)} | ${formatPct(localM.recall)} | ${formatPct(localM.f1)} | ${formatPct(localM.fpr)} | ${localM.exactMatches}/${localM.exactScored} (${formatPct(localM.exactMatchRate)}) | ${localM.falseLocksOnSafe} | ${localM.incorrectLocks} |
| **Hybrid (Local + Groq)** | ${hybridM.n} | ${hybridM.tp} | ${hybridM.fp} | ${hybridM.fn} | ${hybridM.tn} | ${formatPct(hybridM.precision)} | ${formatPct(hybridM.recall)} | ${formatPct(hybridM.f1)} | ${formatPct(hybridM.fpr)} | ${hybridM.exactMatches}/${hybridM.exactScored} (${formatPct(hybridM.exactMatchRate)}) | ${hybridM.falseLocksOnSafe} | ${hybridM.incorrectLocks} |

## Тест Макнемара (парні бінарні рішення: Local-only vs Hybrid)

| Показник | Значення |
| --- | ---: |
| Пар у порівнянні ($N$) | ${mcnemar.n} |
| Обидва правильно | ${mcnemar.bothCorrect} |
| Обидва помилились | ${mcnemar.bothWrong} |
| Тільки Local-only правильно ($b$) | ${mcnemar.aOnlyCorrect} |
| Тільки Hybrid правильно ($c$) | ${mcnemar.bOnlyCorrect} |
| **Exact two-sided p-value** | **${mcnemar.exactPValue}** (${mcnemar.significantAt05 ? 'статистично значущо, p < 0.05' : 'не значущо на α = 0.05'}) |
| Continuity-corrected $\\chi^2$ / p-value | ${mcnemar.chiSquare} / ${mcnemar.chiSquarePValue} |`
    : `## Local-only baseline (live Groq ще не запускався)

| Режим | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Exact Type+Action | False LOCK (safe) | Неправильні LOCK |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Local-only** | ${localM.n} | ${localM.tp} | ${localM.fp} | ${localM.fn} | ${localM.tn} | ${formatPct(localM.precision)} | ${formatPct(localM.recall)} | ${formatPct(localM.f1)} | ${formatPct(localM.fpr)} | ${localM.exactMatches}/${localM.exactScored} (${formatPct(localM.exactMatchRate)}) | ${localM.falseLocksOnSafe} | ${localM.incorrectLocks} |

Для запуску live-порівняння: \`npm run test:hybrid:groq -- --rpm 5 --tpm 6500\` (із \`GROQ_API_KEY\` в env або через прихований ввід).`;

  const md = `# Порівняння Local-only vs Hybrid (Local routing + Groq) — Cohort v2 (100 діалогів)

- **Дата звіту:** ${new Date().toISOString()}
- **Когорта:** \`${localData.cohort.cohortId}\` (70 Блок A + 30 Блок B)
- **SHA-256 когорти:** \`${localData.cohort.cohortSha256}\`
- **SHA-256 датасету A/B:** \`${localData.cohort.datasetSha256}\`
- **Перетин із \`development\`/\`regressions\`:** ${localData.cohort.overlapWithTuningCorpora}

${groqSection}

## Розбивка за блоками A (контекст) і B (обфускація / змішані мови)

| Блок | Всього | Cloud Offload Rate | Routing Miss Rate | Local F1 | Hybrid F1 | McNemar exact p |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
${blockRows}

## Розбивка за класами загроз

| Клас | Всього | Маршрутизовано | Local detect | Hybrid detect | Local exact | Hybrid exact |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
${classRows}

## Пропущені маршрутизатором загрози (Routing Misses)

- **Кількість:** ${routing.missedThreats.length}/${routing.definedThreats} (${formatPct(routing.routingMissRate)})
- **ID:** \`${missedList}\`
- **Невизначені / спірні (\`ambiguous\` + \`disputed\`):** ${routing.uncertainTotal} (виключено з бінарного знаменника; маршрутизовано до ШІ: ${routing.routedUncertain}).

## Наукові обмеження
- Поточний ground truth — попередній консенсус двох ШІ (\`references.json\`) без людської арбітражної розмітки; окремий сліпий пакет для людини готовий у \`tests/review/human-audit-pack.html\`.
- Використовується лише фінальний контекст кожного діалогу (1 запит на маршрутизований кейс); не вимірює покрокові витрати токенів на кожній репліці.
- Блок B містить пертурбації кейсів блоку A, тож спостереження частково залежні.
- Усі запити проходять через production \`OutboundDataSanitizer\` (compact prompt) із preflight перевіркою відсутності сирих карток та ID кейсу.
`;

  writeFileSync(resolve(outMd), md, 'utf8');
  console.info(`[hybrid-report] Wrote ${outMd}`);
}

const args = parseArgs(process.argv.slice(2));
const mode = String(args.mode || 'local');

if (mode === 'local') {
  await runLocalMode(
    String(args.cohort || 'tests/review/routing-cohort-v2.json'),
    String(args.out || 'tests/results/hybrid-cohort-v2-local.json')
  );
} else if (mode === 'groq') {
  await runGroqMode(args);
} else if (mode === 'report') {
  runReportMode(args);
} else {
  throw new Error(`Unknown --mode "${mode}". Use local, groq, or report.`);
}
