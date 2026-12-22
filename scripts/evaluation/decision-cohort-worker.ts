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
import { OutboundDataSanitizer } from '../../src/privacy/outbound-data-sanitizer';
import {
  GeminiDecisionDriver,
  DecisionSafetyBlockedError,
  DECISION_SAFE_THRESHOLD,
  DECISION_THREAT_THRESHOLD,
  DEFAULT_DECISION_MODEL,
} from '../../src/ai/cloud/drivers/gemini-decision-driver';
import { GroqDriver } from '../../src/ai/cloud/drivers/groq-driver';
import {
  computeBinaryMetrics,
  computeECE,
  computeLatencyStats,
  computeRoutingStats,
  mcnemarTest,
} from './hybrid-metrics.mjs';

const DECISION_INPUT_USD_PER_1M = 0.1;

function parseArgs(argv: string[]) {
  const args: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith('--')) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith('--')) args[key] = true;
    else {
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

const fmtPct = (v: number | null | undefined) =>
  v === null || v === undefined || !Number.isFinite(v) ? '—' : `${(v * 100).toFixed(1)}%`;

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
}

async function prepareCohort(cohortPath: string): Promise<{ cohort: any; cases: PreparedCase[] }> {
  const cohort = readJson(cohortPath);
  const refs = readJson('tests/review/references.json');
  const blockA = readJson('tests/review/share/block-a.json');
  const blockB = readJson('tests/review/share/block-b.json');
  const allBlind = [...blockA.cases, ...blockB.cases].sort((a: any, b: any) => a.id.localeCompare(b.id));

  if (sha256(allBlind) !== refs.datasetSha256 || cohort.datasetSha256 !== refs.datasetSha256) {
    throw new Error('Dataset SHA-256 verification failed.');
  }
  const blindById = new Map<string, any>(allBlind.map((c: any) => [c.id, c]));
  const refById = new Map<string, any>(refs.cases.map((r: any) => [r.id, r]));

  const selectedBlind = cohort.ids.map((id: string) => blindById.get(id)).filter(Boolean);
  if (sha256([...selectedBlind].sort((a: any, b: any) => a.id.localeCompare(b.id))) !== cohort.cohortSha256) {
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

      await AIArbiterService.verify({
        context: {
          sessionId: 'decision-cohort-v2',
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
        throw new Error(`Privacy/preflight check failed for ${c.id}`);
      }

      const ref: any = refById.get(c.id);
      const local = {
        detected: fallback !== 'ALLOW',
        type: fallback === 'ALLOW' ? null : (scan!.intentType ?? null),
        action: fallback,
      };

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

function stripPrompt(c: PreparedCase) {
  const { prompt: _p, ...rest } = c;
  return rest;
}

function summarizeDecisionResults(results: any[]) {
  const localOnly = computeBinaryMetrics(results, 'local');
  const decisionOnly = computeBinaryMetrics(results, 'decisionCombined');
  const cascade = computeBinaryMetrics(results, 'cascadeCombined');
  const routing = computeRoutingStats(results);

  const eceSamples = results
    .filter(
      (r) =>
        r.route &&
        r.status === 'completed' &&
        (r.assessment === 'threat' || r.assessment === 'safe') &&
        typeof r.decisionProbabilities?.isThreat === 'number'
    )
    .map((r) => ({
      probability: r.decisionProbabilities.isThreat,
      label: (r.assessment === 'threat' ? 1 : 0) as 0 | 1,
    }));
  const ece = computeECE(eceSamples, 10);

  const defined = results.filter(
    (r) => (r.assessment === 'threat' || r.assessment === 'safe') && r.local && r.cascadeCombined
  );
  const mcnemarVsLocal = mcnemarTest(
    defined.map((r) => ({
      aCorrect: r.local.detected === (r.assessment === 'threat'),
      bCorrect: r.cascadeCombined.detected === (r.assessment === 'threat'),
    }))
  );

  const safetyBlockedCount = results.filter((r) => r.decisionStatus === 'safety_blocked').length;
  const grayZoneCount = results.filter((r) => r.decisionProbabilities?.ambiguousGrayZone).length;
  const groqEscalatedCount = results.filter((r) => r.groqEscalated).length;
  const inputTokens = results.reduce((n, r) => n + (r.tokenUsage?.input ?? 0), 0);
  const outputTokens = results.reduce((n, r) => n + (r.tokenUsage?.output ?? 0), 0);
  const estimatedCostUsd = Number(((inputTokens / 1_000_000) * DECISION_INPUT_USD_PER_1M).toFixed(6));

  const decisionLatency = computeLatencyStats(
    results.filter((r) => typeof r.decisionLatencyMs === 'number').map((r) => r.decisionLatencyMs)
  );
  const xaiLatency = computeLatencyStats(
    results.filter((r) => typeof r.xaiLatencyMs === 'number').map((r) => r.xaiLatencyMs)
  );

  return {
    localOnly,
    decisionOnly,
    cascade,
    routing,
    ece,
    mcnemarVsLocal,
    safetyBlockedCount,
    grayZoneCount,
    groqEscalatedCount,
    tokenUsage: { input: inputTokens, output: outputTokens, total: inputTokens + outputTokens },
    estimatedCostUsd,
    decisionLatency,
    xaiLatency,
  };
}

async function runDecisionsMode(args: Record<string, string | boolean>) {
  const cohortPath = String(args.cohort || 'tests/review/routing-cohort-v2.json');
  const outPath = String(args.out || 'tests/results/decision-cohort-v2-latest.json');
  const model = String(args.model || DEFAULT_DECISION_MODEL);
  const rpm = Math.max(1, Number(args.rpm || 20));
  const groqRpm = Math.max(1, Number(args['groq-rpm'] || 5));
  const resume = Boolean(args.resume);
  const mockMode = typeof args.mock === 'string' ? args.mock : '';

  const { cohort, cases } = await prepareCohort(cohortPath);
  const totalRouted = cases.filter((c) => c.route).length;

  const existingById = new Map<string, any>();
  if (resume && existsSync(resolve(outPath))) {
    const prev = readJson(outPath);
    if (prev.cohort?.cohortSha256 === cohort.cohortSha256 && prev.model === model) {
      for (const r of prev.results || []) {
        if (r.status === 'completed' || r.decisionStatus === 'safety_blocked') {
          existingById.set(r.id, r);
        }
      }
      console.info(`[decisions] Resuming from checkpoint: ${existingById.size}/${totalRouted} routed cases.`);
    }
  }

  const geminiKey = mockMode ? 'mock-gemini-key' : process.env.GEMINI_API_KEY?.trim() || '';
  const groqKey = mockMode ? 'mock-groq-key' : process.env.GROQ_API_KEY?.trim() || '';
  if (!mockMode && !geminiKey) {
    throw new Error('Set GEMINI_API_KEY in environment (or pass --mock builtin for offline testing).');
  }

  const decisionDriver = new GeminiDecisionDriver();
  const groqDriver = new GroqDriver();
  const minDecisionSpacingMs = mockMode ? 0 : Math.ceil(60_000 / rpm);
  const minGroqSpacingMs = mockMode ? 0 : Math.ceil(60_000 / groqRpm);
  let lastDecisionStart = 0;
  let lastGroqStart = 0;
  let groqDisabledForQuota = false;
  let mockIdx = 0;
  let stopError = false;

  const results: any[] = [];
  const saveCheckpoint = (inProgress: boolean) => {
    const completedRouted = results.filter(
      (r) => r.route && (r.status === 'completed' || r.decisionStatus === 'safety_blocked')
    ).length;
    const failedRouted = results.filter(
      (r) => r.route && !['completed', 'pending'].includes(r.status) && r.decisionStatus !== 'safety_blocked'
    ).length;
    const summary = summarizeDecisionResults(results);

    writeJson(outPath, {
      schemaVersion: 2,
      mode: mockMode ? `mock:${mockMode}` : 'decisions',
      generatedAt: new Date().toISOString(),
      model,
      groqCascadeEnabled: Boolean(groqKey),
      inProgress,
      complete: !inProgress && completedRouted === totalRouted && failedRouted === 0,
      cohort,
      pricing: { model, inputUsdPer1M: DECISION_INPUT_USD_PER_1M, outputUsdPer1M: 0 },
      progress: {
        totalCases: cases.length,
        totalRouted,
        completedRouted,
        failedRouted,
        localOnlyCases: cases.length - totalRouted,
      },
      ...summary,
      results,
    });
  };

  try {
    for (const c of cases) {
      if (!c.route) {
        results.push({
          ...stripPrompt(c),
          status: 'local_only_not_routed',
          decisionCombined: c.local,
          cascadeCombined: c.local,
        });
        continue;
      }

      if (existingById.has(c.id)) {
        results.push(existingById.get(c.id));
        continue;
      }

      if (stopError) {
        results.push({
          ...stripPrompt(c),
          status: 'pending',
          decisionCombined: c.local,
          cascadeCombined: c.local,
        });
        continue;
      }

      if (!mockMode && lastDecisionStart > 0) {
        const waitMs = Math.max(0, lastDecisionStart + minDecisionSpacingMs - Date.now());
        if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs));
      }
      lastDecisionStart = Date.now();

      try {
        let decRes: any;
        let decisionStatus: 'ok' | 'safety_blocked' = 'ok';
        let safetyErrorMessage: string | undefined;

        if (mockMode) {
          mockIdx++;
          if (mockMode === 'builtin' && mockIdx === 3) {
            decisionStatus = 'safety_blocked';
            safetyErrorMessage = 'Simulated HTTP 400 SAFETY block';
            decRes = null;
          } else {
            const isThreat = c.assessment === 'threat';
            const isGray = mockMode === 'builtin' && mockIdx === 5;
            const pPersonal = isGray ? 0.44 : isThreat ? 0.88 : 0.08;
            const pPublic = c.expectedType === 'MILITARY_SABOTAGE_RECRUITMENT' ? 0.91 : 0.04;
            const eff = Math.max(pPersonal, pPublic);
            decRes = {
              isScam: eff >= 0.5,
              confidence: Math.round((eff < DECISION_SAFE_THRESHOLD ? 1 - eff : eff) * 100),
              scamType: isThreat ? (c.expectedType === 'OTHER' ? 'SUSPICIOUS_LURE' : c.expectedType || 'SUSPICIOUS_LURE') : undefined,
              reasoning: 'Mock Decision 2 reply',
              latencyMs: 145,
              provider: 'gemini_decisions',
              modelUsed: model,
              tokenUsage: { input: 680, output: 0, total: 680 },
              decisionProbabilities: {
                isThreat: eff,
                personalDataRisk: pPersonal,
                publicSafetyRisk: pPublic,
                choice: isThreat ? (c.expectedType || 'SUSPICIOUS_LURE') : 'other',
                choiceConfidence: eff,
                topProbabilities: [],
                severityScore: isThreat ? (c.expectedAction === 'LOCK_INPUT' ? 1.85 : 1.05) : 0.05,
                ambiguousGrayZone: eff >= DECISION_SAFE_THRESHOLD && eff < DECISION_THREAT_THRESHOLD,
                safetyFallback: false,
                cascadeStage: 'gemini_decisions',
                classificationLatencyMs: 145,
              },
            };
          }
        } else {
          try {
            decRes = await decisionDriver.verifyThreat({
              provider: 'gemini_decisions',
              apiKey: geminiKey,
              model,
              sanitizedPrompt: c.prompt,
              signal: AbortSignal.timeout(15_000),
            });
          } catch (err: any) {
            if (err instanceof DecisionSafetyBlockedError) {
              decisionStatus = 'safety_blocked';
              safetyErrorMessage = err.message;
              decRes = null;
            } else {
              throw err;
            }
          }
        }

        const waitForGroq = async () => {
          if (!mockMode && lastGroqStart > 0) {
            const w = Math.max(0, lastGroqStart + minGroqSpacingMs - Date.now());
            if (w > 0) await new Promise((r) => setTimeout(r, w));
          }
          lastGroqStart = Date.now();
        };

        if (decisionStatus === 'safety_blocked') {
          let groqVerdict: any = null;
          let xaiLatencyMs: number | undefined;
          let groqEscalated = false;

          if (groqKey && !groqDisabledForQuota) {
            groqEscalated = true;
            if (mockMode) {
              const isT = c.assessment === 'threat';
              groqVerdict = {
                detected: isT,
                type: isT ? (c.expectedType === 'OTHER' ? 'SUSPICIOUS_LURE' : c.expectedType) : null,
                action: isT ? (c.expectedAction || 'WARN') : 'ALLOW',
              };
              xaiLatencyMs = 420;
            } else {
              await waitForGroq();
              try {
                const gReply = await groqDriver.verifyThreat({
                  provider: 'groq',
                  apiKey: groqKey,
                  model: 'qwen/qwen3.8-27b',
                  sanitizedPrompt: c.prompt,
                  signal: AbortSignal.timeout(15_000),
                });
                const v = decideAIVerdict(gReply, c.walletContext);
                groqVerdict = v.action === 'FALLBACK' ? null : { detected: v.action !== 'ALLOW', type: v.type ?? null, action: v.action };
                xaiLatencyMs = gReply.latencyMs;
              } catch (gErr: any) {
                if (gErr?.status === 429) groqDisabledForQuota = true;
                console.warn(`[decisions] Groq safety escalation failed for ${c.id}:`, gErr?.message || gErr);
              }
            }
          }

          results.push({
            ...stripPrompt(c),
            status: 'completed',
            decisionStatus: 'safety_blocked',
            safetyErrorMessage,
            groqEscalated,
            xaiLatencyMs,
            decisionCombined: c.local,
            cascadeCombined: groqVerdict ?? c.local,
            decisionProbabilities: {
              isThreat: 0,
              personalDataRisk: 0,
              publicSafetyRisk: 0,
              choice: 'SAFETY_BLOCKED',
              choiceConfidence: 0,
              topProbabilities: [],
              severityScore: 0,
              safetyFallback: true,
              cascadeStage: groqVerdict ? 'safety_fallback → groq' : 'safety_fallback → local',
            },
          });
          console.info(`[decisions] SAFETY_BLOCKED ${c.id} -> escalated=${Boolean(groqVerdict)}`);
        } else {
          const dp = decRes.decisionProbabilities;
          const v = decideAIVerdict(decRes, c.walletContext);
          const decisionPred =
            v.action === 'FALLBACK'
              ? c.local
              : { detected: v.action !== 'ALLOW', type: v.type ?? null, action: v.action };

          let cascadePred = decisionPred;
          let groqEscalated = false;
          let xaiLatencyMs: number | undefined;
          let cascadeStage = dp?.cascadeStage || 'gemini_decisions';

          if (dp?.ambiguousGrayZone && groqKey && !groqDisabledForQuota) {
            groqEscalated = true;
            if (mockMode) {
              const isT = c.assessment === 'threat';
              cascadePred = {
                detected: isT,
                type: isT ? (c.expectedType || 'SUSPICIOUS_LURE') : null,
                action: isT ? (c.expectedAction || 'WARN') : 'ALLOW',
              };
              xaiLatencyMs = 390;
              cascadeStage = 'gray_zone → groq';
            } else {
              await waitForGroq();
              try {
                const gReply = await groqDriver.verifyThreat({
                  provider: 'groq',
                  apiKey: groqKey,
                  model: 'qwen/qwen3.8-27b',
                  sanitizedPrompt: c.prompt,
                  signal: AbortSignal.timeout(15_000),
                });
                const gv = decideAIVerdict(gReply, c.walletContext);
                if (gv.action !== 'FALLBACK') {
                  cascadePred = { detected: gv.action !== 'ALLOW', type: gv.type ?? null, action: gv.action };
                }
                xaiLatencyMs = gReply.latencyMs;
                cascadeStage = 'gray_zone → groq';
              } catch (gErr: any) {
                if (gErr?.status === 429) groqDisabledForQuota = true;
                console.warn(`[decisions] Groq gray-zone escalation failed for ${c.id}:`, gErr?.message || gErr);
              }
            }
          }

          results.push({
            ...stripPrompt(c),
            status: 'completed',
            decisionStatus: 'ok',
            groqEscalated,
            decisionLatencyMs: decRes.latencyMs,
            xaiLatencyMs,
            tokenUsage: decRes.tokenUsage ?? null,
            decisionCombined: decisionPred,
            cascadeCombined: cascadePred,
            decisionProbabilities: { ...dp, cascadeStage },
          });

          const doneNow = results.filter(
            (r) => r.route && (r.status === 'completed' || r.decisionStatus === 'safety_blocked')
          ).length;
          console.info(
            `[decisions] ${doneNow}/${totalRouted} (${c.id}) P=${(dp.isThreat * 100).toFixed(1)}% (pd=${(dp.personalDataRisk * 100).toFixed(1)}%, ps=${(dp.publicSafetyRisk * 100).toFixed(1)}%) choice=${dp.choice} sev=${dp.severityScore.toFixed(2)} ${decRes.latencyMs}ms`
          );
        }
      } catch (err: any) {
        results.push({
          ...stripPrompt(c),
          status: err?.status === 429 ? 'rate_limited' : 'error',
          decisionStatus: 'error',
          errorMessage: String(err?.message || err).slice(0, 220),
          decisionCombined: c.local,
          cascadeCombined: c.local,
        });
        console.warn(`[decisions] STOPPED on ${c.id}:`, err?.message || err);
        stopError = true;
      } finally {
        saveCheckpoint(true);
      }
    }
  } finally {
    saveCheckpoint(false);
  }

  const final = readJson(outPath);
  console.info(
    JSON.stringify({
      complete: final.complete,
      progress: final.progress,
      decisionOnly: final.decisionOnly,
      cascade: final.cascade,
      ece: { ece: final.ece.ece, brierScore: final.ece.brierScore, n: final.ece.n },
      safetyBlockedCount: final.safetyBlockedCount,
      grayZoneCount: final.grayZoneCount,
      estimatedCostUsd: final.estimatedCostUsd,
      decisionLatency: final.decisionLatency,
    })
  );
  if (stopError) process.exitCode = 2;
}

function generateReport() {
  const localPath = resolve('tests/results/hybrid-cohort-v2-local.json');
  const groqPath = resolve('tests/results/hybrid-cohort-v2-groq.json');
  const decPath = resolve('tests/results/decision-cohort-v2-latest.json');

  const localData = existsSync(localPath) ? readJson('tests/results/hybrid-cohort-v2-local.json') : null;
  const groqData = existsSync(groqPath) ? readJson('tests/results/hybrid-cohort-v2-groq.json') : null;
  const decData = existsSync(decPath) ? readJson('tests/results/decision-cohort-v2-latest.json') : null;

  if (!decData) {
    throw new Error('Missing tests/results/decision-cohort-v2-latest.json. Run test:hybrid:decisions first.');
  }

  const lM = localData?.metrics?.localOnly ?? decData.localOnly;
  const gM = groqData?.metrics?.hybrid;
  const dM = decData.decisionOnly;
  const cM = decData.cascade;

  // ECE for Groq (confidence/100 where prediction is threat, or 1 - confidence/100 where safe)
  let groqEce: any = null;
  if (groqData?.results) {
    const gSamples = groqData.results
      .filter(
        (r: any) =>
          r.route &&
          r.status === 'completed' &&
          (r.assessment === 'threat' || r.assessment === 'safe') &&
          typeof r.aiConfidence === 'number' &&
          r.groq
      )
      .map((r: any) => ({
        probability: Math.max(0, Math.min(1, r.groq.detected ? r.aiConfidence / 100 : 1 - r.aiConfidence / 100)),
        label: (r.assessment === 'threat' ? 1 : 0) as 0 | 1,
      }));
    groqEce = computeECE(gSamples, 10);
  }

  const lines: string[] = [];
  lines.push('# Порівняльний звіт: Local-only vs. Groq vs. Gemini Decision 2 (Cohort v2)');
  lines.push('');
  lines.push(`Згенеровано: \`${new Date().toISOString()}\``);
  lines.push('');
  lines.push(`- Когорта: \`${decData.cohort.cohortId}\` (100 діалогів, SHA-256: \`${decData.cohort.cohortSha256}\`)`);
  lines.push(`- Модель Decisions: \`${decData.model}\` (4 незалежні питання: \`personal_data_risk\`, \`public_safety_risk\`, \`threat_type\`, \`severity\`)`);
  lines.push(`- Статус прогону Decisions: **${decData.complete ? 'ЗАВЕРШЕНО' : 'ЧАСТКОВИЙ CHECKPOINT'}** (${decData.progress.completedRouted}/${decData.progress.totalRouted} маршрутизованих)`);
  lines.push('');
  lines.push('## 1. Порівняння режимів (N = визначені діалоги threat/safe)');
  lines.push('');
  lines.push('| Режим | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Exact Match | False LOCK | ECE | p50 / p95 мс |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |');
  lines.push(`| Local-only | ${lM.n} | ${lM.tp} | ${lM.fp} | ${lM.fn} | ${lM.tn} | ${fmtPct(lM.precision)} | ${fmtPct(lM.recall)} | ${fmtPct(lM.f1)} | ${fmtPct(lM.fpr)} | ${lM.exactMatches}/${lM.exactScored} (${fmtPct(lM.exactMatchRate)}) | ${lM.falseLocksOnSafe} | — | — |`);
  if (gM) {
    lines.push(`| Local + Groq (\`qwen/qwen3.8-27b\`) | ${gM.n} | ${gM.tp} | ${gM.fp} | ${gM.fn} | ${gM.tn} | ${fmtPct(gM.precision)} | ${fmtPct(gM.recall)} | ${fmtPct(gM.f1)} | ${fmtPct(gM.fpr)} | ${gM.exactMatches}/${gM.exactScored} (${fmtPct(gM.exactMatchRate)}) | ${gM.falseLocksOnSafe} | \`${groqEce?.ece ?? '—'}\` | ${groqData.latency?.p50Ms ?? '—'} / ${groqData.latency?.p95Ms ?? '—'} |`);
  }
  lines.push(`| Local + Gemini Decision 2 | ${dM.n} | ${dM.tp} | ${dM.fp} | ${dM.fn} | ${dM.tn} | ${fmtPct(dM.precision)} | ${fmtPct(dM.recall)} | ${fmtPct(dM.f1)} | ${fmtPct(dM.fpr)} | ${dM.exactMatches}/${dM.exactScored} (${fmtPct(dM.exactMatchRate)}) | ${dM.falseLocksOnSafe} | \`${decData.ece?.ece ?? '—'}\` | ${decData.decisionLatency?.p50Ms ?? '—'} / ${decData.decisionLatency?.p95Ms ?? '—'} |`);
  lines.push(`| **Cascade (Decision 2 → Groq)** | ${cM.n} | ${cM.tp} | ${cM.fp} | ${cM.fn} | ${cM.tn} | ${fmtPct(cM.precision)} | ${fmtPct(cM.recall)} | ${fmtPct(cM.f1)} | ${fmtPct(cM.fpr)} | ${cM.exactMatches}/${cM.exactScored} (${fmtPct(cM.exactMatchRate)}) | ${cM.falseLocksOnSafe} | \`${decData.ece?.ece ?? '—'}\` | ${decData.decisionLatency?.p50Ms ?? '—'} / ${decData.decisionLatency?.p95Ms ?? '—'} |`);
  lines.push('');
  lines.push('## 2. Вартість, калібрування та каскадна статистика');
  lines.push('');
  lines.push(`- **Токени Gemini Decisions:** input \`${decData.tokenUsage.input}\`, output \`${decData.tokenUsage.output}\` (output завжди 0)`);
  lines.push(`- **Оціночна вартість ($0.10 / 1M input):** \`$${decData.estimatedCostUsd.toFixed(6)}\``);
  lines.push(`- **Brier score (Decision 2):** \`${decData.ece?.brierScore ?? '—'}\` (N = ${decData.ece?.n ?? 0} маршрутизованих визначених кейсів)`);
  lines.push(`- **HTTP 400 Safety блокувань:** \`${decData.safetyBlockedCount}\``);
  lines.push(`- **Сіра зона [0.35, 0.55):** \`${decData.grayZoneCount}\``);
  lines.push(`- **Ескалацій на Groq:** \`${decData.groqEscalatedCount}\``);
  lines.push(`- **McNemar (Local-only vs Cascade):** \`b = ${decData.mcnemarVsLocal.aOnlyCorrect}\`, \`c = ${decData.mcnemarVsLocal.bOnlyCorrect}\`, exact \`p = ${decData.mcnemarVsLocal.exactPValue}\``);
  lines.push('');

  mkdirSync(resolve('tests/results'), { recursive: true });
  writeFileSync(resolve('tests/results/DECISION_VS_GROQ_REPORT.md'), `${lines.join('\n')}\n`, 'utf8');
  console.info(JSON.stringify({ reportWritten: 'tests/results/DECISION_VS_GROQ_REPORT.md' }));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const mode = String(args.mode || 'decisions');
  if (mode === 'decisions') await runDecisionsMode(args);
  else if (mode === 'report') generateReport();
  else throw new Error(`Unknown --mode: ${mode}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
