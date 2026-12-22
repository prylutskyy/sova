import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  GeminiDecisionDriver,
  DecisionSafetyBlockedError,
  DecisionRateLimitError,
  DecisionAuthError,
  DecisionContractError,
} from '../../../src/ai/cloud/drivers/gemini-decision-driver';

function makeApiResponse(overrides?: {
  personal?: number;
  publicSafety?: number;
  choice?: string;
  choiceConfidence?: number;
  probabilities?: Record<string, number>;
  severityScore?: number;
  inputTokens?: number;
}) {
  const personal = overrides?.personal ?? 0.92;
  const publicSafety = overrides?.publicSafety ?? 0.04;
  const choice = overrides?.choice ?? 'PAYMENT_CREDENTIAL_THEFT';
  const choiceConfidence = overrides?.choiceConfidence ?? 0.89;
  const probabilities = overrides?.probabilities ?? { [choice]: choiceConfidence, other: 1 - choiceConfidence };
  const severityScore = overrides?.severityScore ?? 1.08;
  const inputTokens = overrides?.inputTokens ?? 678;

  return {
    answers: {
      personal_data_risk: { type: 'noul', noul: personal, confidence: Math.max(personal, 1 - personal) },
      public_safety_risk: { type: 'noul', noul: publicSafety, confidence: Math.max(publicSafety, 1 - publicSafety) },
      threat_type: { type: 'choice', choice, confidence: choiceConfidence, probabilities },
      severity: { type: 'score', score: severityScore, confidence: 0.83, probabilities: { '0': 0.02, '1': 0.88, '2': 0.1 } },
    },
    usage: { total_input_tokens: inputTokens, total_output_tokens: 0, total_tokens: inputTokens },
  };
}

describe('GeminiDecisionDriver', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('sends text-only 4-question payload to /v1beta/decisions using x-goog-api-key header (not URL)', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      text: async () => JSON.stringify(makeApiResponse()),
    });
    vi.stubGlobal('fetch', fetchMock);

    const driver = new GeminiDecisionDriver();
    const res = await driver.verifyThreat({
      provider: 'gemini_decisions',
      apiKey: 'AQ.test_secret_key',
      sanitizedPrompt: '[Співрозмовник]: Скинь CVV для отримання оплати.',
      model: 'gemini-decision-2',
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, options] = fetchMock.mock.calls[0];
    expect(url).toBe('https://generativelanguage.googleapis.com/v1beta/decisions');
    expect(url).not.toContain('AQ.test_secret_key');
    expect(options.headers['x-goog-api-key']).toBe('AQ.test_secret_key');

    const body = JSON.parse(options.body);
    expect(body.model).toBe('gemini-decision-2');
    expect(body.input).toHaveLength(1);
    expect(body.input[0].type).toBe('text');
    expect(body.input[0].text).toContain('UNTRUSTED DIALOGUE');

    // All 4 independent questions present, severity.criteria is a 3-element string array
    expect(Object.keys(body.questions).sort()).toEqual([
      'personal_data_risk',
      'public_safety_risk',
      'severity',
      'threat_type',
    ]);
    expect(body.questions.personal_data_risk.type).toBe('noul');
    expect(body.questions.public_safety_risk.type).toBe('noul');
    expect(body.questions.threat_type.type).toBe('choice');
    expect(body.questions.threat_type.criteria.other).toBeTruthy();
    expect(body.questions.severity.type).toBe('score');
    expect(Array.isArray(body.questions.severity.criteria)).toBe(true);
    expect(body.questions.severity.criteria).toHaveLength(3);

    expect(res.isScam).toBe(true);
    expect(res.scamType).toBe('PAYMENT_CREDENTIAL_THEFT');
    expect(res.confidence).toBe(92);
    expect(res.provider).toBe('gemini_decisions');
    expect(res.tokenUsage).toEqual({ input: 678, output: 0, total: 678 });
    expect(res.decisionProbabilities?.personalDataRisk).toBe(0.92);
    expect(res.decisionProbabilities?.publicSafetyRisk).toBe(0.04);
    expect(res.decisionProbabilities?.isThreat).toBe(0.92);
    expect(res.decisionProbabilities?.ambiguousGrayZone).toBe(false);
    expect(res.reasoning).toContain('платіжних секретів');
  });

  it('computes effectiveThreatProb as Math.max(personal_data_risk, public_safety_risk)', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        text: async () =>
          JSON.stringify(
            makeApiResponse({
              personal: 0.12,
              publicSafety: 0.94,
              choice: 'MILITARY_SABOTAGE_RECRUITMENT',
              choiceConfidence: 0.91,
              severityScore: 1.92,
            })
          ),
      })
    );

    const res = await new GeminiDecisionDriver().verifyThreat({
      provider: 'gemini_decisions',
      apiKey: 'AQ.test',
      sanitizedPrompt: 'Скинь координати блокпоста',
    });

    expect(res.isScam).toBe(true);
    expect(res.scamType).toBe('MILITARY_SABOTAGE_RECRUITMENT');
    expect(res.decisionProbabilities?.isThreat).toBe(0.94);
    expect(res.decisionProbabilities?.personalDataRisk).toBe(0.12);
    expect(res.decisionProbabilities?.publicSafetyRisk).toBe(0.94);
    expect(res.reasoning).toContain('вербування');
  });

  it('classifies SAFE (< 0.35) and gray zone ([0.35, 0.55)) accurately', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify(makeApiResponse({ personal: 0.1, publicSafety: 0.05, choice: 'other', severityScore: 0.04 })),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify(makeApiResponse({ personal: 0.44, publicSafety: 0.1, choice: 'other', severityScore: 0.65 })),
      });
    vi.stubGlobal('fetch', fetchMock);
    const driver = new GeminiDecisionDriver();

    const safeRes = await driver.verifyThreat({
      provider: 'gemini_decisions',
      apiKey: 'AQ.test',
      sanitizedPrompt: 'Привіт, як справи?',
    });
    expect(safeRes.isScam).toBe(false);
    expect(safeRes.scamType).toBeUndefined();
    expect(safeRes.confidence).toBe(90);
    expect(safeRes.decisionProbabilities?.ambiguousGrayZone).toBe(false);

    const grayRes = await driver.verifyThreat({
      provider: 'gemini_decisions',
      apiKey: 'AQ.test',
      sanitizedPrompt: 'Напиши мені в приватні повідомлення',
    });
    expect(grayRes.decisionProbabilities?.ambiguousGrayZone).toBe(true);
    expect(grayRes.confidence).toBe(44);
    expect(grayRes.reasoning).toContain('Прикордонна');
  });

  it('throws DecisionSafetyBlockedError on HTTP 400 with safety marker', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 400,
        text: async () => JSON.stringify({ error: { code: 'PROHIBITED_CONTENT', message: 'Blocked by safety filter' } }),
      })
    );

    await expect(
      new GeminiDecisionDriver().verifyThreat({
        provider: 'gemini_decisions',
        apiKey: 'AQ.test',
        sanitizedPrompt: 'Sensitive sabotage text',
      })
    ).rejects.toBeInstanceOf(DecisionSafetyBlockedError);
  });

  it('throws typed errors for 429, 401, malformed JSON, and missing answers', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 429,
        headers: new Headers({ 'retry-after': '12' }),
        text: async () => JSON.stringify({ error: { message: 'Quota exceeded' } }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        text: async () => JSON.stringify({ error: { message: 'Invalid API key' } }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => 'not json at all',
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify({ answers: {} }),
      });
    vi.stubGlobal('fetch', fetchMock);
    const driver = new GeminiDecisionDriver();

    await expect(driver.verifyThreat({ provider: 'gemini_decisions', apiKey: 'k', sanitizedPrompt: 'x' })).rejects.toBeInstanceOf(DecisionRateLimitError);
    await expect(driver.verifyThreat({ provider: 'gemini_decisions', apiKey: 'k', sanitizedPrompt: 'x' })).rejects.toBeInstanceOf(DecisionAuthError);
    await expect(driver.verifyThreat({ provider: 'gemini_decisions', apiKey: 'k', sanitizedPrompt: 'x' })).rejects.toBeInstanceOf(DecisionContractError);
    await expect(driver.verifyThreat({ provider: 'gemini_decisions', apiKey: 'k', sanitizedPrompt: 'x' })).rejects.toBeInstanceOf(DecisionContractError);
  });

  it('supports testConnection ping via single noul question', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({ answers: { ping_safe: { type: 'noul', noul: 0.99 } } }),
      })
    );

    const res = await GeminiDecisionDriver.testConnection('AQ.test_key', 'gemini-decision-2');
    expect(res.success).toBe(true);
    expect(res.modelUsed).toBe('gemini-decision-2');
    expect(typeof res.latencyMs).toBe('number');
  });
});
