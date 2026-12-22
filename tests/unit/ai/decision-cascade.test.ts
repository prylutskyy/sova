import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { CloudLLMDispatcher } from '../../../src/ai/cloud/cloud-llm-dispatcher';
import { SecureKeyStore } from '../../../src/core/secure-key-store';

function decisionPayload(personal: number, publicSafety: number, choice: string, severity = 1.05) {
  return {
    answers: {
      personal_data_risk: { type: 'noul', noul: personal, confidence: Math.max(personal, 1 - personal) },
      public_safety_risk: { type: 'noul', noul: publicSafety, confidence: Math.max(publicSafety, 1 - publicSafety) },
      threat_type: { type: 'choice', choice, confidence: 0.9, probabilities: { [choice]: 0.9, other: 0.1 } },
      severity: { type: 'score', score: severity, confidence: 0.85 },
    },
    usage: { total_input_tokens: 650, total_output_tokens: 0, total_tokens: 650 },
  };
}

describe('CloudLLMDispatcher Decision 2 → Groq Cascade', () => {
  beforeEach(async () => {
    SecureKeyStore.clearMemory();
    CloudLLMDispatcher.resetCooldowns();
    vi.restoreAllMocks();
    await SecureKeyStore.saveConfig({
      provider: 'groq',
      model: 'qwen/qwen3.8-27b',
      enabled: true,
      decisionEngineEnabled: true,
      decisionModel: 'gemini-decision-2',
      decisionCascadeGroqXai: true,
    });
    await SecureKeyStore.saveApiKey('gemini_decisions', 'AQ.decision_test_key', 'session_only');
    await SecureKeyStore.saveApiKey('groq', 'gsk_groq_test_key', 'session_only');
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('reports isConfigured() true for decision-only, groq-only, or both', async () => {
    await SecureKeyStore.saveConfig({ enabled: false, decisionEngineEnabled: true });
    await SecureKeyStore.deleteApiKey('groq');
    expect(await CloudLLMDispatcher.isConfigured()).toBe(true);

    await SecureKeyStore.saveConfig({ enabled: true, decisionEngineEnabled: false });
    await SecureKeyStore.deleteApiKey('gemini_decisions');
    await SecureKeyStore.saveApiKey('groq', 'gsk_only', 'session_only');
    expect(await CloudLLMDispatcher.isConfigured()).toBe(true);

    await SecureKeyStore.saveConfig({ enabled: false, decisionEngineEnabled: false });
    expect(await CloudLLMDispatcher.isConfigured()).toBe(false);
  });

  it('Branch A (P < 0.35): returns SAFE immediately without calling Groq', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      text: async () => JSON.stringify(decisionPayload(0.08, 0.02, 'other', 0.03)),
    });
    vi.stubGlobal('fetch', fetchMock);

    const res = await CloudLLMDispatcher.verifyThreat('Звичайне привітання');
    expect(res).not.toBeNull();
    expect(res?.isScam).toBe(false);
    expect(res?.provider).toBe('gemini_decisions');
    expect(res?.decisionProbabilities?.cascadeStage).toBe('gemini_decisions');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toContain('/v1beta/decisions');
  });

  it('Branch B1 (P >= 0.55): locks Decision 2 verdict and enriches reasoning with Groq XAI', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify(decisionPayload(0.93, 0.02, 'PAYMENT_CREDENTIAL_THEFT', 1.15)),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          choices: [{ message: { content: 'Співрозмовник просить секретний CVV-код під виглядом оплати — не передавайте його.' } }],
        }),
      });
    vi.stubGlobal('fetch', fetchMock);

    const res = await CloudLLMDispatcher.verifyThreat('Скинь CVV для переказу');
    expect(res).not.toBeNull();
    expect(res?.isScam).toBe(true);
    expect(res?.scamType).toBe('PAYMENT_CREDENTIAL_THEFT');
    expect(res?.reasoning).toContain('CVV-код');
    expect(res?.decisionProbabilities?.cascadeStage).toBe('cascade: gemini_decisions → groq');
    expect(typeof res?.decisionProbabilities?.xaiLatencyMs).toBe('number');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('Branch B2 (P >= 0.55): keeps Decision 2 verdict + deterministic XAI when Groq fails', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify(decisionPayload(0.91, 0.01, 'VERIFICATION_PHISHING', 1.1)),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 429,
        json: async () => ({ error: { message: 'rate limit' } }),
      });
    vi.stubGlobal('fetch', fetchMock);

    const res = await CloudLLMDispatcher.verifyThreat('Надішли код підтвердження');
    expect(res).not.toBeNull();
    expect(res?.isScam).toBe(true);
    expect(res?.scamType).toBe('VERIFICATION_PHISHING');
    expect(res?.reasoning).toContain('Gemini Decisions');
    expect(res?.decisionProbabilities?.cascadeStage).toBe('gemini_decisions');
  });

  it('Branch C ([0.35, 0.55) gray zone): escalates full verification to Groq', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify(decisionPayload(0.45, 0.08, 'other', 0.6)),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  isScam: true,
                  confidence: 88,
                  scamType: 'OFF_PLATFORM_REDIRECT',
                  reasoning: 'Спроба перевести розмову поза контроль платформи.',
                }),
              },
            },
          ],
        }),
      });
    vi.stubGlobal('fetch', fetchMock);

    const res = await CloudLLMDispatcher.verifyThreat('Перейдімо в телеграм');
    expect(res).not.toBeNull();
    expect(res?.isScam).toBe(true);
    expect(res?.scamType).toBe('OFF_PLATFORM_REDIRECT');
    expect(res?.decisionProbabilities?.ambiguousGrayZone).toBe(true);
    expect(res?.decisionProbabilities?.cascadeStage).toBe('gray_zone → groq');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('Branch D (HTTP 400 Safety): escalates immediately to Groq WITHOUT putting gemini_decisions in cooldown', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 400,
        text: async () => JSON.stringify({ error: { code: 'PROHIBITED_CONTENT', message: 'SAFETY blocked' } }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  isScam: true,
                  confidence: 96,
                  scamType: 'MILITARY_SABOTAGE_RECRUITMENT',
                  reasoning: 'Вербування для збору військових відомостей.',
                }),
              },
            },
          ],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        text: async () => JSON.stringify(decisionPayload(0.05, 0.01, 'other', 0.02)),
      });
    vi.stubGlobal('fetch', fetchMock);

    const escalated = await CloudLLMDispatcher.verifyThreat('Dangerous recruitment text');
    expect(escalated).not.toBeNull();
    expect(escalated?.isScam).toBe(true);
    expect(escalated?.scamType).toBe('MILITARY_SABOTAGE_RECRUITMENT');
    expect(escalated?.decisionProbabilities?.safetyFallback).toBe(true);
    expect(escalated?.decisionProbabilities?.cascadeStage).toBe('safety_fallback → groq');

    // Subsequent call MUST hit gemini_decisions immediately (zero cooldown after Safety 400!)
    const next = await CloudLLMDispatcher.verifyThreat('Ordinary safe greeting');
    expect(next?.provider).toBe('gemini_decisions');
    expect(fetchMock.mock.calls[2][0]).toContain('/v1beta/decisions');
  });

  it('Branch D without Groq: returns null (never SAFE) and records safety_fallback → local', async () => {
    await SecureKeyStore.deleteApiKey('groq');
    await SecureKeyStore.saveConfig({ enabled: false, decisionEngineEnabled: true });

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 400,
        text: async () => JSON.stringify({ error: { message: 'content_blocked by safety' } }),
      })
    );

    const res = await CloudLLMDispatcher.verifyThreat('Blocked text');
    expect(res).toBeNull();
    expect(CloudLLMDispatcher.getLastSafetyFallbackReason()).toBe('safety_fallback → local');
  });
});
