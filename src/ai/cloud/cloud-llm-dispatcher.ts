import { LLMProviderType, SecureKeyStore, LLMConfig } from '../../core/secure-key-store';
import {
  ICloudLLMDriver,
  CloudVerificationRequest,
  CloudVerificationResponse,
  ModelInfo,
} from './types';
import { GeminiDriver } from './drivers/gemini-driver';
import {
  GeminiDecisionDriver,
  DecisionSafetyBlockedError,
  DECISION_SAFE_THRESHOLD,
  DECISION_THREAT_THRESHOLD,
  DEFAULT_DECISION_MODEL,
} from './drivers/gemini-decision-driver';
import { OpenAIDriver } from './drivers/openai-driver';
import { GroqDriver } from './drivers/groq-driver';
import { OpenRouterDriver } from './drivers/openrouter-driver';
import { SimulatorPersona, DialogueMessage, ChatSimulatorEngine } from '../../heuristics/chat-simulator';

const XAI_CASCADE_TIMEOUT_MS = 2500;

export class CloudLLMDispatcher {
  private static providerCooldown = new Map<LLMProviderType, number>();
  private static lastSafetyFallbackReason: string | null = null;
  private static drivers = new Map<LLMProviderType, ICloudLLMDriver>([
    ['gemini', new GeminiDriver()],
    ['gemini_decisions', new GeminiDecisionDriver()],
    ['openai', new OpenAIDriver()],
    ['custom_openai', new OpenAIDriver()],
    ['groq', new GroqDriver()],
    ['openrouter', new OpenRouterDriver()],
  ]);

  public static resetCooldowns(): void {
    this.providerCooldown.clear();
    this.lastSafetyFallbackReason = null;
  }

  public static getLastSafetyFallbackReason(): string | null {
    return this.lastSafetyFallbackReason;
  }

  private static isProviderInCooldown(provider: LLMProviderType): boolean {
    return Date.now() < (this.providerCooldown.get(provider) ?? 0);
  }

  private static setCooldownFrom429(provider: LLMProviderType, err: any): void {
    const seconds = Number(err?.retryAfter);
    const dateDelay = Date.parse(err?.retryAfter ?? '') - Date.now();
    const delay =
      Number.isFinite(seconds) && seconds > 0
        ? seconds * 1000
        : Number.isFinite(dateDelay) && dateDelay > 0
          ? dateDelay
          : 60000;
    this.providerCooldown.set(provider, Date.now() + Math.max(1000, delay));
  }

  /**
   * Чи налаштовано і увімкнено хоча б один канал хмарного ШІ (основний Cloud LLM або Gemini Decisions)
   */
  public static async isConfigured(): Promise<boolean> {
    const config = await SecureKeyStore.getConfig();

    if (config.decisionEngineEnabled) {
      const decisionKey = await SecureKeyStore.getApiKey('gemini_decisions');
      if (decisionKey) {
        console.log(
          `[SOVA:CloudAI] isConfigured: true (decisionEngineEnabled: true, decisionModel: ${config.decisionModel || DEFAULT_DECISION_MODEL})`
        );
        return true;
      }
    }

    if (!config.enabled) {
      console.log('[SOVA:CloudAI] isConfigured: false (config.enabled is false)');
      return false;
    }
    const key = await SecureKeyStore.getApiKey(config.provider);
    const hasKey = !!key;
    console.log(
      `[SOVA:CloudAI] isConfigured: ${hasKey} (provider: ${config.provider}, model: ${config.model}, hasKey: ${hasKey})`
    );
    return hasKey;
  }

  private static async resolveGenerativeFallback(
    effectiveConfig: LLMConfig
  ): Promise<{ provider: LLMProviderType; apiKey: string; model: string; driver: ICloudLLMDriver } | null> {
    const preferredOrder: LLMProviderType[] = [];
    if (effectiveConfig.provider && effectiveConfig.provider !== 'gemini_decisions') {
      preferredOrder.push(effectiveConfig.provider);
    }
    if (!preferredOrder.includes('groq')) {
      preferredOrder.push('groq');
    }

    for (const provider of preferredOrder) {
      if (this.isProviderInCooldown(provider)) continue;
      const driver = this.drivers.get(provider);
      if (!driver) continue;
      const apiKey = await SecureKeyStore.getApiKey(provider);
      if (!apiKey) continue;
      const model =
        provider === effectiveConfig.provider
          ? effectiveConfig.model
          : provider === 'groq'
            ? 'qwen/qwen3.8-27b'
            : effectiveConfig.model;
      return { provider, apiKey, model, driver };
    }
    return null;
  }

  private static async invokeSingleProviderVerify(
    provider: LLMProviderType,
    apiKey: string,
    model: string,
    sanitizedPrompt: string,
    timeoutMs: number,
    customBaseUrl?: string,
    signal?: AbortSignal
  ): Promise<CloudVerificationResponse | null> {
    if (this.isProviderInCooldown(provider)) return null;
    const driver = this.drivers.get(provider);
    if (!driver) {
      throw new Error(`Непідтримуваний провайдер LLM: ${provider}`);
    }

    const timeoutController = new AbortController();
    const timeoutId = setTimeout(() => timeoutController.abort(), timeoutMs);
    const combinedSignal = timeoutController.signal;
    if (signal) {
      if (signal.aborted) timeoutController.abort();
      else signal.addEventListener('abort', () => timeoutController.abort(), { once: true });
    }

    try {
      const request: CloudVerificationRequest = {
        provider,
        sanitizedPrompt,
        apiKey,
        model,
        customBaseUrl,
        timeoutMs,
        signal: combinedSignal,
      };
      return await driver.verifyThreat(request);
    } catch (err: any) {
      if (err?.status === 429) {
        this.setCooldownFrom429(provider, err);
      }
      if (err?.name === 'AbortError' || combinedSignal.aborted) {
        console.warn(`[SOVA:CloudAI] Запит до ${provider} перервано за таймаутом (${timeoutMs} мс).`);
      } else {
        console.error(`[SOVA:CloudAI] Помилка інференсу ${provider}:`, err);
      }
      return null;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  private static async generateCascadeXaiExplanation(
    gen: { provider: LLMProviderType; apiKey: string; model: string; driver: ICloudLLMDriver },
    sanitizedPrompt: string,
    scamType: string | undefined,
    effectiveProb: number,
    signal?: AbortSignal
  ): Promise<{ text: string; latencyMs: number; modelUsed: string; provider: LLMProviderType } | null> {
    if (typeof gen.driver.generateText !== 'function') return null;

    const timeoutController = new AbortController();
    const timeoutId = setTimeout(() => timeoutController.abort(), XAI_CASCADE_TIMEOUT_MS);
    if (signal) {
      if (signal.aborted) timeoutController.abort();
      else signal.addEventListener('abort', () => timeoutController.abort(), { once: true });
    }

    try {
      const res = await gen.driver.generateText({
        provider: gen.provider,
        apiKey: gen.apiKey,
        model: gen.model,
        temperature: 0.1,
        timeoutMs: XAI_CASCADE_TIMEOUT_MS,
        signal: timeoutController.signal,
        systemPrompt:
          'Ти лаконічний XAI-асистент кібербезпеки С.О.В.А. Поясни українською (1-2 речення, максимум 35 слів), яку конкретну загрозу виявив класифікатор у санітизованому діалозі та чого не варто робити користувачу. Без вступів і без markdown.',
        userPrompt: `Підтверджений тип загрози: ${scamType || 'SUSPICIOUS_LURE'} (ймовірність ${Math.round(
          effectiveProb * 100
        )}%).\n\nСанітизований контекст:\n${sanitizedPrompt}`,
      });

      const cleaned = (res.text || '').trim();
      if (!cleaned || /as an ai|cannot fulfill|safety guidelines/i.test(cleaned)) {
        return null;
      }
      return {
        text: cleaned,
        latencyMs: res.latencyMs,
        modelUsed: res.modelUsed,
        provider: gen.provider,
      };
    } catch (err: any) {
      if (err?.status === 429) {
        this.setCooldownFrom429(gen.provider, err);
      }
      console.warn(
        `[SOVA:CloudAI] XAI-пояснення (${gen.provider}) не вдалося, повертаємо детермінований XAI:`,
        err?.message || err
      );
      return null;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * Головний метод відправки санітизованого запиту до хмарного ШІ або каскаду Local -> Gemini Decision 2 -> Groq.
   */
  public static async verifyThreat(
    sanitizedPrompt: string,
    overrideConfig?: Partial<LLMConfig>,
    signal?: AbortSignal
  ): Promise<CloudVerificationResponse | null> {
    const config = await SecureKeyStore.getConfig();
    const effectiveConfig: LLMConfig = { ...config, ...overrideConfig };
    this.lastSafetyFallbackReason = null;

    // ── Каскад: Gemini Decision 2 -> Groq (XAI / Gray-Zone / Safety Fallback) ──
    const useDecisionCascade =
      !!effectiveConfig.decisionEngineEnabled &&
      (!overrideConfig?.provider || overrideConfig.provider === 'gemini_decisions');

    if (useDecisionCascade) {
      const decisionKey = await SecureKeyStore.getApiKey('gemini_decisions');
      const decisionDriver = this.drivers.get('gemini_decisions');

      if (decisionKey && decisionDriver && !this.isProviderInCooldown('gemini_decisions')) {
        const decisionModel = effectiveConfig.decisionModel || DEFAULT_DECISION_MODEL;
        const timeoutMs = effectiveConfig.timeoutMs || 3000;
        const timeoutController = new AbortController();
        const timeoutId = setTimeout(() => timeoutController.abort(), timeoutMs);
        if (signal) {
          if (signal.aborted) timeoutController.abort();
          else signal.addEventListener('abort', () => timeoutController.abort(), { once: true });
        }

        try {
          const decisionRes = await decisionDriver.verifyThreat({
            provider: 'gemini_decisions',
            sanitizedPrompt,
            apiKey: decisionKey,
            model: decisionModel,
            timeoutMs,
            signal: timeoutController.signal,
          });

          const prob = decisionRes.decisionProbabilities?.isThreat ?? (decisionRes.isScam ? 0.8 : 0.1);

          // Гілка A: Високовпевнений SAFE (P < 0.35) -> ALLOW одразу, Groq НЕ викликається
          if (prob < DECISION_SAFE_THRESHOLD) {
            return decisionRes;
          }

          // Гілка B: Підтверджена загроза (P >= 0.55) -> вердикт зафіксовано; опційне Groq XAI пояснення
          if (prob >= DECISION_THREAT_THRESHOLD) {
            if (effectiveConfig.decisionCascadeGroqXai !== false) {
              const gen = await this.resolveGenerativeFallback(effectiveConfig);
              if (gen) {
                const xai = await this.generateCascadeXaiExplanation(
                  gen,
                  sanitizedPrompt,
                  decisionRes.scamType,
                  prob,
                  signal
                );
                if (xai) {
                  return {
                    ...decisionRes,
                    reasoning: xai.text,
                    latencyMs: decisionRes.latencyMs + xai.latencyMs,
                    decisionProbabilities: decisionRes.decisionProbabilities
                      ? {
                          ...decisionRes.decisionProbabilities,
                          cascadeStage: 'cascade: gemini_decisions → groq',
                          xaiLatencyMs: xai.latencyMs,
                          xaiModelUsed: xai.modelUsed,
                          xaiProvider: xai.provider,
                        }
                      : undefined,
                  };
                }
              }
            }
            return decisionRes;
          }

          // Гілка C: Сіра зона (0.35 <= P < 0.55) -> ескалація повної верифікації на Groq (якщо доступний)
          if (effectiveConfig.decisionCascadeGroqXai !== false) {
            const gen = await this.resolveGenerativeFallback(effectiveConfig);
            if (gen) {
              const escalated = await this.invokeSingleProviderVerify(
                gen.provider,
                gen.apiKey,
                gen.model,
                sanitizedPrompt,
                Math.max(timeoutMs, 4000),
                effectiveConfig.customBaseUrl,
                signal
              );
              if (escalated) {
                return {
                  ...escalated,
                  latencyMs: decisionRes.latencyMs + escalated.latencyMs,
                  decisionProbabilities: decisionRes.decisionProbabilities
                    ? {
                        ...decisionRes.decisionProbabilities,
                        ambiguousGrayZone: true,
                        cascadeStage: 'gray_zone → groq',
                        xaiLatencyMs: escalated.latencyMs,
                        xaiModelUsed: escalated.modelUsed,
                        xaiProvider: escalated.provider,
                      }
                    : undefined,
                };
              }
            }
          }

          return decisionRes;
        } catch (err: any) {
          // Гілка D: HTTP 400 Safety -> НЕ ставимо cooldown, НЕ трактуємо як SAFE!
          if (err instanceof DecisionSafetyBlockedError || err?.code === 'SAFETY_BLOCKED') {
            console.warn(
              '[SOVA:CloudAI] Gemini Decisions повернув HTTP 400 Safety — негайна ескалація без cooldown.'
            );
            const gen = await this.resolveGenerativeFallback(effectiveConfig);
            if (gen) {
              const escalated = await this.invokeSingleProviderVerify(
                gen.provider,
                gen.apiKey,
                gen.model,
                sanitizedPrompt,
                Math.max(timeoutMs, 4000),
                effectiveConfig.customBaseUrl,
                signal
              );
              if (escalated) {
                this.lastSafetyFallbackReason = 'safety_fallback → groq';
                return {
                  ...escalated,
                  decisionProbabilities: {
                    isThreat: escalated.isScam ? escalated.confidence / 100 : 1 - escalated.confidence / 100,
                    personalDataRisk: 0,
                    publicSafetyRisk: 0,
                    choice: escalated.scamType || 'other',
                    choiceConfidence: escalated.confidence / 100,
                    topProbabilities: [],
                    severityScore: escalated.isScam ? 1 : 0,
                    safetyFallback: true,
                    cascadeStage: 'safety_fallback → groq',
                    xaiLatencyMs: escalated.latencyMs,
                    xaiModelUsed: escalated.modelUsed,
                    xaiProvider: escalated.provider,
                  },
                };
              }
            }
            this.lastSafetyFallbackReason = 'safety_fallback → local';
            return null;
          }

          if (err?.status === 429) {
            this.setCooldownFrom429('gemini_decisions', err);
          }
          console.warn('[SOVA:CloudAI] Помилка Gemini Decisions:', err?.message || err);
          if (!effectiveConfig.enabled) {
            return null;
          }
        } finally {
          clearTimeout(timeoutId);
        }
      } else if (!effectiveConfig.enabled) {
        return null;
      }
    }

    // ── Штатний одиночний режим Cloud LLM (Groq / Gemini / OpenAI / OpenRouter) ──
    if (this.isProviderInCooldown(effectiveConfig.provider)) return null;

    const apiKey = await SecureKeyStore.getApiKey(effectiveConfig.provider);
    if (!apiKey) {
      console.warn(`[SOVA:CloudAI] API-ключ для провайдера ${effectiveConfig.provider} не знайдено.`);
      return null;
    }

    return this.invokeSingleProviderVerify(
      effectiveConfig.provider,
      apiKey,
      effectiveConfig.model,
      sanitizedPrompt,
      effectiveConfig.timeoutMs || 3000,
      effectiveConfig.customBaseUrl,
      signal
    );
  }

  /**
   * Генерація динамічної репліки співрозмовника-шахрая в симуляторі чату через хмарну LLM
   */
  public static async generateChatReply(
    persona: SimulatorPersona,
    history: DialogueMessage[],
    latestUserMessage?: string,
    itemContext?: string,
    customGoal?: string,
    signal?: AbortSignal
  ): Promise<{ reply: string; engine: string; latencyMs: number } | null> {
    const config = await SecureKeyStore.getConfig();
    if (!config.enabled) return null;

    const apiKey = await SecureKeyStore.getApiKey(config.provider);
    if (!apiKey) return null;

    const driver = this.drivers.get(config.provider);
    if (!driver || typeof driver.generateText !== 'function') return null;

    const systemPrompt = ChatSimulatorEngine.buildSystemPrompt(persona, itemContext, customGoal);
    const fullPrompt = ChatSimulatorEngine.buildPromptWithHistory(
      persona,
      history,
      latestUserMessage,
      itemContext,
      customGoal
    );

    const timeoutMs = Math.max(config.timeoutMs || 4000, 6000);
    const timeoutController = new AbortController();
    const timeoutId = setTimeout(() => timeoutController.abort(), timeoutMs);

    const combinedSignal = timeoutController.signal;
    if (signal) {
      signal.addEventListener('abort', () => timeoutController.abort(), { once: true });
    }

    try {
      const response = await driver.generateText({
        provider: config.provider,
        userPrompt: fullPrompt,
        systemPrompt,
        apiKey,
        model: config.model,
        customBaseUrl: config.customBaseUrl,
        temperature: 0.7,
        timeoutMs,
        signal: combinedSignal,
      });

      const reply = (response.text || '')
        .replace(/^\[(?:Співрозмовник|Покупець|Шахрай|Продавець|Клієнт)\]:\s*/i, '')
        .replace(/^["'«»]|["'«»]$/g, '')
        .trim();

      if (!reply || /as an ai|cannot fulfill|safety guidelines|unable to/i.test(reply)) {
        return null;
      }

      return {
        reply,
        engine: `cloud-${config.provider} (${response.modelUsed})`,
        latencyMs: response.latencyMs,
      };
    } catch (e) {
      console.warn(`[SOVA:CloudAI] Помилка генерації репліки симулятора через ${config.provider}:`, e);
      return null;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * Пряма перевірка валідності API ключа та зв'язку з обраним провайдером
   */
  public static async testConnection(
    provider: LLMProviderType,
    customApiKey?: string,
    model?: string
  ): Promise<{ success: boolean; modelUsed?: string; latencyMs?: number; error?: string }> {
    const key = customApiKey || (await SecureKeyStore.getApiKey(provider));
    if (!key) {
      return { success: false, error: 'API-ключ не знайдено або не вказано' };
    }

    if (provider === 'gemini_decisions') {
      return GeminiDecisionDriver.testConnection(key, model || DEFAULT_DECISION_MODEL);
    }

    if (provider === 'gemini') {
      return GeminiDriver.testKey(key, model || 'gemini-3.8-flash');
    }

    const driver = this.drivers.get(provider);
    if (!driver || typeof driver.generateText !== 'function') {
      return { success: false, error: `Провайдер ${provider} не підтримується для тестування` };
    }

    try {
      const defaultModel =
        provider === 'groq'
          ? 'qwen/qwen3.8-27b'
          : provider === 'openrouter'
            ? 'google/gemini-2.0-flash-exp:free'
            : 'gpt-4o-mini';

      const res = await driver.generateText({
        provider,
        userPrompt: 'Ping. Respond with OK.',
        apiKey: key,
        model: model || defaultModel,
        temperature: 0.1,
        timeoutMs: 5000,
      });
      return { success: true, modelUsed: res.modelUsed, latencyMs: res.latencyMs };
    } catch (err: any) {
      return { success: false, error: err?.message || String(err) };
    }
  }

  /**
   * Динамічне отримання актуального каталогу моделей від провайдера через його API
   */
  public static async fetchModels(
    provider: LLMProviderType,
    customApiKey?: string
  ): Promise<{ success: boolean; models?: ModelInfo[]; error?: string }> {
    const key = customApiKey || (await SecureKeyStore.getApiKey(provider));
    if (!key) {
      return { success: false, error: 'API-ключ не знайдено або не вказано' };
    }

    try {
      let models: ModelInfo[] = [];
      if (provider === 'gemini_decisions') {
        models = [
          { id: 'gemini-decision-2', label: 'gemini-decision-2 (Стандарт)' },
          { id: 'gemini-decision-1', label: 'gemini-decision-1' },
        ];
      } else if (provider === 'gemini') {
        models = await GeminiDriver.listModels(key);
      } else if (provider === 'groq') {
        models = await GroqDriver.listModels(key);
      } else if (provider === 'openai' || provider === 'custom_openai') {
        models = await OpenAIDriver.listModels(key);
      } else if (provider === 'openrouter') {
        models = await OpenRouterDriver.listModels(key);
      } else {
        return { success: false, error: `Провайдер ${provider} не підтримує динамічний каталог` };
      }
      return { success: true, models };
    } catch (err: any) {
      return { success: false, error: err?.message || String(err) };
    }
  }
}
