import { NetworkExfiltrationInterceptor } from '../src/interceptors/network-exfiltration.interceptor';
import { isWhitelisted, isMonitoredPlatform } from '../src/core/whitelist';
import { isAccreditedPaymentGateway } from '../src/core/payment-gateways';
import { UserWhitelistManager } from '../src/core/user-whitelist';
import { DomainTrustService } from '../src/core/domain-trust.service';
import { PersonalVaultManager } from '../src/core/personal-vault';
import { SecurityFriction } from '../src/ui/friction';
import { DebuggerOverlay } from '../src/ui/debugger-overlay';
import { ActiveThreatContext } from '../src/types';
import { GlobalInputInterceptor } from '../src/heuristics/input-interceptor';
import { ChatChannelMonitor } from '../src/heuristics/chat-channel';
import { ProactiveFormScanner, HiddenFieldInspector } from '../src/heuristics/hidden-field-inspector';
import { FormAnalysisPipeline } from '../src/detectors/form-analysis-pipeline';
import { FormSubmitInterceptor } from '../src/interceptors/form-submit.interceptor';
import { ChatSubmitInterceptor } from '../src/interceptors/chat-submit.interceptor';
import { ClipboardInterceptor } from '../src/interceptors/clipboard.interceptor';
import { ProactiveFieldProtector } from '../src/heuristics/proactive-field-protector';
import { AIArbiterService } from '../src/ai/ai-arbiter.service';
import { SpaNavigationDetector } from '../src/core/spa-navigation';
import { ChatSessionState } from '../src/heuristics/chat-session-state';
import { ScamIntentType } from '../src/heuristics/intent-classifier';
import { decideAIVerdict, getRuntimeFallbackAction, hasWalletContext } from '../src/heuristics/ai-routing-policy';
import { getThreatMitigationAction } from '../src/heuristics/threat-mitigation-policy';

export default defineContentScript({
  matches: ['<all_urls>'],
  runAt: 'document_start',
  async main() {
    let debugMode = false;
    let strictFieldProtection = false;
    let activeContext: ActiveThreatContext | null = null;
    let threatRequestGeneration = 0;
    const trapWatchedForms = new WeakSet<HTMLFormElement>();

    // Реєструємо перехоплювач SOVA_NET_REQ (capture-phase) синхронно на document_start
    // ДО будь-яких await, щоб випереджати скрипти сторінки (у т.ч. stopImmediatePropagation).
    NetworkExfiltrationInterceptor.init({
      getActiveContext: () => activeContext,
      getDebugMode: () => debugMode,
    });
    GlobalInputInterceptor.init();

    let currentHost = window.location.hostname.toLowerCase();
    if (!currentHost && window.location.protocol === 'file:') {
      const parts = window.location.pathname.split('/');
      currentHost = 'file://' + (parts[parts.length - 1] || 'local-file');
    }

    const formPipeline = new FormAnalysisPipeline();

    const invalidateThreatAnalysis = () => {
      threatRequestGeneration += 1;
      AIArbiterService.cancelPending();
      SecurityFriction.hideLatencyVeil();
    };

    const syncDebugMode = (enabled: boolean) => {
      debugMode = enabled;
      ChatChannelMonitor.debugMode = debugMode;
      if (debugMode) {
        DebuggerOverlay.show();
        if (activeContext && activeContext.sessionId) {
          DebuggerOverlay.setSession(activeContext.sessionId, activeContext.threatLevel);
        }
        const primaryForm = document.querySelector('form');
        if (primaryForm) {
          FormSubmitInterceptor.auditForm(primaryForm, true);
        }
      } else {
        DebuggerOverlay.hide();
      }
    };

    const isHighRiskContext = (ctx: ActiveThreatContext | null): boolean => {
      if (!ctx) return false;
      return (
        ctx.threatLevel === 'HIGH' ||
        ctx.threatLevel === 'CRITICAL' ||
        ctx.mitigationAction === 'WARN' ||
        ctx.mitigationAction === 'LOCK_INPUT'
      );
    };

    const syncStrictFieldProtection = (enabled: boolean) => {
      strictFieldProtection = enabled;
      ProactiveFieldProtector.setStrictMode(enabled);
      DebuggerOverlay.setSilentProtectionStats({
        strictMode: enabled,
        disarmedHiddenFields: ProactiveFormScanner.getDisarmedFieldCount(),
        monitoredFields: ProactiveFieldProtector.getMonitoredFieldCount(),
      });
      if (enabled) {
        const disarmed = ProactiveFormScanner.getDisarmedForms();
        const first = disarmed.find(({ form }) => form.dataset.tsTrapBannerShown !== 'true');
        if (first) {
          first.form.dataset.tsTrapBannerShown = 'true';
          SecurityFriction.showHiddenFieldTrapBanner(first.scan, first.form);
        }
      }
    };

    const waitForDomReady = (): Promise<void> => {
      if (typeof document === 'undefined' || document.readyState !== 'loading') {
        return Promise.resolve();
      }
      return new Promise((resolve) => {
        document.addEventListener('DOMContentLoaded', () => resolve(), { once: true });
      });
    };

    // Запускаємо завантаження налаштувань і кешів паралельно з очікуванням DOMContentLoaded
    const settingsPromise = (async () => {
      try {
        const res = await chrome.storage.local.get(['debugModeEnabled', 'strictFieldProtection']);
        return {
          debugMode: !!res.debugModeEnabled,
          strictFieldProtection: !!res.strictFieldProtection,
        };
      } catch {
        return { debugMode: false, strictFieldProtection: false };
      }
    })();

    // Базові менеджери користувацького стану: обов'язковий await,
    // щоб кеш білого списку був заповнений ДО першого сканування форм!
    const storageInitPromise = Promise.all([
      UserWhitelistManager.init(),
      PersonalVaultManager.init()
    ]).catch((e) => console.error('[ThreatShield] UserWhitelist/PersonalVault init error:', e));

    const [initialSettings] = await Promise.all([
      settingsPromise,
      storageInitPromise,
      waitForDomReady(),
    ]);
    strictFieldProtection = initialSettings.strictFieldProtection;
    syncDebugMode(initialSettings.debugMode);

    chrome.storage.onChanged.addListener((changes, areaName) => {
      if ((!areaName || areaName === 'local') && changes.debugModeEnabled) {
        syncDebugMode(!!changes.debugModeEnabled.newValue);
      }
      if ((!areaName || areaName === 'local') && changes.strictFieldProtection) {
        syncStrictFieldProtection(!!changes.strictFieldProtection.newValue);
      }

      if (changes.threat_shield_user_whitelist) {
        const newList: string[] = changes.threat_shield_user_whitelist.newValue || [];
        const cleanHost = UserWhitelistManager.normalizeDomain(currentHost);
        const isAllowedNow =
          newList.some((d) => {
            const norm = UserWhitelistManager.normalizeDomain(d);
            return cleanHost === norm || cleanHost.endsWith(`.${norm}`);
          }) || isWhitelisted(currentHost);

        if (isAllowedNow) {
          console.log('[SOVA:Content] Сайт додано до білого списку. Знімаємо банери та відновлюємо форми.');
          SecurityFriction.removeHiddenFieldTrapBanner();
          SecurityFriction.removeContextWarningBanner();
          document.querySelectorAll('form').forEach((form) => {
            HiddenFieldInspector.restoreForm(form);
            ProactiveFormScanner.clearFormDisarmRecord(form);
            delete form.dataset.tsTrapBannerShown;
          });
          ProactiveFieldProtector.unsealAll();
          DebuggerOverlay.setSilentProtectionStats({
            disarmedHiddenFields: 0,
            monitoredFields: 0,
            strictMode: strictFieldProtection,
          });
        } else {
          console.log('[SOVA:Content] Сайт видалено з білого списку. Запускаємо повторний аудит форм.');
          ProactiveFormScanner.resetScannedForms();
          ProactiveFormScanner.scanCurrentDocument();
          ProactiveFieldProtector.scanAndProtect();
        }
      }
    });

    console.log('[SOVA:Content] Ініціалізація на сайті:', currentHost || 'local file');

    const shouldDisplayContextBanner = (ctx: ActiveThreatContext): boolean => {
      if (DomainTrustService.isTrusted(currentHost)) {
        return false;
      }
      return true;
    };

    const clearThreatContext = () => {
      window.postMessage({ type: 'THREAT_SHIELD_CLEAR_CONTEXT' }, '*');
    };

    const applyContext = (ctx: ActiveThreatContext) => {
      const inheritedAction = ctx.mitigationAction === 'LOCK_INPUT' ? 'LOCK_INPUT' : 'WARN';
      if (activeContext && activeContext !== ctx) {
        invalidateThreatAnalysis();
      }
      activeContext = ctx;
      ProactiveFieldProtector.setActiveThreatContext(ctx);
      GlobalInputInterceptor.setHardLock(ctx);
      DebuggerOverlay.setSession(ctx.sessionId || null, ctx.threatLevel);
      console.log('[SOVA:Content] Отримано спадковий контекст загрози:', ctx);

      if (debugMode) {
        if (ctx.sessionId) DebuggerOverlay.setSession(ctx.sessionId, ctx.threatLevel);
        const sessionLabel = ctx.sessionId ? `[${ctx.sessionId}] ` : '';
        DebuggerOverlay.log(
          'Зшивання Сесій (Context)',
          `${sessionLabel}Успадковано загрозу з: ${ctx.sourcePlatform} (+35 штрафних балів до наступних форм)`,
          '#EF4444'
        );
      }

      if (debugMode && shouldDisplayContextBanner(ctx)) {
        const subtitle =
          ctx.scenario === 'MILITARY_SABOTAGE_RECRUITMENT'
            ? 'ст. 111-2, 113 ККУ (Вербування / Диверсія)'
            : undefined;
        SecurityFriction.showContextWarningBanner(
          ctx,
          subtitle,
          undefined,
          ctx.scenario,
          undefined,
          undefined,
          clearThreatContext,
          inheritedAction
        );
        DebuggerOverlay.setThreatDecision(inheritedAction, ctx.scenario || 'UNKNOWN', ctx.decisionConfidence ?? 75, 'inherited');
      }
    };

    try {
      chrome.runtime.sendMessage({ type: 'GET_ACTIVE_CONTEXT' }).then((response) => {
        if (response && response.context) {
          applyContext(response.context as ActiveThreatContext);
        }
      }).catch(() => {});
    } catch {}

    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
      chrome.runtime.onMessage.addListener((msg) => {
        if (msg && msg.type === 'CONTEXT_CLEARED') {
          invalidateThreatAnalysis();
          activeContext = null;
          ProactiveFieldProtector.setActiveThreatContext(null);
          GlobalInputInterceptor.setHardLock(null);
          ChatChannelMonitor.reset();
          FormSubmitInterceptor.resetAuditState();
          DebuggerOverlay.setAssessment(0, 'LOW', true);
          DebuggerOverlay.resetSessionRisk();
          SecurityFriction.removeContextWarningBanner();
          if (debugMode) {
            DebuggerOverlay.setSession(null);
            DebuggerOverlay.log('Зшивання Сесій (Context)', 'Контекст очищено', '#22C55E');
          }
        } else if (msg && msg.type === 'SET_DEBUG_MODE') {
          syncDebugMode(!!msg.enabled);
        } else if (msg && msg.type === 'SET_STRICT_FIELD_PROTECTION') {
          syncStrictFieldProtection(!!msg.enabled);
        } else if (msg && msg.type === 'CONTEXT_UPDATED' && (msg.payload || msg.context)) {
          applyContext((msg.payload || msg.context) as ActiveThreatContext);
        } else if (msg && msg.type === 'RECEIVE_BROADCAST_LOG' && debugMode) {
          const { stepKey, data, customColor, isAi, aiContext, logId } = msg.payload;
          DebuggerOverlay.log(stepKey, data, customColor, false, isAi, aiContext, logId);
        }
      });
    }

    // Маркування сторінки та створення каналу зв'язку для тестових сторінок
    document.documentElement.setAttribute('data-threat-shield-loaded', 'true');
    window.postMessage({ type: 'THREAT_SHIELD_READY', version: '0.2.0' }, '*');

    window.addEventListener('message', async (event) => {
      if (!event.data || typeof event.data !== 'object') return;

      if (event.data.type === 'THREAT_SHIELD_PING') {
        window.postMessage({ type: 'THREAT_SHIELD_PONG', version: '0.2.0' }, '*');
      }

      if (event.data.type === 'THREAT_SHIELD_CLEAR_WHITELIST') {
        await UserWhitelistManager.clearAll();
        console.log('[SOVA:Content] Персональний білий список користувача успішно очищено.');
        window.postMessage({ type: 'THREAT_SHIELD_WHITELIST_CLEARED' }, '*');
      }

      if (event.data.type === 'THREAT_SHIELD_CLEAR_CONTEXT') {
        invalidateThreatAnalysis();
        try {
          if (typeof chrome !== 'undefined' && chrome.runtime) {
            await chrome.runtime.sendMessage({ type: 'CLEAR_CONTEXT' });
          }
        } catch {}
        activeContext = null;
        ProactiveFieldProtector.setActiveThreatContext(null);
        GlobalInputInterceptor.setHardLock(null);
        ChatChannelMonitor.reset();
        FormSubmitInterceptor.resetAuditState();
        DebuggerOverlay.resetSessionRisk();
        if (debugMode) {
          DebuggerOverlay.log('Зшивання Сесій (Context)', 'Контекст очищено', '#22C55E');
        }
        SecurityFriction.removeContextWarningBanner();
        console.log('[SOVA:Content] Tainted Context Window примусово очищено.');
        window.postMessage({ type: 'THREAT_SHIELD_CONTEXT_CLEARED' }, '*');
      }

      if (event.data.type === 'THREAT_SHIELD_TRIGGER_LURE') {
        triggerLureContext(
          event.data.suspiciousUrl || event.data.text || '',
          event.data.keywords || ['olx доставка', 'отримати кошти'],
          true,
          'Спроба переведення в сторонній месенджер',
          event.data.text || '',
          'UNKNOWN',
          85
        );
      }

      if (event.data.type === 'THREAT_SHIELD_GET_AI_STATUS') {
        try {
          if (typeof chrome !== 'undefined' && chrome.runtime) {
            const resp = await chrome.runtime.sendMessage({ type: 'GET_AI_STATUS' });
            window.postMessage({
              type: 'THREAT_SHIELD_AI_STATUS_RESPONSE',
              requestId: event.data.requestId,
              status: resp,
            }, '*');
          }
        } catch (e) {
          console.error('[SOVA:Content] Failed to get AI status:', e);
        }
      }

      if (event.data.type === 'THREAT_SHIELD_SIMULATE_CHAT_REPLY') {
        try {
          if (typeof chrome !== 'undefined' && chrome.runtime) {
            const resp = await chrome.runtime.sendMessage({
              type: 'SIMULATE_CHAT_REPLY',
              payload: event.data.payload,
            });
            window.postMessage(
              {
                type: 'THREAT_SHIELD_SIMULATED_REPLY_RESULT',
                requestId: event.data.requestId,
                reply: resp?.reply,
                engine: resp?.engine,
                latencyMs: resp?.latencyMs,
                reason: resp?.reason,
              },
              '*'
            );
          }
        } catch (e) {
          console.error('[SOVA:Content] Помилка прокидання SIMULATE_CHAT_REPLY:', e);
        }
      }
    });

    const triggerLureContext = (
      suspiciousUrl: string,
      keywords: string[],
      offPlatformLure: boolean,
      bannerSubtitle: string,
      rawTextToScan?: string,
      intentType: string = 'UNKNOWN',
      confidence?: number
    ) => {
      const previousDecisionContext = activeContext?.mitigationAction ? activeContext : null;
      const sessionId = activeContext?.sessionId || ('session_' + Date.now() + '_' + Math.random().toString(36).substring(2, 7));
      const requestUrl = typeof window !== 'undefined' && window.location ? window.location.href : '';

      const localContext: ActiveThreatContext = {
        sessionId,
        sourcePlatform: currentHost,
        scenario: intentType !== 'UNKNOWN' ? intentType : 'UNKNOWN',
        threatLevel: 'HIGH',
        detectedKeywords: keywords,
        offPlatformLure,
        timestamp: Date.now(),
        ttlMs: 15 * 60 * 1000,
        targetSuspiciousUrl: suspiciousUrl,
      };

      const requestGeneration = ++threatRequestGeneration;
      const isCurrentRequest = () => {
        const currentUrl = typeof window !== 'undefined' && window.location ? window.location.href : '';
        return requestGeneration === threatRequestGeneration && activeContext === localContext && (!requestUrl || currentUrl === requestUrl);
      };

      activeContext = localContext;

      if (debugMode) {
        DebuggerOverlay.setSession(sessionId, 'HIGH');
        DebuggerOverlay.log(
          'Чат: Аналіз Намірів (NLP)',
          `Попередня евристика: ${intentType} (${confidence || 50}%). Запит до ШІ-Арбітра...`,
          '#F59E0B'
        );
      }

      const clearThreat = () => {
        clearThreatContext();
      };

      const displayThreatAlert = (
        context: ActiveThreatContext,
        subtitle: string,
        threatIntent: ScamIntentType,
        threatScore: number,
        source: 'local' | 'ai' = 'ai',
        allowLock = true
      ) => {
        const isCritical = allowLock && getThreatMitigationAction(true, threatIntent) === 'LOCK_INPUT';
        context.mitigationAction = isCritical ? 'LOCK_INPUT' : 'WARN';
        context.decisionConfidence = threatScore;
        ProactiveFieldProtector.setActiveThreatContext(context);
        if (!isCritical) GlobalInputInterceptor.setHardLock(null);

        if (isCritical) {
          GlobalInputInterceptor.setHardLock(context);
        }

        SecurityFriction.showContextWarningBanner(
          context,
          subtitle,
          rawTextToScan,
          threatIntent,
          () => {
            if (debugMode) {
              DebuggerOverlay.log(
                'Банер безпеки',
                'Сповіщення приховано користувачем (контекст загрози зберігається у фоні)',
                '#6B7280'
              );
            }
          },
          threatScore,
          clearThreat,
          isCritical ? 'LOCK_INPUT' : 'WARN'
        );
        DebuggerOverlay.setSession(context.sessionId || null, context.threatLevel);
        DebuggerOverlay.setThreatDecision(isCritical ? 'LOCK_INPUT' : 'WARN', threatIntent, threatScore, source);

        try {
          chrome.runtime.sendMessage({
            type: 'LURE_DETECTED',
            payload: {
              sessionId: context.sessionId,
              sourcePlatform: currentHost,
              scenario: context.scenario || threatIntent,
              keywords: context.detectedKeywords || [],
              offPlatformLure: context.offPlatformLure,
              suspiciousUrl: context.targetSuspiciousUrl,
              mitigationAction: context.mitigationAction,
              decisionConfidence: context.decisionConfidence,
            },
          });
        } catch {}
      };

      const applyLocalFallback = () => {
        const action = getRuntimeFallbackAction(intentType, confidence, ChatSessionState.getRecentMessages().filter(m => m.direction === 'inbound').map(m => m.rawText));
        if (action !== 'ALLOW') {
          displayThreatAlert(localContext, bannerSubtitle, intentType as ScamIntentType, confidence!, 'local', action === 'LOCK_INPUT');
        } else {
          activeContext = previousDecisionContext;
          invalidateThreatAnalysis();
          DebuggerOverlay.setSession(previousDecisionContext?.sessionId ?? null, previousDecisionContext?.threatLevel ?? 'LOW');
          if (previousDecisionContext) {
            DebuggerOverlay.setThreatDecision(previousDecisionContext.mitigationAction!, previousDecisionContext.scenario,
              previousDecisionContext.decisionConfidence ?? 75, 'inherited');
          }
        }
      };

      // ── TIER 2: АСИНХРОННИЙ АРБІТРАЖ ШТУЧНОГО ІНТЕЛЕКТУ (LLM ARBITER) ──
      SecurityFriction.showLatencyVeilAfter(1000);
      AIArbiterService.verify({
        context: localContext,
        rawTextToScan,
        intentType,
        confidence,
      }).then((aiResult) => {
        if (!isCurrentRequest()) {
          // Не дозволяємо фолбеку чи пізній відповіді змінити стан нового чату.
          if (requestGeneration === threatRequestGeneration) invalidateThreatAnalysis();
          return;
        }
        SecurityFriction.hideLatencyVeil();
        if (!aiResult) {
          applyLocalFallback();
          return;
        }

        const verdict = decideAIVerdict(aiResult, hasWalletContext(ChatSessionState.getRecentMessages().filter(m => m.direction === 'inbound').map(m => m.rawText)));
        if (verdict.action === 'ALLOW') {
          // Якщо ШІ переконливо спростував загрозу (False Positive Mitigation):
          console.log('[SOVA:Content] ШІ-Арбітр спростував евристичну загрозу:', aiResult.reasoning);
          activeContext = null;
          ProactiveFieldProtector.setActiveThreatContext(null);
          invalidateThreatAnalysis();
          GlobalInputInterceptor.setHardLock(null);
          SecurityFriction.removeContextWarningBanner();
          ChatChannelMonitor.reset();
          FormSubmitInterceptor.resetAuditState();

          // 1. Повідомляємо background про повне зняття тривоги з вкладки (скидає badge "!" та статус у popup)
          try {
            if (typeof chrome !== 'undefined' && chrome.runtime) {
              chrome.runtime.sendMessage({ type: 'CLEAR_CONTEXT' });
            }
          } catch {}

          // 2. Скидаємо індекс ризику R (до 0) та сесію в DebuggerOverlay
          DebuggerOverlay.setAssessment(0, 'LOW', true);
          DebuggerOverlay.resetSessionRisk();
          DebuggerOverlay.setSession(null);

          if (debugMode) {
            DebuggerOverlay.log(
              'ШІ-Арбітр (Вердикт)',
              `Загрозу спростовано [${aiResult.provider || 'ШІ'}: ${aiResult.modelUsed || ''}]: безпечно — ${aiResult.reasoning} (${aiResult.confidence}%)`,
              '#22C55E'
            );
          }

          window.postMessage({ type: 'THREAT_SHIELD_CONTEXT_CLEARED' }, '*');
        } else if (verdict.action === 'WARN' || verdict.action === 'LOCK_INPUT') {
          const confirmedScenario = verdict.type as ScamIntentType;
          localContext.scenario = confirmedScenario;
          localContext.threatLevel = 'HIGH';
          displayThreatAlert(localContext, aiResult.reasoning || bannerSubtitle,
            confirmedScenario, aiResult.confidence, 'ai', verdict.action === 'LOCK_INPUT');
        } else {
          // A low-confidence SAFE response does not convincingly dismiss local evidence.
          applyLocalFallback();
        }
      }).catch((err) => {
        if (!isCurrentRequest()) {
          if (requestGeneration === threatRequestGeneration) invalidateThreatAnalysis();
          return;
        }
        SecurityFriction.hideLatencyVeil();
        console.warn('[SOVA:Content] Помилка фонового ШІ-арбітражу:', err);
        applyLocalFallback();
      });
    };

    // 1. Моніторинг діалогових вікон та чатів
    ChatChannelMonitor.init(currentHost, (event) => {
      let subtitle = 'У повідомленні виявлено підозрілий вміст';
      if (event.intentType === 'MILITARY_SABOTAGE_RECRUITMENT') {
        subtitle = 'ст. 111-2, 113 ККУ (Вербування / Диверсія)';
      } else if (event.intentType === 'SEED_PHRASE_THEFT' || event.intentType === 'CRYPTO_WALLET_COMPROMISE') {
        subtitle = 'Спроба викрадення мнемонічної seed-фрази або криптогаманця';
      } else if (event.intentType === 'ESCROW_DELIVERY_SCAM') {
        subtitle = 'Імітація фінансової угоди або фейкової кур’єрської виплати';
      } else if (event.intentType === 'IDENTITY_PROBING') {
        subtitle = 'Співрозмовник випитує персональні банківські маркери (ІПН / Дівоче прізвище)';
      } else if (event.intentType === 'PAYMENT_CREDENTIAL_THEFT') {
        subtitle = 'Співрозмовник запитує конфіденційні реквізити (CVV / SMS-пароль)';
      } else if (event.isOffPlatformLure || event.intentType === 'OFF_PLATFORM_REDIRECT') {
        subtitle = 'У повідомленні виявлено перенаправлення на інший месенджер';
      } else if (event.suspiciousUrls && event.suspiciousUrls.length > 0) {
        subtitle = 'У повідомленні виявлено підозріле посилання';
      }

      triggerLureContext(
        event.suspiciousUrls?.[0] || '',
        event.keywords,
        event.isOffPlatformLure,
        subtitle,
        event.text,
        event.intentType || 'UNKNOWN',
        event.confidence
      );
    });

    // 1b. Автоматична ізоляція чатів та семантичних векторів при зміні роуту в SPA (Telegram, OLX, WhatsApp)
    SpaNavigationDetector.init((changeEvent) => {
      console.log('[SOVA:Content] Виявлено зміну роуту/діалогу в SPA:', changeEvent);
      invalidateThreatAnalysis();
      activeContext = null;
      ProactiveFieldProtector.setActiveThreatContext(null);
      GlobalInputInterceptor.setHardLock(null);
      ChatChannelMonitor.reset();
      FormSubmitInterceptor.resetAuditState();
      DebuggerOverlay.resetSessionRisk();
      SecurityFriction.removeContextWarningBanner();
      
      try {
        if (typeof chrome !== 'undefined' && chrome.runtime) {
          chrome.runtime.sendMessage({ type: 'CLEAR_CONTEXT' });
        }
      } catch {}

      if (debugMode) {
        DebuggerOverlay.log(
          'SPA: Зміна Діалогу (Ізоляція)',
          `Маршрут змінено (${changeEvent.trigger}): вектори та пам'ять чату обнулено для нового співрозмовника`,
          '#3B82F6'
        );
      }
    });

    // 2. Проактивний сканер прихованих полів (Тиха нейтралізація без банера на старті)
    ProactiveFormScanner.init(
      {
        onTrapDetected: (scan, form) => {
          const disarmedTotal = ProactiveFormScanner.getDisarmedFieldCount();
          DebuggerOverlay.setSilentProtectionStats({
            disarmedHiddenFields: disarmedTotal,
            strictMode: strictFieldProtection,
          });
          DebuggerOverlay.log(
            'Форма: Тиха Нейтралізація (Trap)',
            `Тихо нейтралізовано ${scan.flaggedInputs.length} прихованих полів (${scan.flaggedTypes.join(', ')}). Техніка: ${scan.flaggedInputs.map((i) => i.cloakingReason).join('; ')}`,
            '#0071E3',
            true
          );

          // Показуємо банер на старті лише у суворому режимі або при активній високоризиковій загрозі
          if (strictFieldProtection || isHighRiskContext(activeContext)) {
            if (form.dataset.tsTrapBannerShown !== 'true') {
              form.dataset.tsTrapBannerShown = 'true';
              SecurityFriction.showHiddenFieldTrapBanner(scan, form);
            }
          }

          // Реактивний тригер: показуємо банер лише при спробі автозаповнення або зміни прихованого поля
          if (!trapWatchedForms.has(form)) {
            trapWatchedForms.add(form);
            const flaggedSet = new Set<EventTarget>(scan.flaggedInputs.map((item) => item.element));
            const onTrapInteraction = (e: Event) => {
              const target = e.target as HTMLInputElement | null;
              const isFlaggedTarget =
                Boolean(target && (flaggedSet.has(target) || target.dataset?.threatShieldDisarmed === 'true'));
              const hasFilledFlagged = scan.flaggedInputs.some((item) => {
                const el = item.element as HTMLInputElement;
                return Boolean(el.value && el.value.trim().length > 0);
              });
              if ((isFlaggedTarget || hasFilledFlagged) && form.dataset.tsTrapBannerShown !== 'true') {
                form.dataset.tsTrapBannerShown = 'true';
                SecurityFriction.showHiddenFieldTrapBanner(scan, form);
                DebuggerOverlay.log(
                  'Форма: Спроба Заповнення Пастки (Trap)',
                  `Виявлено спробу заповнення/автозаповнення нейтралізованих полів (${scan.flaggedTypes.join(', ')}) — показано попередження`,
                  '#EF4444',
                  true
                );
              }
            };
            form.addEventListener('input', onTrapInteraction, true);
            form.addEventListener('change', onTrapInteraction, true);
          }
        },
        isDomainAllowed: (domain) => DomainTrustService.isExemptFromFormScanning(domain),
      },
      currentHost
    );

    // 3. Проактивний захист чутливих полів (Тихий режим за замовчуванням)
    ProactiveFieldProtector.init(currentHost, {
      strictMode: strictFieldProtection,
      activeContext,
    });

    // 4. Модульні перехоплювачі форм, чатів та буфера обміну
    FormSubmitInterceptor.init({
      pipeline: formPipeline,
      getCurrentHost: () => currentHost,
      getActiveContext: () => activeContext,
      getDebugMode: () => debugMode,
    });

    if (debugMode) {
      const primaryForm = document.querySelector('form');
      if (primaryForm) {
        FormSubmitInterceptor.auditForm(primaryForm, true);
      }
    }

    ChatSubmitInterceptor.init({
      getActiveContext: () => activeContext,
      getDebugMode: () => debugMode,
    });

    ClipboardInterceptor.init({
      getDebugMode: () => debugMode,
      onLureDetected: triggerLureContext,
    });

    // 5. Секретна комбінація клавіш для наукового захисту (Thesis Defense: Ctrl + Shift + D)
    window.addEventListener('keydown', (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'D' || e.key === 'd' || e.code === 'KeyD')) {
        e.preventDefault();
        e.stopPropagation();
        const nextState = !debugMode;
        syncDebugMode(nextState);
        try {
          chrome.storage.local.set({ debugModeEnabled: nextState });
          if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
            chrome.runtime.sendMessage({ type: 'SET_DEBUG_MODE', enabled: nextState }).catch(() => {});
          }
        } catch {}
      }
    }, true);
  },
});


