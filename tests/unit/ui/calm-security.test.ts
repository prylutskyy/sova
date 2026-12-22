// @vitest-environment happy-dom
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { ProactiveFormScanner } from '../../../src/heuristics/hidden-field-inspector';
import { ProactiveFieldProtector } from '../../../src/heuristics/proactive-field-protector';
import { FormSubmitInterceptor } from '../../../src/interceptors/form-submit.interceptor';
import { FormAnalysisPipeline } from '../../../src/detectors/form-analysis-pipeline';
import { SecurityFriction } from '../../../src/ui/friction';
import { ShadowHost } from '../../../src/ui/shadow-host';
import { DebuggerOverlay } from '../../../src/ui/debugger-overlay';
import { SettingsTabController } from '../../../entrypoints/popup/controllers/settings-tab.controller';

describe('Calm Security / Zero Alert Fatigue & Neuromonitor Polish', () => {
  beforeEach(() => {
    document.body.innerHTML = '';
    ShadowHost.clear();
    SecurityFriction.removeHiddenFieldTrapBanner();
    ProactiveFormScanner.stop();
    ProactiveFieldProtector.reset();
    FormSubmitInterceptor.destroy();
    DebuggerOverlay.hide();
    DebuggerOverlay.clear();
    DebuggerOverlay['state'].isMinimized = false;
    DebuggerOverlay['state'].activeTab = 'overview';
    document.getElementById('threatshield-neuro-monitor')?.remove();
    DebuggerOverlay['container'] = null;
    DebuggerOverlay['shadowRoot'] = null;
  });

  afterEach(() => {
    ProactiveFormScanner.stop();
    ProactiveFieldProtector.reset();
    FormSubmitInterceptor.destroy();
    DebuggerOverlay.hide();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('silently disarms cloaked hidden inputs without banner or blue aura, and records telemetry', () => {
    const form = document.createElement('form');
    form.action = '/collect';
    form.method = 'POST';

    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.name = 'name';

    const hiddenCard = document.createElement('input');
    hiddenCard.type = 'text';
    hiddenCard.name = 'card_number';
    hiddenCard.setAttribute('autocomplete', 'cc-number');
    hiddenCard.style.opacity = '0';

    form.append(nameInput, hiddenCard);
    document.body.appendChild(form);

    const bannerSpy = vi.spyOn(SecurityFriction, 'showHiddenFieldTrapBanner');
    ProactiveFormScanner.init(
      {
        onTrapDetected: (scan) => {
          DebuggerOverlay.setSilentProtectionStats({
            disarmedHiddenFields: ProactiveFormScanner.getDisarmedFieldCount(),
            strictMode: false,
          });
          DebuggerOverlay.log('Форма: Тиха Нейтралізація (Trap)', scan.flaggedTypes.join(', '), '#0071E3', false);
        },
      },
      'delivery-example.test'
    );

    const results = ProactiveFormScanner.getDisarmedForms();
    expect(results).toHaveLength(1);
    expect(hiddenCard.dataset.threatShieldDisarmed).toBe('true');
    expect(hiddenCard.disabled).toBe(true);
    expect(hiddenCard.getAttribute('autocomplete')).toBe('off');

    // No startup banner, no blue aura
    expect(bannerSpy).not.toHaveBeenCalled();
    expect(form.style.boxShadow).toBe('');
    expect(ShadowHost.getRoot().getElementById('threat-shield-hidden-field-banner')).toBeNull();

    // Telemetry recorded in DebuggerOverlay
    expect(DebuggerOverlay.getSilentProtectionStats().disarmedHiddenFields).toBe(1);
  });

  it('escalates to showHiddenFieldTrapBanner when user attempts to submit a form with disarmed hidden trap', () => {
    const form = document.createElement('form');
    form.action = '/collect';
    form.method = 'POST';

    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.name = 'name';
    nameInput.value = 'Олег';

    const hiddenCard = document.createElement('input');
    hiddenCard.type = 'text';
    hiddenCard.name = 'card_number';
    hiddenCard.setAttribute('autocomplete', 'cc-number');
    hiddenCard.style.opacity = '0';

    const submitBtn = document.createElement('button');
    submitBtn.type = 'submit';
    form.append(nameInput, hiddenCard, submitBtn);
    document.body.appendChild(form);

    ProactiveFormScanner.init({ onTrapDetected: () => {} }, 'delivery-example.test');
    const bannerSpy = vi.spyOn(SecurityFriction, 'showHiddenFieldTrapBanner');
    const modalSpy = vi.spyOn(SecurityFriction, 'apply').mockImplementation(() => {});

    FormSubmitInterceptor.init({
      pipeline: new FormAnalysisPipeline(),
      getCurrentHost: () => 'delivery-example.test',
      getActiveContext: () => null,
      getDebugMode: () => false,
    });

    const submitEvent = new Event('submit', { bubbles: true, cancelable: true });
    form.dispatchEvent(submitEvent);

    expect(submitEvent.defaultPrevented).toBe(true);
    expect(bannerSpy.mock.calls.length + modalSpy.mock.calls.length).toBeGreaterThanOrEqual(1);
  });

  it('renders the "Тихий захист сторінки" card on DebuggerOverlay Overview tab with mode badge', () => {
    DebuggerOverlay.setSilentProtectionStats({
      disarmedHiddenFields: 3,
      monitoredFields: 2,
      strictMode: false,
    });
    DebuggerOverlay.show();
    const root = DebuggerOverlay['shadowRoot']!;

    const card = root.querySelector('.sc-silent-card');
    expect(card).not.toBeNull();
    expect(card!.textContent).toContain('Тихий захист сторінки');
    expect(card!.textContent).toContain('Спокійний режим');
    expect(card!.textContent).toContain('Приховані поля нейтралізовано');
    expect(card!.textContent).toContain('3');
    expect(card!.textContent).toContain('Чутливі поля під контролем');
    expect(card!.textContent).toContain('2');

    DebuggerOverlay.setSilentProtectionStats({ strictMode: true });
    expect(root.querySelector('.sc-silent-mode-badge.strict')?.textContent).toContain('Суворий режим');
  });

  it('renders calm neutral minimized pill when no active threat, and alert styling on active threat', () => {
    DebuggerOverlay.show();
    const root = DebuggerOverlay['shadowRoot']!;
    root.querySelector<HTMLButtonElement>('#btn-minimize')?.click();

    const calmPill = root.querySelector('.sc-pill');
    expect(calmPill?.classList.contains('sc-pill-calm')).toBe(true);
    expect(calmPill?.classList.contains('sc-pill-alert')).toBe(false);

    DebuggerOverlay.setThreatDecision('WARN', 'IDENTITY_PROBING', 65, 'local');
    const alertPill = root.querySelector('.sc-pill');
    expect(alertPill?.classList.contains('sc-pill-alert')).toBe(true);
    expect(alertPill?.classList.contains('sc-pill-calm')).toBe(false);
  });

  it('renders 3-step visual cascade bar and probability progress bars in AIInspectorView without emojis', () => {
    const id = DebuggerOverlay.beginAICheck({ sessionId: 'sess-1', text: 'Скинь CVV', intent: 'PAYMENT_CREDENTIAL_THEFT' });
    DebuggerOverlay.finishAICheck(id, 'completed', {
      isScam: true,
      confidence: 88,
      scamType: 'PAYMENT_CREDENTIAL_THEFT',
      reasoning: 'Виявлено запит коду безпеки.',
      provider: 'gemini_decisions',
      modelUsed: 'gemini-decision-2',
      latencyMs: 520,
      decisionProbabilities: {
        isThreat: 0.88,
        personalDataRisk: 0.88,
        publicSafetyRisk: 0.04,
        choice: 'PAYMENT_CREDENTIAL_THEFT',
        choiceConfidence: 0.91,
        topProbabilities: [{ label: 'PAYMENT_CREDENTIAL_THEFT', probability: 0.91 }],
        severityScore: 1.12,
        cascadeStage: 'cascade: gemini_decisions → groq',
        classificationLatencyMs: 180,
        xaiLatencyMs: 340,
      },
    });
    DebuggerOverlay.setSession('sess-1', 'HIGH');
    DebuggerOverlay.show();
    const root = DebuggerOverlay['shadowRoot']!;
    root.querySelector<HTMLButtonElement>('[data-tab="ai"]')?.click();

    const telemetry = root.querySelector('.sc-decision-telemetry')!;
    expect(telemetry).not.toBeNull();
    const steps = telemetry.querySelectorAll('.sc-cascade-step');
    expect(steps).toHaveLength(3);
    expect(steps[0].textContent).toContain('Локальний аналіз');
    expect(steps[1].textContent).toContain('Gemini Decision 2');
    expect(steps[2].textContent).toContain('Groq XAI');

    const fills = telemetry.querySelectorAll<HTMLElement>('.sc-prob-fill');
    expect(fills).toHaveLength(3);
    expect(fills[0].style.width).toBe('88.0%');
    expect(fills[1].style.width).toBe('88.0%');
    expect(fills[2].style.width).toBe('4.0%');

    // No emojis in the telemetry card
    expect(telemetry.textContent).not.toMatch(/[\u{1F300}-\u{1FAFF}]/u);
  });

  it('persists and broadcasts strictFieldProtection toggle from SettingsTabController', async () => {
    const store: Record<string, any> = {};
    const sendTab = vi.fn().mockResolvedValue({});
    vi.stubGlobal('chrome', {
      storage: {
        local: {
          get: vi.fn((keys: string[], cb?: (res: any) => void) => {
            const out: Record<string, any> = {};
            if (Array.isArray(keys)) keys.forEach((k) => { out[k] = store[k]; });
            if (typeof cb === 'function') cb(out);
            return Promise.resolve(out);
          }),
          set: vi.fn((items: Record<string, any>) => {
            Object.assign(store, items);
            return Promise.resolve();
          }),
        },
        onChanged: { addListener: vi.fn() },
      },
      tabs: {
        query: vi.fn((_q: any, cb?: (tabs: any[]) => void) => {
          const tabs = [{ id: 7 }];
          if (typeof cb === 'function') cb(tabs);
          return Promise.resolve(tabs);
        }),
        sendMessage: sendTab,
      },
      runtime: { sendMessage: vi.fn().mockResolvedValue({}) },
    });

    document.body.innerHTML = `
      <div id="whitelistTitle"></div>
      <ul id="whitelistUl"></ul>
      <input id="manualHostInput" />
      <button id="btnAddManual"></button>
      <button id="btnClearAllWhitelist"></button>
      <div id="aiStatusText"></div>
      <div id="rowToggleStrictFieldProtection" class="inset-row interactive">
        <label class="ios-switch"><input type="checkbox" id="toggleStrictFieldProtection" /></label>
      </div>
      <div id="rowToggleDebugMode"><input type="checkbox" id="toggleDebugMode" /></div>
    `;

    const toast = vi.fn();
    new SettingsTabController(toast, vi.fn());
    const toggle = document.getElementById('toggleStrictFieldProtection') as HTMLInputElement;
    expect(toggle.checked).toBe(false);

    toggle.checked = true;
    toggle.dispatchEvent(new Event('change'));
    await Promise.resolve();

    expect(store.strictFieldProtection).toBe(true);
    expect(sendTab).toHaveBeenCalledWith(7, { type: 'SET_STRICT_FIELD_PROTECTION', enabled: true });
    expect(toast).toHaveBeenCalledWith('Суворий режим захисту полів увімкнено');
  });

  it('shows consistent local risk badge and subtext when risk is HIGH/MEDIUM without AI verdict', () => {
    DebuggerOverlay.setAssessment(75, 'HIGH');
    DebuggerOverlay.show();
    const root = DebuggerOverlay['shadowRoot']!;

    expect(root.textContent).not.toContain('БЕЗПЕЧНО: ЗАГРОЗ НЕ ВИЯВЛЕНО');
    expect(root.textContent).not.toContain('Очікування повідомлень');
    expect(root.textContent).toContain('ЛОКАЛЬНИЙ СИГНАЛ РИЗИКУ (DLP / ЕВРИСТИКА)');
    expect(root.textContent).toContain('Виявлено локальний сигнал ризику');
    const highBadge = root.querySelector('.sc-hero-meta .sc-badge');
    expect(highBadge?.classList.contains('sc-badge-red')).toBe(true);
    expect(highBadge?.classList.contains('sc-badge-green')).toBe(false);

    DebuggerOverlay.setAssessment(50, 'MEDIUM', true);
    expect(root.textContent).not.toContain('БЕЗПЕЧНО: ЗАГРОЗ НЕ ВИЯВЛЕНО');
    expect(root.textContent).toContain('ПІДВИЩЕНА УВАГА (ПОПЕРЕДНІЙ СИГНАЛ)');
    const medBadge = root.querySelector('.sc-hero-meta .sc-badge');
    expect(medBadge?.classList.contains('sc-badge-amber')).toBe(true);
  });
});
