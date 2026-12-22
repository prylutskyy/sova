import { i18n } from '../../../src/core/i18n';
import { UserWhitelistManager } from '../../../src/core/user-whitelist';
import { SecureKeyStore, LLMProviderType } from '../../../src/core/secure-key-store';

export class SettingsTabController {
  // Whitelist Controls
  private whitelistTitle: HTMLElement;
  private whitelistUl: HTMLUListElement;
  private manualHostInput: HTMLInputElement;
  private manualHostError: HTMLElement | null;
  private btnAddManual: HTMLButtonElement;
  private btnClearAllWhitelist: HTMLButtonElement;
  private btnToggleManualAdd: HTMLButtonElement | null;
  private manualAddRow: HTMLElement | null;

  // Status & Debug
  private aiStatusText: HTMLElement;
  private toggleDebugMode: HTMLInputElement;
  private toggleStrictFieldProtection: HTMLInputElement | null;
  private showToast: (msg: string) => void;
  private onWhitelistChanged: () => void;

  // Cloud AI Controls (Groq Dedicated)
  private toggleCloudAi: HTMLInputElement | null;
  private cloudAiSummaryRow: HTMLElement | null;
  private cloudAiSummarySubtitle: HTMLElement | null;
  private btnToggleCloudAiDetails: HTMLButtonElement | null;
  private cloudAiSettingsArea: HTMLElement | null;
  private btnCollapseCloudAi: HTMLButtonElement | null;
  private cloudAiProviderSelect: HTMLSelectElement | null;
  private cloudAiKeySavedPill: HTMLElement | null;
  private cloudAiKeyHint: HTMLElement | null;
  private btnToggleChangeKey: HTMLButtonElement | null;
  private btnDeleteCloudAiKey: HTMLButtonElement | null;
  private cloudAiKeyInputWrapper: HTMLElement | null;
  private cloudAiKeyNotSet: HTMLElement | null;
  private cloudAiKeyInput: HTMLInputElement | null;
  private btnSaveCloudAiKey: HTMLButtonElement | null;
  private btnSaveCloudAiKeyText: HTMLElement | null;
  private cloudAiModelContainer: HTMLElement | null;
  private btnRefreshModels: HTMLButtonElement | null;
  private cloudAiModelSelect: HTMLSelectElement | null;
  private btnApplyModel: HTMLButtonElement | null;
  private customModelInputWrapper: HTMLElement | null;
  private cloudAiCustomModelInput: HTMLInputElement | null;
  private btnApplyCustomModel: HTMLButtonElement | null;
  private cloudAiStatusFeedback: HTMLElement | null;
  private cachedDynamicModels: Record<string, Array<{ id: string; label: string }>> = {};

  // Google Gemini Decisions Controls
  private toggleDecisionEngine: HTMLInputElement | null;
  private decisionSummaryRow: HTMLElement | null;
  private decisionSummarySubtitle: HTMLElement | null;
  private btnToggleDecisionDetails: HTMLButtonElement | null;
  private decisionSettingsArea: HTMLElement | null;
  private btnCollapseDecision: HTMLButtonElement | null;
  private decisionKeySavedPill: HTMLElement | null;
  private decisionKeyHint: HTMLElement | null;
  private btnToggleChangeDecisionKey: HTMLButtonElement | null;
  private btnDeleteDecisionKey: HTMLButtonElement | null;
  private decisionKeyInputWrapper: HTMLElement | null;
  private decisionKeyNotSet: HTMLElement | null;
  private decisionKeyInput: HTMLInputElement | null;
  private btnSaveDecisionKey: HTMLButtonElement | null;
  private decisionModelSelect: HTMLSelectElement | null;
  private toggleDecisionCascadeGroq: HTMLInputElement | null;
  private btnTestDecisionConnection: HTMLButtonElement | null;
  private decisionStatusFeedback: HTMLElement | null;

  // Apple-Inspired Confirmation Sheet
  private confirmSheetBackdrop: HTMLElement | null;
  private confirmSheetTitle: HTMLElement | null;
  private confirmSheetBody: HTMLElement | null;
  private btnConfirmAction: HTMLButtonElement | null;
  private btnCancelAction: HTMLButtonElement | null;
  private activeConfirmCallback: (() => Promise<void> | void) | null = null;

  constructor(showToast: (msg: string) => void, onWhitelistChanged: () => void) {
    this.showToast = showToast;
    this.onWhitelistChanged = onWhitelistChanged;

    this.whitelistTitle = document.getElementById('whitelistTitle') as HTMLElement;
    this.whitelistUl = document.getElementById('whitelistUl') as HTMLUListElement;
    this.manualHostInput = document.getElementById('manualHostInput') as HTMLInputElement;
    this.manualHostError = document.getElementById('manualHostError') as HTMLElement | null;
    this.btnAddManual = document.getElementById('btnAddManual') as HTMLButtonElement;
    this.btnClearAllWhitelist = document.getElementById('btnClearAllWhitelist') as HTMLButtonElement;
    this.btnToggleManualAdd = document.getElementById('btnToggleManualAdd') as HTMLButtonElement | null;
    this.manualAddRow = document.getElementById('manualAddRow') as HTMLElement | null;

    this.aiStatusText = document.getElementById('aiStatusText') as HTMLElement;
    this.toggleDebugMode = document.getElementById('toggleDebugMode') as HTMLInputElement;
    this.toggleStrictFieldProtection = document.getElementById('toggleStrictFieldProtection') as HTMLInputElement | null;

    this.toggleCloudAi = document.getElementById('toggleCloudAi') as HTMLInputElement | null;
    this.cloudAiSummaryRow = document.getElementById('cloudAiSummaryRow') as HTMLElement | null;
    this.cloudAiSummarySubtitle = document.getElementById('cloudAiSummarySubtitle') as HTMLElement | null;
    this.btnToggleCloudAiDetails = document.getElementById('btnToggleCloudAiDetails') as HTMLButtonElement | null;
    this.cloudAiSettingsArea = document.getElementById('cloudAiSettingsArea') as HTMLElement | null;
    this.btnCollapseCloudAi = document.getElementById('btnCollapseCloudAi') as HTMLButtonElement | null;
    this.cloudAiProviderSelect = document.getElementById('cloudAiProviderSelect') as HTMLSelectElement | null;
    this.cloudAiKeySavedPill = document.getElementById('cloudAiKeySavedPill') as HTMLElement | null;
    this.cloudAiKeyHint = document.getElementById('cloudAiKeyHint') as HTMLElement | null;
    this.btnToggleChangeKey = document.getElementById('btnToggleChangeKey') as HTMLButtonElement | null;
    this.btnDeleteCloudAiKey = document.getElementById('btnDeleteCloudAiKey') as HTMLButtonElement | null;
    this.cloudAiKeyInputWrapper = document.getElementById('cloudAiKeyInputWrapper') as HTMLElement | null;
    this.cloudAiKeyNotSet = document.getElementById('cloudAiKeyNotSet') as HTMLElement | null;
    this.cloudAiKeyInput = document.getElementById('cloudAiKeyInput') as HTMLInputElement | null;
    this.btnSaveCloudAiKey = document.getElementById('btnSaveCloudAiKey') as HTMLButtonElement | null;
    this.btnSaveCloudAiKeyText = document.getElementById('btnSaveCloudAiKeyText');
    this.cloudAiModelContainer = document.getElementById('cloudAiModelContainer') as HTMLElement | null;
    this.btnRefreshModels = document.getElementById('btnRefreshModels') as HTMLButtonElement | null;
    this.cloudAiModelSelect = document.getElementById('cloudAiModelSelect') as HTMLSelectElement | null;
    this.btnApplyModel = document.getElementById('btnApplyModel') as HTMLButtonElement | null;
    this.customModelInputWrapper = document.getElementById('customModelInputWrapper') as HTMLElement | null;
    this.cloudAiCustomModelInput = document.getElementById('cloudAiCustomModelInput') as HTMLInputElement | null;
    this.btnApplyCustomModel = document.getElementById('btnApplyCustomModel') as HTMLButtonElement | null;
    this.cloudAiStatusFeedback = document.getElementById('cloudAiStatusFeedback') as HTMLElement | null;

    // Google Gemini Decisions Elements (optional for backward compatibility)
    this.toggleDecisionEngine = document.getElementById('toggleDecisionEngine') as HTMLInputElement | null;
    this.decisionSummaryRow = document.getElementById('decisionSummaryRow') as HTMLElement | null;
    this.decisionSummarySubtitle = document.getElementById('decisionSummarySubtitle') as HTMLElement | null;
    this.btnToggleDecisionDetails = document.getElementById('btnToggleDecisionDetails') as HTMLButtonElement | null;
    this.decisionSettingsArea = document.getElementById('decisionSettingsArea') as HTMLElement | null;
    this.btnCollapseDecision = document.getElementById('btnCollapseDecision') as HTMLButtonElement | null;
    this.decisionKeySavedPill = document.getElementById('decisionKeySavedPill') as HTMLElement | null;
    this.decisionKeyHint = document.getElementById('decisionKeyHint') as HTMLElement | null;
    this.btnToggleChangeDecisionKey = document.getElementById('btnToggleChangeDecisionKey') as HTMLButtonElement | null;
    this.btnDeleteDecisionKey = document.getElementById('btnDeleteDecisionKey') as HTMLButtonElement | null;
    this.decisionKeyInputWrapper = document.getElementById('decisionKeyInputWrapper') as HTMLElement | null;
    this.decisionKeyNotSet = document.getElementById('decisionKeyNotSet') as HTMLElement | null;
    this.decisionKeyInput = document.getElementById('decisionKeyInput') as HTMLInputElement | null;
    this.btnSaveDecisionKey = document.getElementById('btnSaveDecisionKey') as HTMLButtonElement | null;
    this.decisionModelSelect = document.getElementById('decisionModelSelect') as HTMLSelectElement | null;
    this.toggleDecisionCascadeGroq = document.getElementById('toggleDecisionCascadeGroq') as HTMLInputElement | null;
    this.btnTestDecisionConnection = document.getElementById('btnTestDecisionConnection') as HTMLButtonElement | null;
    this.decisionStatusFeedback = document.getElementById('decisionStatusFeedback') as HTMLElement | null;

    // Confirmation Sheet Elements
    this.confirmSheetBackdrop = document.getElementById('confirmSheetBackdrop') as HTMLElement | null;
    this.confirmSheetTitle = document.getElementById('confirmSheetTitle') as HTMLElement | null;
    this.confirmSheetBody = document.getElementById('confirmSheetBody') as HTMLElement | null;
    this.btnConfirmAction = document.getElementById('btnConfirmAction') as HTMLButtonElement | null;
    this.btnCancelAction = document.getElementById('btnCancelAction') as HTMLButtonElement | null;

    this.initDebugMode();
    this.initStrictFieldProtection();
    this.checkAI();
    this.initCloudAI();
    this.initDecisionEngine();
    this.initConfirmSheet();
    this.bindEvents();
  }

  private cleanDomain(raw: string): string {
    return UserWhitelistManager.normalizeDomain(raw);
  }

  private initConfirmSheet(): void {
    this.btnConfirmAction?.addEventListener('click', async () => {
      if (this.activeConfirmCallback) {
        const callback = this.activeConfirmCallback;
        this.closeConfirmDialog();
        await callback();
      } else {
        this.closeConfirmDialog();
      }
    });

    this.btnCancelAction?.addEventListener('click', () => {
      this.closeConfirmDialog();
    });

    this.confirmSheetBackdrop?.addEventListener('click', (e) => {
      if (e.target === this.confirmSheetBackdrop) {
        this.closeConfirmDialog();
      }
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && this.confirmSheetBackdrop && !this.confirmSheetBackdrop.classList.contains('hidden')) {
        this.closeConfirmDialog();
      }
    });
  }

  public showConfirmDialog(options: {
    title: string;
    body: string;
    confirmText?: string;
    onConfirm: () => Promise<void> | void;
  }): void {
    if (!this.confirmSheetBackdrop) {
      if (confirm(`${options.title}\n\n${options.body}`)) {
        options.onConfirm();
      }
      return;
    }

    if (this.confirmSheetTitle) this.confirmSheetTitle.textContent = options.title;
    if (this.confirmSheetBody) this.confirmSheetBody.textContent = options.body;
    if (this.btnConfirmAction) {
      this.btnConfirmAction.textContent = options.confirmText || 'Підтвердити';
    }

    this.activeConfirmCallback = options.onConfirm;
    this.confirmSheetBackdrop.classList.remove('hidden');
    this.confirmSheetBackdrop.setAttribute('aria-hidden', 'false');
  }

  private closeConfirmDialog(): void {
    if (!this.confirmSheetBackdrop) return;
    this.confirmSheetBackdrop.classList.add('hidden');
    this.confirmSheetBackdrop.setAttribute('aria-hidden', 'true');
    this.activeConfirmCallback = null;
  }

  private clearManualError(): void {
    if (this.manualHostInput) this.manualHostInput.classList.remove('is-invalid');
    if (this.manualHostError) this.manualHostError.classList.add('hidden');
  }

  private showManualError(msg?: string): void {
    if (this.manualHostInput) {
      this.manualHostInput.classList.remove('is-invalid');
      void this.manualHostInput.offsetWidth; // Trigger reflow for shake animation
      this.manualHostInput.classList.add('is-invalid');
      this.manualHostInput.focus();
    }
    if (this.manualHostError) {
      if (msg) this.manualHostError.textContent = msg;
      this.manualHostError.classList.remove('hidden');
    }
  }

  public async renderWhitelist(): Promise<void> {
    const domains = await UserWhitelistManager.getDomains();
    if (this.whitelistTitle) {
      this.whitelistTitle.innerText = `${i18n.getMessage('settingsWhitelistBase')} (${domains.length})`;
    }

    if (!this.whitelistUl) return;
    this.whitelistUl.innerHTML = '';

    if (domains.length === 0) {
      this.whitelistUl.innerHTML = `
        <li class="empty-state">
          <div class="empty-state-icon">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            </svg>
          </div>
          <div class="empty-state-title">${i18n.getMessage('settingsEmptyWhitelistTitle')}</div>
          <div class="empty-state-desc">${i18n.getMessage('settingsEmptyWhitelistDesc')}</div>
        </li>
      `;
      if (this.btnClearAllWhitelist) {
        this.btnClearAllWhitelist.style.display = 'none';
      }
      return;
    }

    if (this.btnClearAllWhitelist) {
      this.btnClearAllWhitelist.style.display = '';
    }

    domains.sort().forEach((domain) => {
      const li = document.createElement('li');
      li.className = 'list-entry';
      li.innerHTML = `
        <span class="domain-name">${domain}</span>
        <button type="button" class="btn-remove" title="Видалити зі списку" aria-label="Видалити ${domain}">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
        </button>
      `;

      const btnRemove = li.querySelector('.btn-remove');
      btnRemove?.addEventListener('click', async () => {
        await UserWhitelistManager.removeDomain(domain);
        this.showToast(`Видалено: ${domain}`);
        await this.renderWhitelist();
        this.onWhitelistChanged();
      });

      this.whitelistUl.appendChild(li);
    });
  }

  private syncDebugModeToggle(): void {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(['debugModeEnabled'], (res) => {
        if (this.toggleDebugMode) {
          this.toggleDebugMode.checked = !!res.debugModeEnabled;
        }
      });
    }
  }

  private initDebugMode(): void {
    this.syncDebugModeToggle();

    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if ((!areaName || areaName === 'local') && changes.debugModeEnabled && this.toggleDebugMode) {
          this.toggleDebugMode.checked = !!changes.debugModeEnabled.newValue;
        }
      });
    }

    this.toggleDebugMode?.addEventListener('change', (e) => {
      const isChecked = (e.target as HTMLInputElement).checked;
      chrome.storage.local.set({ debugModeEnabled: isChecked });

      // Миттєво надсилаємо команду всім відкритим вкладкам браузера
      if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
        chrome.tabs.query({}, (tabs) => {
          tabs.forEach((tab) => {
            if (tab.id) {
              chrome.tabs.sendMessage(tab.id, {
                type: 'SET_DEBUG_MODE',
                enabled: isChecked,
              }).catch(() => {});
            }
          });
        });
      }

      // Також сповіщаємо background service worker для централізованої синхронізації
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({
          type: 'SET_DEBUG_MODE',
          enabled: isChecked,
        }).catch(() => {});
      }

      this.showToast(isChecked ? 'Дебагер активовано на сторінках' : 'Дебагер вимкнено');
    });

    // Дозволяємо перемикати дебагер кліком по всьому інтерактивному рядку
    const row = document.getElementById('rowToggleDebugMode');
    row?.addEventListener('click', (e) => {
      if ((e.target as HTMLElement).closest('.ios-switch')) return;
      if (this.toggleDebugMode) {
        this.toggleDebugMode.checked = !this.toggleDebugMode.checked;
        this.toggleDebugMode.dispatchEvent(new Event('change'));
      }
    });
  }

  private syncStrictFieldProtectionToggle(): void {
    if (!this.toggleStrictFieldProtection) return;
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(['strictFieldProtection'], (res) => {
        if (this.toggleStrictFieldProtection) {
          this.toggleStrictFieldProtection.checked = !!res.strictFieldProtection;
        }
      });
    }
  }

  private initStrictFieldProtection(): void {
    this.syncStrictFieldProtectionToggle();

    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if ((!areaName || areaName === 'local') && changes.strictFieldProtection && this.toggleStrictFieldProtection) {
          this.toggleStrictFieldProtection.checked = !!changes.strictFieldProtection.newValue;
        }
      });
    }

    this.toggleStrictFieldProtection?.addEventListener('change', (e) => {
      const isChecked = (e.target as HTMLInputElement).checked;
      if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
        chrome.storage.local.set({ strictFieldProtection: isChecked });
      }

      if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
        chrome.tabs.query({}, (tabs) => {
          tabs.forEach((tab) => {
            if (tab.id) {
              chrome.tabs.sendMessage(tab.id, {
                type: 'SET_STRICT_FIELD_PROTECTION',
                enabled: isChecked,
              }).catch(() => {});
            }
          });
        });
      }

      this.showToast(
        isChecked ? 'Суворий режим захисту полів увімкнено' : 'Спокійний режим захисту полів увімкнено'
      );
    });

    const row = document.getElementById('rowToggleStrictFieldProtection');
    row?.addEventListener('click', (e) => {
      if ((e.target as HTMLElement).closest('.ios-switch')) return;
      if (this.toggleStrictFieldProtection) {
        this.toggleStrictFieldProtection.checked = !this.toggleStrictFieldProtection.checked;
        this.toggleStrictFieldProtection.dispatchEvent(new Event('change'));
      }
    });
  }

  private async checkAI(): Promise<void> {
    if (!this.aiStatusText) return;

    let provider: any = null;
    const globalObj = typeof globalThis !== 'undefined' ? globalThis : window;
    if (typeof (globalObj as any).LanguageModel !== 'undefined') provider = (globalObj as any).LanguageModel;
    else if (typeof (globalObj as any).ai !== 'undefined' && (globalObj as any).ai.languageModel) {
      provider = (globalObj as any).ai.languageModel;
    }

    if (provider) {
      try {
        if (typeof provider.capabilities === 'function') {
          const caps = await provider.capabilities();
          this.aiStatusText.textContent =
            caps?.available === 'no' ? i18n.getMessage('settingsAiStatusDownloading') : i18n.getMessage('settingsAiStatusActiveReady');
          this.aiStatusText.style.color = caps?.available === 'no' ? 'var(--sanctuary-amber-ink)' : 'var(--sanctuary-green-ink)';
        } else if (typeof provider.create === 'function') {
          this.aiStatusText.textContent = i18n.getMessage('settingsAiStatusActiveReady');
          this.aiStatusText.style.color = 'var(--sanctuary-green-ink)';
        } else {
          throw new Error('No create method');
        }
      } catch {
        this.aiStatusText.textContent = i18n.getMessage('settingsAiStatusPromptApi');
        this.aiStatusText.style.color = 'var(--sanctuary-green-ink)';
      }
    } else {
      this.aiStatusText.textContent = i18n.getMessage('settingsAiStatusHeuristic');
      this.aiStatusText.style.color = 'var(--sanctuary-amber-ink)';
    }
  }

  private async initCloudAI(): Promise<void> {
    const config = await SecureKeyStore.getConfig();

    if (this.toggleCloudAi) {
      this.toggleCloudAi.checked = config.enabled;
    }

    if (this.cloudAiProviderSelect) {
      this.cloudAiProviderSelect.value = 'groq';
    }

    // Завантажуємо кешовані моделі для Groq з локального сховища
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(['groq_cached_models'], async (res) => {
        if (Array.isArray(res.groq_cached_models) && res.groq_cached_models.length > 0) {
          this.cachedDynamicModels['groq'] = res.groq_cached_models;
        }
        await this.renderCloudAiState();
      });
    } else {
      await this.renderCloudAiState();
    }
  }

  public setCloudAiDrawer(open: boolean): void {
    if (!this.cloudAiSettingsArea) return;
    if (open) {
      this.cloudAiSettingsArea.classList.remove('hidden');
      this.btnToggleCloudAiDetails?.classList.add('rotated');
      this.btnToggleCloudAiDetails?.setAttribute('aria-expanded', 'true');
    } else {
      this.cloudAiSettingsArea.classList.add('hidden');
      this.btnToggleCloudAiDetails?.classList.remove('rotated');
      this.btnToggleCloudAiDetails?.setAttribute('aria-expanded', 'false');
    }
  }

  public toggleCloudAiDrawer(): void {
    const isClosed = !this.cloudAiSettingsArea || this.cloudAiSettingsArea.classList.contains('hidden');
    this.setCloudAiDrawer(isClosed);
  }

  private updateCloudAiSummary(key: string | null, config: { enabled?: boolean; model?: string }): void {
    if (!this.cloudAiSummarySubtitle) return;
    const isEnabled = !!config.enabled;
    const model = config.model || 'qwen/qwen3.8-27b';

    if (key) {
      if (isEnabled) {
        this.cloudAiSummarySubtitle.textContent = i18n.getMessage('settingsCloudAiActiveWithModel', [model]);
        this.cloudAiSummarySubtitle.style.color = 'var(--sanctuary-green-ink)';
      } else {
        this.cloudAiSummarySubtitle.textContent = i18n.getMessage('settingsCloudAiDisabledConfigured');
        this.cloudAiSummarySubtitle.style.color = 'var(--sanctuary-ink-secondary)';
      }
    } else {
      this.cloudAiSummarySubtitle.textContent = i18n.getMessage('settingsCloudAiNeedsKey');
      this.cloudAiSummarySubtitle.style.color = 'var(--sanctuary-amber-ink)';
    }
  }

  private async renderCloudAiState(): Promise<void> {
    const key = await SecureKeyStore.getApiKey('groq');
    const hint = await SecureKeyStore.getKeyHint('groq');
    const config = await SecureKeyStore.getConfig();

    this.updateCloudAiSummary(key, config);

    if (key) {
      // 1. Стан: Ключ налаштовано
      if (this.cloudAiKeySavedPill) this.cloudAiKeySavedPill.classList.remove('hidden');
      if (this.cloudAiKeyHint) this.cloudAiKeyHint.textContent = hint || 'gsk_••••••••';
      if (this.cloudAiKeyInputWrapper) this.cloudAiKeyInputWrapper.classList.add('hidden');
      if (this.cloudAiKeyNotSet) this.cloudAiKeyNotSet.classList.add('hidden');

      // Показуємо блок моделей
      if (this.cloudAiModelContainer) this.cloudAiModelContainer.classList.remove('hidden');

      const dynamicModels = this.cachedDynamicModels['groq'] || [];
      this.populateModelsSelect(dynamicModels, config.model || 'qwen/qwen3.8-27b');
    } else {
      // 2. Стан: Ключ ще не введено (початковий мінімалістичний стан)
      if (this.cloudAiKeySavedPill) this.cloudAiKeySavedPill.classList.add('hidden');
      if (this.cloudAiKeyInputWrapper) this.cloudAiKeyInputWrapper.classList.remove('hidden');
      if (this.cloudAiKeyNotSet) this.cloudAiKeyNotSet.classList.remove('hidden');
      if (this.cloudAiModelContainer) this.cloudAiModelContainer.classList.add('hidden');
      if (this.cloudAiKeyInput) this.cloudAiKeyInput.value = '';
    }
  }

  private populateModelsSelect(models: Array<{ id: string; label: string }>, selectedModel?: string): void {
    if (!this.cloudAiModelSelect) return;
    this.cloudAiModelSelect.innerHTML = '';

    const standardModelId = 'qwen/qwen3.8-27b';
    const targetModel = selectedModel || standardModelId;

    // Створюємо робочий масив моделей з обов'язковою наявністю qwen/qwen3.8-27b на початку
    const list = [...models];
    const qwenIndex = list.findIndex((m) => m.id === standardModelId || m.id.toLowerCase().includes('qwen3.8'));

    if (qwenIndex === -1) {
      list.unshift({
        id: standardModelId,
        label: `${standardModelId} (Стандарт)`,
      });
    } else {
      const [qwenModel] = list.splice(qwenIndex, 1);
      list.unshift({
        id: qwenModel.id,
        label: qwenModel.label.includes('(Стандарт)') ? qwenModel.label : `${qwenModel.id} (Стандарт)`,
      });
    }

    let matchFound = false;
    list.forEach((m) => {
      const opt = document.createElement('option');
      opt.value = m.id;
      opt.textContent = m.label;
      if (m.id === targetModel || (!matchFound && m.id === standardModelId)) {
        opt.selected = true;
        matchFound = true;
      }
      this.cloudAiModelSelect!.appendChild(opt);
    });

    const customOpt = document.createElement('option');
    customOpt.value = '__custom__';
    customOpt.textContent = 'Вказати іншу модель...';
    this.cloudAiModelSelect.appendChild(customOpt);

    if (selectedModel && !matchFound) {
      customOpt.selected = true;
      if (this.customModelInputWrapper) {
        this.customModelInputWrapper.classList.remove('hidden');
      }
      if (this.cloudAiCustomModelInput) this.cloudAiCustomModelInput.value = selectedModel;
    } else {
      if (this.customModelInputWrapper) this.customModelInputWrapper.classList.add('hidden');
    }
  }

  private setSaveButtonState(state: 'idle' | 'loading' | 'success'): void {
    if (!this.btnSaveCloudAiKey) return;
    if (state === 'loading') {
      this.btnSaveCloudAiKey.disabled = true;
      if (this.btnSaveCloudAiKeyText) {
        this.btnSaveCloudAiKeyText.textContent = 'Підключення...';
      }
    } else if (state === 'success') {
      this.btnSaveCloudAiKey.disabled = false;
      if (this.btnSaveCloudAiKeyText) {
        this.btnSaveCloudAiKeyText.textContent = 'Підключено';
      }
      setTimeout(() => {
        if (this.btnSaveCloudAiKeyText) {
          this.btnSaveCloudAiKeyText.textContent = 'Підключити';
        }
      }, 2500);
    } else {
      this.btnSaveCloudAiKey.disabled = false;
      if (this.btnSaveCloudAiKeyText) {
        this.btnSaveCloudAiKeyText.textContent = 'Підключити';
      }
    }
  }

  private async refreshModelsFromApi(keyOverride?: string): Promise<boolean> {
    const apiKey = keyOverride || this.cloudAiKeyInput?.value?.trim() || (await SecureKeyStore.getApiKey('groq'));

    if (!apiKey) {
      this.showFeedback('Введіть Groq API ключ для підключення', false);
      return false;
    }

    if (this.btnRefreshModels) {
      this.btnRefreshModels.disabled = true;
      this.btnRefreshModels.classList.add('is-loading');
    }
    this.showFeedback('Підключення до Groq API...', true);

    try {
      const resp = await chrome.runtime.sendMessage({
        type: 'FETCH_CLOUD_MODELS',
        payload: { provider: 'groq', apiKey },
      });

      if (resp && resp.success && Array.isArray(resp.models)) {
        this.cachedDynamicModels['groq'] = resp.models;

        if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
          chrome.storage.local.set({ groq_cached_models: resp.models });
        }

        const config = await SecureKeyStore.getConfig();
        let chosenModel = config.model;
        if (!chosenModel || chosenModel === 'llama-3.3-70b-versatile') {
          chosenModel = 'qwen/qwen3.8-27b';
          await SecureKeyStore.saveConfig({ provider: 'groq', model: chosenModel });
        }

        await this.renderCloudAiState();
        this.showFeedback(`Каталог Groq синхронізовано (${resp.models.length} моделей)`, true);
        return true;
      } else {
        this.showFeedback(`Помилка Groq API: ${resp?.error || 'Не вдалося отримати моделі'}`, false);
        return false;
      }
    } catch (err: any) {
      this.showFeedback(`Помилка зв'язку: ${err?.message || err}`, false);
      return false;
    } finally {
      if (this.btnRefreshModels) {
        this.btnRefreshModels.disabled = false;
        this.btnRefreshModels.classList.remove('is-loading');
      }
    }
  }

  private showFeedback(text: string, isSuccess: boolean): void {
    if (!this.cloudAiStatusFeedback) return;
    this.cloudAiStatusFeedback.classList.remove('hidden', 'success', 'error');
    this.cloudAiStatusFeedback.classList.add(isSuccess ? 'success' : 'error');
    this.cloudAiStatusFeedback.textContent = text;
  }

  private showDecisionFeedback(text: string, isSuccess: boolean): void {
    if (!this.decisionStatusFeedback) return;
    this.decisionStatusFeedback.classList.remove('hidden', 'success', 'error');
    this.decisionStatusFeedback.classList.add(isSuccess ? 'success' : 'error');
    this.decisionStatusFeedback.textContent = text;
  }

  public setDecisionDrawer(open: boolean): void {
    if (!this.decisionSettingsArea) return;
    if (open) {
      this.decisionSettingsArea.classList.remove('hidden');
      this.btnToggleDecisionDetails?.classList.add('rotated');
      this.btnToggleDecisionDetails?.setAttribute('aria-expanded', 'true');
    } else {
      this.decisionSettingsArea.classList.add('hidden');
      this.btnToggleDecisionDetails?.classList.remove('rotated');
      this.btnToggleDecisionDetails?.setAttribute('aria-expanded', 'false');
    }
  }

  public toggleDecisionDrawer(): void {
    const isClosed = !this.decisionSettingsArea || this.decisionSettingsArea.classList.contains('hidden');
    this.setDecisionDrawer(isClosed);
  }

  private updateDecisionSummary(
    key: string | null,
    config: { decisionEngineEnabled?: boolean; decisionModel?: string }
  ): void {
    if (!this.decisionSummarySubtitle) return;
    const isEnabled = !!config.decisionEngineEnabled;
    const model = config.decisionModel || 'gemini-decision-2';

    if (key) {
      if (isEnabled) {
        this.decisionSummarySubtitle.textContent = i18n.getMessage('settingsDecisionActiveWithModel', [model]) || `${model} (Активно)`;
        this.decisionSummarySubtitle.style.color = 'var(--sanctuary-green-ink)';
      } else {
        this.decisionSummarySubtitle.textContent = i18n.getMessage('settingsDecisionDisabledConfigured') || 'Вимкнено (ключ збережено)';
        this.decisionSummarySubtitle.style.color = 'var(--sanctuary-ink-secondary)';
      }
    } else {
      this.decisionSummarySubtitle.textContent = i18n.getMessage('settingsDecisionSubtitle') || 'Потрібно налаштувати ключ';
      this.decisionSummarySubtitle.style.color = 'var(--sanctuary-amber-ink)';
    }
  }

  private async renderDecisionState(): Promise<void> {
    if (!this.toggleDecisionEngine && !this.decisionSummaryRow) return;
    const key = await SecureKeyStore.getApiKey('gemini_decisions');
    const hint = await SecureKeyStore.getKeyHint('gemini_decisions');
    const config = await SecureKeyStore.getConfig();

    if (this.toggleDecisionEngine) {
      this.toggleDecisionEngine.checked = !!config.decisionEngineEnabled;
    }
    if (this.decisionModelSelect) {
      this.decisionModelSelect.value = config.decisionModel || 'gemini-decision-2';
    }
    if (this.toggleDecisionCascadeGroq) {
      this.toggleDecisionCascadeGroq.checked = config.decisionCascadeGroqXai !== false;
    }

    this.updateDecisionSummary(key, config);

    if (key) {
      this.decisionKeySavedPill?.classList.remove('hidden');
      if (this.decisionKeyHint) this.decisionKeyHint.textContent = hint || 'AQ.••••••••';
      this.decisionKeyInputWrapper?.classList.add('hidden');
      this.decisionKeyNotSet?.classList.add('hidden');
    } else {
      this.decisionKeySavedPill?.classList.add('hidden');
      this.decisionKeyInputWrapper?.classList.remove('hidden');
      this.decisionKeyNotSet?.classList.remove('hidden');
      if (this.decisionKeyInput) this.decisionKeyInput.value = '';
    }
  }

  private async initDecisionEngine(): Promise<void> {
    if (!this.toggleDecisionEngine && !this.decisionSummaryRow) return;
    await this.renderDecisionState();
  }

  private bindEvents(): void {
    // Whitelist Manual Add Toggle
    this.btnToggleManualAdd?.addEventListener('click', () => {
      if (!this.manualAddRow) return;
      const isHidden = this.manualAddRow.classList.contains('hidden');
      if (isHidden) {
        this.manualAddRow.classList.remove('hidden');
        if (this.btnToggleManualAdd) this.btnToggleManualAdd.textContent = 'Закрити';
        this.manualHostInput?.focus();
      } else {
        this.manualAddRow.classList.add('hidden');
        if (this.btnToggleManualAdd) this.btnToggleManualAdd.textContent = '+ Додати';
        this.clearManualError();
      }
    });

    // Cloud AI Switch
    this.toggleCloudAi?.addEventListener('change', async (e) => {
      const isEnabled = (e.target as HTMLInputElement).checked;
      const key = await SecureKeyStore.getApiKey('groq');
      const config = await SecureKeyStore.getConfig();

      if (isEnabled && !key) {
        this.setCloudAiDrawer(true);
        this.cloudAiKeyInput?.focus();
        this.showToast('Введіть Groq API ключ для підключення');
      }

      await SecureKeyStore.saveConfig({ enabled: isEnabled, provider: 'groq' });
      this.updateCloudAiSummary(key, { ...config, enabled: isEnabled });
      this.showToast(isEnabled ? 'Хмарний арбітраж Groq активовано' : 'Хмарний арбітраж вимкнено');
    });

    // Cloud AI Drawer Toggles
    this.btnToggleCloudAiDetails?.addEventListener('click', (e) => {
      e.stopPropagation();
      this.toggleCloudAiDrawer();
    });

    this.cloudAiSummaryRow?.addEventListener('click', (e) => {
      if ((e.target as HTMLElement).closest('.ios-switch')) return;
      if ((e.target as HTMLElement).closest('.btn-disclosure')) return;
      this.toggleCloudAiDrawer();
    });

    this.btnCollapseCloudAi?.addEventListener('click', () => {
      this.setCloudAiDrawer(false);
    });

    // Refresh Models from Provider API (subtle header button)
    this.btnRefreshModels?.addEventListener('click', async () => {
      await this.refreshModelsFromApi();
    });

    // Toggle Change Key Form
    this.btnToggleChangeKey?.addEventListener('click', () => {
      if (!this.cloudAiKeyInputWrapper) return;
      const isHidden = this.cloudAiKeyInputWrapper.classList.contains('hidden');
      if (isHidden) {
        this.cloudAiKeyInputWrapper.classList.remove('hidden');
        if (this.btnToggleChangeKey) this.btnToggleChangeKey.textContent = 'Скасувати';
        this.cloudAiKeyInput?.focus();
      } else {
        this.cloudAiKeyInputWrapper.classList.add('hidden');
        if (this.btnToggleChangeKey) this.btnToggleChangeKey.textContent = 'Змінити';
      }
    });

    // Cloud AI Model Dropdown Change
    this.cloudAiModelSelect?.addEventListener('change', (e) => {
      const val = (e.target as HTMLSelectElement).value;
      if (val === '__custom__') {
        if (this.customModelInputWrapper) this.customModelInputWrapper.classList.remove('hidden');
        this.cloudAiCustomModelInput?.focus();
      } else {
        if (this.customModelInputWrapper) this.customModelInputWrapper.classList.add('hidden');
      }
    });

    // Apply Model from Dropdown (Explicit "Вибрати" Action)
    this.btnApplyModel?.addEventListener('click', async () => {
      if (!this.cloudAiModelSelect) return;
      const val = this.cloudAiModelSelect.value;
      if (val === '__custom__') {
        if (this.customModelInputWrapper) this.customModelInputWrapper.classList.remove('hidden');
        this.cloudAiCustomModelInput?.focus();
      } else {
        if (this.customModelInputWrapper) this.customModelInputWrapper.classList.add('hidden');
        await SecureKeyStore.saveConfig({ provider: 'groq', model: val });
        this.showToast(`Вибрано модель: ${val}`);
        this.showFeedback(`Активна модель: ${val}`, true);
        const key = await SecureKeyStore.getApiKey('groq');
        const config = await SecureKeyStore.getConfig();
        this.updateCloudAiSummary(key, { ...config, model: val });
      }
    });

    // Apply Custom Model
    this.btnApplyCustomModel?.addEventListener('click', async () => {
      const customModel = this.cloudAiCustomModelInput?.value?.trim();
      if (!customModel) {
        this.showFeedback('Введіть назву моделі', false);
        return;
      }
      await SecureKeyStore.saveConfig({ provider: 'groq', model: customModel });
      this.showToast(`Вибрано модель: ${customModel}`);
      this.showFeedback(`Активна модель: ${customModel}`, true);
      const key = await SecureKeyStore.getApiKey('groq');
      const config = await SecureKeyStore.getConfig();
      this.updateCloudAiSummary(key, { ...config, model: customModel });
    });

    // Save Groq API Key & Auto-connect (Unified "Підключити" action)
    const saveKeyAction = async () => {
      const val = this.cloudAiKeyInput?.value?.trim() || '';

      if (!val) {
        this.showFeedback('Вставте Groq API ключ для підключення', false);
        return;
      }

      this.setSaveButtonState('loading');
      try {
        await SecureKeyStore.saveApiKey('groq', val, 'device_encrypted');
        await SecureKeyStore.saveConfig({ provider: 'groq', model: 'qwen/qwen3.8-27b', enabled: true });
        if (this.toggleCloudAi) this.toggleCloudAi.checked = true;

        if (this.cloudAiKeyInput) this.cloudAiKeyInput.value = '';
        this.showToast('Groq підключено · Модель qwen/qwen3.8-27b');

        const success = await this.refreshModelsFromApi(val);
        this.setSaveButtonState(success ? 'success' : 'idle');
        await this.renderCloudAiState();

        if (this.cloudAiKeySavedPill) {
          this.cloudAiKeySavedPill.classList.add('just-connected');
          setTimeout(() => {
            this.cloudAiKeySavedPill?.classList.remove('just-connected');
          }, 700);
        }
      } catch (err: any) {
        this.showFeedback(`Помилка підключення: ${err?.message || err}`, false);
        this.setSaveButtonState('idle');
      }
    };

    this.btnSaveCloudAiKey?.addEventListener('click', saveKeyAction);

    this.cloudAiKeyInput?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        saveKeyAction();
      }
    });

    // Delete Groq Key (Disconnect) with Apple Confirmation Sheet
    this.btnDeleteCloudAiKey?.addEventListener('click', () => {
      this.showConfirmDialog({
        title: 'Відключити Groq Cloud?',
        body: 'Збережений API-ключ буде стерто з безпечного сховища пристрою. Хмарний арбітраж буде вимкнено.',
        confirmText: 'Відключити',
        onConfirm: async () => {
          if (this.cloudAiKeySavedPill) {
            this.cloudAiKeySavedPill.classList.add('disconnecting');
            setTimeout(async () => {
              await SecureKeyStore.deleteApiKey('groq');
              await SecureKeyStore.saveConfig({ enabled: false });
              if (this.toggleCloudAi) this.toggleCloudAi.checked = false;
              if (this.cloudAiKeySavedPill) this.cloudAiKeySavedPill.classList.remove('disconnecting');
              await this.renderCloudAiState();
              if (this.cloudAiStatusFeedback) this.cloudAiStatusFeedback.classList.add('hidden');
              this.showToast('Groq відключено');
            }, 300);
          } else {
            await SecureKeyStore.deleteApiKey('groq');
            await SecureKeyStore.saveConfig({ enabled: false });
            if (this.toggleCloudAi) this.toggleCloudAi.checked = false;
            await this.renderCloudAiState();
            if (this.cloudAiStatusFeedback) this.cloudAiStatusFeedback.classList.add('hidden');
            this.showToast('Groq відключено');
          }
        },
      });
    });

    // Add domain to whitelist with inline validation (no alert())
    this.btnAddManual?.addEventListener('click', async () => {
      const rawVal = this.manualHostInput.value;
      const domain = this.cleanDomain(rawVal);
      if (!domain || domain.length < 3 || !domain.includes('.')) {
        this.showManualError('Введіть коректну адресу сайту (наприклад: domain.ua)');
        return;
      }

      await UserWhitelistManager.allowDomain(domain);
      this.manualHostInput.value = '';
      this.clearManualError();
      if (this.manualAddRow) this.manualAddRow.classList.add('hidden');
      if (this.btnToggleManualAdd) this.btnToggleManualAdd.textContent = '+ Додати';
      this.showToast(`Додано до довірених: ${domain}`);
      await this.renderWhitelist();
      this.onWhitelistChanged();
    });

    this.manualHostInput?.addEventListener('input', () => {
      this.clearManualError();
    });

    this.manualHostInput?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        this.btnAddManual.click();
      }
    });

    // Clear all whitelist with Apple Confirmation Sheet (no confirm())
    this.btnClearAllWhitelist?.addEventListener('click', async () => {
      const domains = await UserWhitelistManager.getDomains();
      if (domains.length === 0) {
        this.showToast('Список довірених сайтів уже порожній');
        return;
      }

      this.showConfirmDialog({
        title: i18n.getMessage('settingsClearWhitelistConfirmTitle'),
        body: `Цю дію неможливо скасувати. Всі ${domains.length} сайтів буде видалено зі списку винятків.`,
        confirmText: 'Очистити список',
        onConfirm: async () => {
          await UserWhitelistManager.clearAll();
          this.showToast('Список довірених сайтів очищено');
          await this.renderWhitelist();
          this.onWhitelistChanged();
        },
      });
    });

    // ── Google Gemini Decisions Controls ──
    this.toggleDecisionEngine?.addEventListener('change', async (e) => {
      const isEnabled = (e.target as HTMLInputElement).checked;
      const key = await SecureKeyStore.getApiKey('gemini_decisions');
      const config = await SecureKeyStore.getConfig();

      if (isEnabled && !key) {
        this.setDecisionDrawer(true);
        this.decisionKeyInput?.focus();
        this.showToast('Введіть ключ Google Decisions API');
      }

      await SecureKeyStore.saveConfig({ decisionEngineEnabled: isEnabled });
      this.updateDecisionSummary(key, { ...config, decisionEngineEnabled: isEnabled });
      this.showToast(isEnabled ? 'Gemini Decisions активовано' : 'Gemini Decisions вимкнено');
    });

    this.btnToggleDecisionDetails?.addEventListener('click', (e) => {
      e.stopPropagation();
      this.toggleDecisionDrawer();
    });

    this.decisionSummaryRow?.addEventListener('click', (e) => {
      if ((e.target as HTMLElement).closest('.ios-switch')) return;
      if ((e.target as HTMLElement).closest('.btn-disclosure')) return;
      this.toggleDecisionDrawer();
    });

    this.btnCollapseDecision?.addEventListener('click', () => {
      this.setDecisionDrawer(false);
    });

    this.btnToggleChangeDecisionKey?.addEventListener('click', () => {
      if (!this.decisionKeyInputWrapper) return;
      const isHidden = this.decisionKeyInputWrapper.classList.contains('hidden');
      if (isHidden) {
        this.decisionKeyInputWrapper.classList.remove('hidden');
        if (this.btnToggleChangeDecisionKey) this.btnToggleChangeDecisionKey.textContent = 'Скасувати';
        this.decisionKeyInput?.focus();
      } else {
        this.decisionKeyInputWrapper.classList.add('hidden');
        if (this.btnToggleChangeDecisionKey) this.btnToggleChangeDecisionKey.textContent = 'Змінити';
      }
    });

    const saveDecisionKeyAction = async () => {
      const val = this.decisionKeyInput?.value?.trim() || '';
      if (!val) {
        this.showDecisionFeedback('Вставте Google Decisions API ключ', false);
        return;
      }
      if (this.btnSaveDecisionKey) this.btnSaveDecisionKey.disabled = true;
      try {
        const model = this.decisionModelSelect?.value || 'gemini-decision-2';
        await SecureKeyStore.saveApiKey('gemini_decisions', val, 'device_encrypted');
        await SecureKeyStore.saveConfig({ decisionEngineEnabled: true, decisionModel: model });
        if (this.decisionKeyInput) this.decisionKeyInput.value = '';
        if (this.toggleDecisionEngine) this.toggleDecisionEngine.checked = true;
        await this.renderDecisionState();
        this.showDecisionFeedback('Ключ збережено (AES-GCM 256)', true);
        this.showToast(`Gemini Decisions підключено · ${model}`);
      } catch (err: any) {
        this.showDecisionFeedback(`Помилка збереження: ${err?.message || err}`, false);
      } finally {
        if (this.btnSaveDecisionKey) this.btnSaveDecisionKey.disabled = false;
      }
    };

    this.btnSaveDecisionKey?.addEventListener('click', saveDecisionKeyAction);
    this.decisionKeyInput?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') saveDecisionKeyAction();
    });

    this.btnDeleteDecisionKey?.addEventListener('click', () => {
      this.showConfirmDialog({
        title: 'Видалити ключ Gemini Decisions?',
        body: 'Збережений API-ключ буде стерто з безпечного сховища пристрою. Швидкий класифікатор буде вимкнено.',
        confirmText: 'Видалити',
        onConfirm: async () => {
          await SecureKeyStore.deleteApiKey('gemini_decisions');
          await SecureKeyStore.saveConfig({ decisionEngineEnabled: false });
          if (this.toggleDecisionEngine) this.toggleDecisionEngine.checked = false;
          await this.renderDecisionState();
          this.decisionStatusFeedback?.classList.add('hidden');
          this.showToast('Ключ Gemini Decisions видалено');
        },
      });
    });

    this.decisionModelSelect?.addEventListener('change', async () => {
      const model = this.decisionModelSelect?.value || 'gemini-decision-2';
      await SecureKeyStore.saveConfig({ decisionModel: model });
      const key = await SecureKeyStore.getApiKey('gemini_decisions');
      const config = await SecureKeyStore.getConfig();
      this.updateDecisionSummary(key, { ...config, decisionModel: model });
      this.showToast(`Модель класифікатора: ${model}`);
    });

    this.toggleDecisionCascadeGroq?.addEventListener('change', async (e) => {
      const cascade = (e.target as HTMLInputElement).checked;
      await SecureKeyStore.saveConfig({ decisionCascadeGroqXai: cascade });
      this.showToast(cascade ? 'Каскад із Groq увімкнено' : 'Каскад із Groq вимкнено');
    });

    this.btnTestDecisionConnection?.addEventListener('click', async () => {
      const model = this.decisionModelSelect?.value || 'gemini-decision-2';
      const typedKey = this.decisionKeyInput?.value?.trim() || undefined;
      if (this.btnTestDecisionConnection) this.btnTestDecisionConnection.disabled = true;
      this.showDecisionFeedback('Перевірка з’єднання з Gemini Decisions API...', true);

      try {
        const resp = await chrome.runtime.sendMessage({
          type: 'TEST_CLOUD_AI',
          payload: { provider: 'gemini_decisions', apiKey: typedKey, model },
        });
        if (resp?.success) {
          this.showDecisionFeedback(
            `Підключено · ${resp.modelUsed || model} (${resp.latencyMs ?? '?'} мс)`,
            true
          );
        } else {
          this.showDecisionFeedback(
            `Помилка: ${resp?.error || 'Не вдалося перевірити з’єднання'}`,
            false
          );
        }
      } catch (err: any) {
        this.showDecisionFeedback(`Помилка зв’язку: ${err?.message || err}`, false);
      } finally {
        if (this.btnTestDecisionConnection) this.btnTestDecisionConnection.disabled = false;
      }
    });
  }

  public async refresh(): Promise<void> {
    this.syncDebugModeToggle();
    this.syncStrictFieldProtectionToggle();
    await this.renderWhitelist();
    await this.initCloudAI();
    await this.initDecisionEngine();
    await this.checkAI();
  }
}
