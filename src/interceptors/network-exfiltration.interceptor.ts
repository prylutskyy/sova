import { VaultScanner } from '../heuristics/vault-scanner';
import { PersonalVaultManager } from '../core/personal-vault';
import { SensitiveAssetDetector } from '../heuristics/sensitive-asset-detector';
import { DomainTrustService } from '../core/domain-trust.service';
import { UserWhitelistManager } from '../core/user-whitelist';
import { ActiveThreatContext, ThreatAssessment } from '../types';
import { UnifiedFrictionModal } from '../ui/unified-modal';
import { DebuggerOverlay } from '../ui/debugger-overlay';
import {
  SOVA_NET_REQ_EVENT,
  NetShieldRequestDetail,
  extractQueryPayload,
} from './net-shield-main';

export interface NetworkExfiltrationInterceptorOptions {
  getActiveContext: () => ActiveThreatContext | null;
  getDebugMode: () => boolean;
}

export class NetworkExfiltrationInterceptor {
  private static options: NetworkExfiltrationInterceptorOptions | null = null;
  private static isInitialized = false;
  private static boundListener: ((e: Event) => void) | null = null;

  public static init(options: NetworkExfiltrationInterceptorOptions): void {
    this.options = options;
    if (this.isInitialized) return;
    this.listenForExfiltration();
    this.isInitialized = true;
  }

  public static destroy(): void {
    if (typeof window !== 'undefined' && this.boundListener) {
      window.removeEventListener(SOVA_NET_REQ_EVENT, this.boundListener, true);
    }
    this.boundListener = null;
    this.options = null;
    this.isInitialized = false;
  }

  /**
   * Отримує eTLD+1 домен (делегує до DomainTrustService)
   */
  public static getRegistrableDomain(hostname: string): string {
    return DomainTrustService.getRegistrableDomain(hostname);
  }

  /**
   * Перевіряє, чи належать два хости до одного сайту (Same-Site / eTLD+1).
   */
  public static isSameSite(targetHost: string, currentHost: string): boolean {
    return DomainTrustService.isSameSite(targetHost, currentHost);
  }

  private static listenForExfiltration(): void {
    if (typeof window === 'undefined') return;

    this.boundListener = (e: Event) => {
      const customEvent = e as CustomEvent<NetShieldRequestDetail | null | undefined>;
      const detail = customEvent.detail;
      if (!detail || typeof detail !== 'object' || typeof detail.url !== 'string') {
        return;
      }

      const url = detail.url;
      const rawBody = typeof detail.body === 'string' ? detail.body : '';
      const queryPayload = extractQueryPayload(url);
      const textToScan =
        queryPayload && !rawBody.includes(queryPayload)
          ? (rawBody ? `${rawBody}\n${queryPayload}` : queryPayload)
          : rawBody;

      if (!textToScan) return;

      let targetHost = '';
      try {
        targetHost = new URL(url, window.location.href).hostname;
      } catch {
        targetHost = url;
      }

      const currentHost = (typeof window !== 'undefined' && window.location ? window.location.hostname : '').toLowerCase();

      if (DomainTrustService.isExemptFromNetworkExfiltration(targetHost, currentHost)) {
        return;
      }

      const scanResult = VaultScanner.scanTextSync(textToScan);
      const matchedItems = scanResult?.matchedItems ?? [];
      let hasCriticalAssetLeak = false;
      let criticalAssetReason = '';

      if (matchedItems.length === 0) {
        const normalizedForAssetScan = textToScan.replace(/["'`]/g, ' ');
        const outboundEval = SensitiveAssetDetector.evaluateOutboundPayload({
          text: normalizedForAssetScan,
        });
        const assets = outboundEval.detectedAssets;
        if (assets.hasCvv || assets.hasSeedPhrase || (assets.hasCard && assets.hasExpiry)) {
          hasCriticalAssetLeak = true;
          criticalAssetReason = assets.hasSeedPhrase
            ? 'мнемонічної seed-фрази'
            : assets.hasCvv
              ? 'секретного коду CVV/CVC'
              : 'платіжних реквізитів картки';
        }
      }

      if (matchedItems.length > 0 || hasCriticalAssetLeak) {
        const vaultMatches = matchedItems.map((matchedItem) => ({
          matchedItem,
          detectedFieldLabel: matchedItem.label,
          matchType: 'VALUE_MATCH' as const,
          isDecoyAvailable: Boolean(matchedItem.decoyValue),
          tier: PersonalVaultManager.getCategoryTier(matchedItem.category),
        }));
        e.preventDefault();

        if (this.options?.getDebugMode()) {
          DebuggerOverlay.log(
            'S.O.V.A. NetShield',
            `Прихований витік даних на ${targetHost}`,
            '#EF4444'
          );
        }

        const transportLabel =
          detail.transport === 'beacon'
            ? 'navigator.sendBeacon'
            : detail.transport === 'xhr'
              ? 'XMLHttpRequest'
              : detail.transport === 'websocket'
                ? 'WebSocket'
                : 'fetch / API';

        const triggerMessage = hasCriticalAssetLeak
          ? `Виявлено приховану передачу ${criticalAssetReason} через ${transportLabel} без відома користувача`
          : detail.transport === 'beacon'
            ? 'Виявлено фонову передачу чутливих даних через navigator.sendBeacon без відома користувача'
            : 'Виявлено фонову передачу чутливих даних через API/WebSockets/Beacon без відома користувача';

        const assessment: ThreatAssessment = {
          score: 95,
          level: 'CRITICAL',
          triggers: [
            {
              name: 'stealth_data_exfiltration',
              triggered: true,
              message: triggerMessage,
              severity: 'CRITICAL',
              scoreContribution: 95
            }
          ],
          timestamp: Date.now()
        };

        UnifiedFrictionModal.show({
          type: 'form',
          title: 'Прихований витік даних (NetShield)',
          badgeText: 'NETWORK INTERCEPT',
          badgeLevel: 'CRITICAL',
          contextLabel: 'Невідомий сервер',
          contextValue: targetHost,
          triggers: assessment.triggers,
          assessment,
          activeContext: this.options?.getActiveContext(),
          vaultMatches,
          rawTextToScan: textToScan,
          onProceed: async (rememberDomain) => {
             if (rememberDomain) {
                await UserWhitelistManager.allowDomain(targetHost);
             }
             alert('З\'єднання розблоковано. Будь ласка, повторіть вашу дію (натисніть кнопку ще раз).');
          },
          onCancel: () => {
             DebuggerOverlay.recordMitigation('Фонова передача заблокована', 95, 'CRITICAL');
          }
        });
      }
    };

    window.addEventListener(SOVA_NET_REQ_EVENT, this.boundListener, true);
  }
}
