import { VaultScanner } from '../heuristics/vault-scanner';
import { PersonalVaultManager } from '../core/personal-vault';
import { isWhitelisted } from '../core/whitelist';
import { isAccreditedPaymentGateway } from '../core/payment-gateways';
import { UserWhitelistManager } from '../core/user-whitelist';
import { ActiveThreatContext, ThreatAssessment } from '../types';
import { UnifiedFrictionModal } from '../ui/unified-modal';
import { DebuggerOverlay } from '../ui/debugger-overlay';

export interface NetworkExfiltrationInterceptorOptions {
  getActiveContext: () => ActiveThreatContext | null;
  getDebugMode: () => boolean;
}

export class NetworkExfiltrationInterceptor {
  private static options: NetworkExfiltrationInterceptorOptions | null = null;
  private static isInitialized = false;

  public static init(options: NetworkExfiltrationInterceptorOptions): void {
    if (this.isInitialized) return;
    this.options = options;
    this.injectInterceptor();
    this.listenForExfiltration();
    this.isInitialized = true;
  }

  private static injectInterceptor(): void {
    if (typeof document === 'undefined') return;
    
    const script = document.createElement('script');
    script.dataset.sova = 'net-shield';
    script.textContent = `
      (function() {
        if (window.__sovaNetShieldActive) return;
        window.__sovaNetShieldActive = true;
        
        const dispatchSovaEvent = (url, body) => {
          try {
            if (!body) return true;
            let payload = '';
            if (typeof body === 'string') {
              payload = body;
            } else if (body instanceof FormData) {
              const entries = [];
              for (const [key, value] of body.entries()) {
                if (typeof value === 'string') entries.push(key + '=' + value);
              }
              payload = entries.join('&');
            } else if (body instanceof URLSearchParams) {
              payload = body.toString();
            } else if (typeof body === 'object') {
              try { payload = JSON.stringify(body); } catch(e){}
            }
            
            if (!payload || payload.length < 5) return true;
            
            const event = new CustomEvent('SOVA_NET_REQ', {
              detail: { url, body: payload },
              cancelable: true
            });
            window.dispatchEvent(event);
            return !event.defaultPrevented;
          } catch (e) {
            return true;
          }
        };

        const originalFetch = window.fetch;
        window.fetch = async function(...args) {
          const url = typeof args[0] === 'string' ? args[0] : (args[0] && args[0].url ? args[0].url : '');
          const options = args[1] || {};
          const body = options.body || (args[0] && args[0].body);

          if (body && typeof url === 'string' && !url.startsWith('chrome-extension://')) {
            const allowed = dispatchSovaEvent(url, body);
            if (!allowed) {
              return Promise.reject(new Error('S.O.V.A.: Network request blocked due to stealth data exfiltration.'));
            }
          }
          return originalFetch.apply(this, args);
        };

        const originalXhrSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.send = function(body) {
          if (body && this._sovaUrl && !this._sovaUrl.startsWith('chrome-extension://')) {
            const allowed = dispatchSovaEvent(this._sovaUrl, body);
            if (!allowed) {
              this.abort();
              throw new Error('S.O.V.A.: XHR blocked due to stealth data exfiltration.');
            }
          }
          return originalXhrSend.apply(this, arguments);
        };

        const originalXhrOpen = XMLHttpRequest.prototype.open;
        XMLHttpRequest.prototype.open = function(method, url) {
          this._sovaUrl = typeof url === 'string' ? url : (url && url.href ? url.href : 'unknown');
          return originalXhrOpen.apply(this, arguments);
        };

        const originalWsSend = WebSocket.prototype.send;
        WebSocket.prototype.send = function(data) {
          if (data && this.url && !this.url.startsWith('chrome-extension://')) {
            const allowed = dispatchSovaEvent(this.url, data);
            if (!allowed) {
              throw new Error('S.O.V.A.: WebSocket message blocked due to stealth data exfiltration.'));
            }
          }
          return originalWsSend.apply(this, arguments);
        };
      })();
    `;
    
    (document.head || document.documentElement).appendChild(script);
    script.remove();
  }

  /**
   * Отримує реєстрований домен верхнього рівня (eTLD+1).
   * Підтримує складені ccTLD (наприклад: com.ua, co.uk, org.ua тощо)
   */
  public static getRegistrableDomain(hostname: string): string {
    if (!hostname) return '';
    const clean = hostname.toLowerCase().trim().replace(/^www\./, '');
    if (!clean) return '';

    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(clean) || clean === 'localhost') {
      return clean;
    }

    const parts = clean.split('.');
    if (parts.length <= 2) {
      return clean;
    }

    const twoPartSuffixes = new Set([
      'com.ua', 'co.uk', 'org.ua', 'net.ua', 'gov.ua', 'edu.ua', 'in.ua', 'biz.ua',
      'co.ua', 'pp.ua', 'kiev.ua', 'dn.ua', 'lviv.ua', 'kh.ua', 'od.ua', 'dp.ua',
      'com.pl', 'co.in', 'com.br', 'co.jp', 'com.au', 'co.nz', 'co.za', 'com.tr',
    ]);

    const lastTwo = parts.slice(-2).join('.');
    if (twoPartSuffixes.has(lastTwo)) {
      return parts.slice(-3).join('.');
    }

    return parts.slice(-2).join('.');
  }

  /**
   * Перевіряє, чи належать два хости до одного сайту (Same-Site / eTLD+1).
   * Запобігає хибним спрацьовуванням для запитів на власні субдомени (api, auth, cdn тощо).
   */
  public static isSameSite(targetHost: string, currentHost: string): boolean {
    if (!targetHost || !currentHost) return false;
    const cleanTarget = targetHost.toLowerCase().trim();
    const cleanCurrent = currentHost.toLowerCase().trim();

    if (cleanTarget === cleanCurrent) return true;

    if (cleanTarget.endsWith('.' + cleanCurrent) || cleanCurrent.endsWith('.' + cleanTarget)) {
      return true;
    }

    const regTarget = this.getRegistrableDomain(cleanTarget);
    const regCurrent = this.getRegistrableDomain(cleanCurrent);

    return Boolean(regTarget && regCurrent && regTarget === regCurrent);
  }

  private static listenForExfiltration(): void {
    if (typeof window === 'undefined') return;

    window.addEventListener('SOVA_NET_REQ', (e: Event) => {
      const customEvent = e as CustomEvent;
      const { url, body } = customEvent.detail;

      let targetHost = '';
      try {
        targetHost = new URL(url, window.location.href).hostname;
      } catch {
        targetHost = url;
      }

      const currentHost = (typeof window !== 'undefined' && window.location ? window.location.hostname : '').toLowerCase();

      if (
        !targetHost ||
        targetHost === currentHost ||
        NetworkExfiltrationInterceptor.isSameSite(targetHost, currentHost) ||
        isWhitelisted(targetHost) ||
        isAccreditedPaymentGateway(targetHost) ||
        UserWhitelistManager.isDomainAllowedSync(targetHost)
      ) {
        return;
      }

      const scanResult = VaultScanner.scanTextSync(body);
      const matchedItems = scanResult?.matchedItems ?? [];
      if (matchedItems.length > 0) {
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

        const assessment: ThreatAssessment = {
          score: 95,
          level: 'CRITICAL',
          triggers: [
            {
              name: 'stealth_data_exfiltration',
              triggered: true,
              message: 'Виявлено фонову передачу чутливих даних через API/WebSockets без відома користувача',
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
          rawTextToScan: body,
          onProceed: async (rememberDomain) => {
             if (rememberDomain) {
                await UserWhitelistManager.allowDomain(targetHost);
             }
             alert('З\'єднання розблоковано. Будь ласка, повторіть вашу дію (натисніть кнопку ще раӼ).');
          },
          onCancel: () => {
             DebuggerOverlay.recordMitigation('Фонова передача заблокована', 95, 'CRITICAL');
          }
        });
      }
    });
  }
}
