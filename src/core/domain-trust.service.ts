import { isWhitelisted, isMonitoredPlatform } from './whitelist';
import { isAccreditedPaymentGateway } from './payment-gateways';
import { UserWhitelistManager } from './user-whitelist';

export type DomainTrustCategory =
  | 'USER_WHITELISTED'
  | 'GOVERNMENT'
  | 'ACCREDITED_GATEWAY'
  | 'INFRASTRUCTURE_WHITELISTED'
  | 'MONITORED_PLATFORM'
  | 'UNTRUSTED';

export interface DomainTrustAssessment {
  domain: string;
  category: DomainTrustCategory;
  isTrusted: boolean;
  isExemptFromFormScanning: boolean;
  isMonitoredPlatform: boolean;
  reason: string;
}

/**
 * Єдиний сервіс політики довіри до доменів (DomainTrustService).
 * Централізує перевірки білих списків, акредитованих шлюзів, державних порталів
 * та споріднених субдоменів (same-site / eTLD+1).
 */
export class DomainTrustService {
  /**
   * Нормалізує домен (прибирає протоколи, порти, www, завершальні слеші та пробіли)
   */
  public static normalizeDomain(hostname: string): string {
    if (!hostname) return '';
    let host = hostname.toLowerCase().trim();
    if (host.includes('://')) {
      try {
        host = new URL(host).hostname;
      } catch {
        host = host.split('://')[1].split('/')[0];
      }
    }
    host = host.split('/')[0].split(':')[0].trim();
    return host.replace(/^www\./, '');
  }

  /**
   * Отримує реєстрований домен верхнього рівня (eTLD+1).
   * Підтримує поширені складені суфікси ccTLD (наприклад, .com.ua, .co.uk, .org.ua).
   */
  public static getRegistrableDomain(hostname: string): string {
    const clean = this.normalizeDomain(hostname);
    if (!clean) return '';

    // IPv4 адреса або localhost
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
   */
  public static isSameSite(hostA: string, hostB: string): boolean {
    if (!hostA || !hostB) return false;
    const cleanA = this.normalizeDomain(hostA);
    const cleanB = this.normalizeDomain(hostB);

    if (!cleanA || !cleanB) return false;
    if (cleanA === cleanB) return true;

    // Прямі субдомени (api.site.com та site.com)
    if (cleanA.endsWith('.' + cleanB) || cleanB.endsWith('.' + cleanA)) {
      return true;
    }

    const regA = this.getRegistrableDomain(cleanA);
    const regB = this.getRegistrableDomain(cleanB);

    return Boolean(regA && regB && regA === regB);
  }

  /**
   * Чи є домен державним порталом України (.gov.ua)
   */
  public static isGovernmentDomain(hostname: string): boolean {
    const clean = this.normalizeDomain(hostname);
    return clean === 'gov.ua' || clean.endsWith('.gov.ua');
  }

  /**
   * Чи доданий домен користувачем до персонального білого списку
   */
  public static isUserAllowed(hostname: string): boolean {
    return UserWhitelistManager.isDomainAllowedSync(hostname);
  }

  /**
   * Чи є домен акредитованим PCI DSS платіжним шлюзом (LiqPay, Portmone, Stripe тощо)
   */
  public static isPaymentGateway(hostname: string): boolean {
    const clean = this.normalizeDomain(hostname);
    return isAccreditedPaymentGateway(clean);
  }

  /**
   * Чи входить домен до глобального білого списку безпечної інфраструктури
   */
  public static isInfrastructureWhitelisted(hostname: string): boolean {
    const clean = this.normalizeDomain(hostname);
    return isWhitelisted(clean);
  }

  /**
   * Чи є домен платформою соціальної інженерії, де ведеться активний моніторинг чатів (OLX, Prom тощо)
   */
  public static isMonitoredPlatform(hostname: string): boolean {
    const clean = this.normalizeDomain(hostname);
    return isMonitoredPlatform(clean);
  }

  /**
   * Чи є домен загалом довіреним (користувацький білий список, gov.ua,
   * акредитовані платіжні шлюзи чи системний білий список інфраструктури).
   * Платформи соц-інженерії повертають false (крім випадків ручного додавання користувачем).
   */
  public static isTrusted(hostname: string): boolean {
    return this.assessDomain(hostname).isTrusted;
  }

  /**
   * Чи звільняється форма на даному домені від блокування та аудиту пасток.
   * УВАГА: Моніторені платформи (OLX, Prom) ніколи не отримують автоматичного імунітету,
   * навіть якщо їхня інфраструктура входить до списку відомих доменів.
   * Винятком для моніторених платформ є лише персональний білий список користувача.
   */
  public static isExemptFromFormScanning(hostname: string): boolean {
    if (!hostname) return false;
    const clean = this.normalizeDomain(hostname);
    if (!clean) return false;

    // 1. Персональний вибір користувача має найвищий пріоритет
    if (this.isUserAllowed(clean)) {
      return true;
    }

    // 2. Платформи соціальної інженерії (OLX, Prom тощо) не мають імунітету
    if (this.isMonitoredPlatform(clean)) {
      return false;
    }

    // 3. Державні портали, акредитовані платіжні шлюзи та довірена інфраструктура
    return (
      this.isGovernmentDomain(clean) ||
      this.isPaymentGateway(clean) ||
      this.isInfrastructureWhitelisted(clean)
    );
  }

  /**
   * Чи дозволений вихідний мережевий запит без підозри на приховану ексфільтрацію даних
   */
  public static isExemptFromNetworkExfiltration(targetHost: string, currentHost: string): boolean {
    if (!targetHost) return true;
    const cleanTarget = this.normalizeDomain(targetHost);
    const cleanCurrent = this.normalizeDomain(currentHost);

    if (!cleanTarget) return true;
    if (cleanTarget === cleanCurrent) return true;

    // Власні субдомени ресурсу (api, auth, cdn)
    if (this.isSameSite(cleanTarget, cleanCurrent)) {
      return true;
    }

    // Персональний білий список, платіжні шлюзи, довірена інфраструктура
    return (
      this.isUserAllowed(cleanTarget) ||
      this.isPaymentGateway(cleanTarget) ||
      this.isGovernmentDomain(cleanTarget) ||
      this.isInfrastructureWhitelisted(cleanTarget)
    );
  }

  /**
   * Комплексна оцінка статусу довіри до домену
   */
  public static assessDomain(hostname: string): DomainTrustAssessment {
    const clean = this.normalizeDomain(hostname);

    if (this.isUserAllowed(clean)) {
      return {
        domain: clean,
        category: 'USER_WHITELISTED',
        isTrusted: true,
        isExemptFromFormScanning: true,
        isMonitoredPlatform: this.isMonitoredPlatform(clean),
        reason: 'Домен додано до персонального білого списку користувача.',
      };
    }

    if (this.isGovernmentDomain(clean)) {
      return {
        domain: clean,
        category: 'GOVERNMENT',
        isTrusted: true,
        isExemptFromFormScanning: true,
        isMonitoredPlatform: false,
        reason: 'Офіційний державний портал України (.gov.ua).',
      };
    }

    if (this.isPaymentGateway(clean)) {
      return {
        domain: clean,
        category: 'ACCREDITED_GATEWAY',
        isTrusted: true,
        isExemptFromFormScanning: true,
        isMonitoredPlatform: false,
        reason: 'Акредитований платіжний шлюз PCI DSS.',
      };
    }

    if (this.isMonitoredPlatform(clean)) {
      return {
        domain: clean,
        category: 'MONITORED_PLATFORM',
        isTrusted: false,
        isExemptFromFormScanning: false,
        isMonitoredPlatform: true,
        reason: 'Платформа активного моніторингу соціальної інженерії та фішингу.',
      };
    }

    if (this.isInfrastructureWhitelisted(clean)) {
      return {
        domain: clean,
        category: 'INFRASTRUCTURE_WHITELISTED',
        isTrusted: true,
        isExemptFromFormScanning: true,
        isMonitoredPlatform: false,
        reason: 'Довірений інфраструктурний домен із глобального переліку.',
      };
    }

    return {
      domain: clean,
      category: 'UNTRUSTED',
      isTrusted: false,
      isExemptFromFormScanning: false,
      isMonitoredPlatform: false,
      reason: 'Неперевірений сторонній веб-ресурс.',
    };
  }
}
