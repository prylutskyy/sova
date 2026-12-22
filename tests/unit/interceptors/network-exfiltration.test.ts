// @vitest-environment happy-dom
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { NetworkExfiltrationInterceptor } from '../../../src/interceptors/network-exfiltration.interceptor';
import { VaultScanner } from '../../../src/heuristics/vault-scanner';
import { UnifiedFrictionModal } from '../../../src/ui/unified-modal';
import { DebuggerOverlay } from '../../../src/ui/debugger-overlay';

vi.mock('../../../src/heuristics/vault-scanner');
vi.mock('../../../src/ui/unified-modal');
vi.mock('../../../src/ui/debugger-overlay');
vi.mock('../../../src/core/user-whitelist', () => ({
  UserWhitelistManager: {
    init: vi.fn().mockResolvedValue(undefined),
    normalizeDomain: vi.fn((d: string) => d.toLowerCase().replace(/^www\./, '')),
    isDomainAllowedSync: vi.fn().mockReturnValue(false),
    allowDomain: vi.fn(),
  }
}));

describe('NetworkExfiltrationInterceptor (Phase 2: Network-Level Interception)', () => {
  let mockGetActiveContext: any;
  let mockGetDebugMode: any;

  beforeAll(() => {
    mockGetActiveContext = vi.fn().mockReturnValue(null);
    mockGetDebugMode = vi.fn().mockReturnValue(true);

    NetworkExfiltrationInterceptor.init({
      getActiveContext: mockGetActiveContext,
      getDebugMode: mockGetDebugMode,
    });
  });

  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const dispatchNetEvent = (url: string, body: string): boolean => {
    const event = new CustomEvent('SOVA_NET_REQ', {
      detail: { url, body },
      cancelable: true
    });
    window.dispatchEvent(event);
    return event.defaultPrevented;
  };

  it('should ignore requests without sensitive data', () => {
    vi.mocked(VaultScanner.scanTextSync).mockReturnValue({ triggers: [], matchedItems: [] });

    const wasPrevented = dispatchNetEvent('https://evil.com/api/steal', '{"data": "safe string"}');
    
    expect(wasPrevented).toBe(false);
    expect(UnifiedFrictionModal.show).not.toHaveBeenCalled();
  });

  it('should intercept stealth exfiltration and show modal when sensitive data is detected', () => {
    vi.mocked(VaultScanner.scanTextSync).mockReturnValue({
      triggers: [],
      matchedItems: [{
        id: 'email-1', category: 'CUSTOM', label: 'Email', realValue: 'secret@domain.com',
        decoyValue: '', keywords: [], createdAt: Date.now(),
      }],
    });

    const wasPrevented = dispatchNetEvent('https://evil.com/api/steal', '{"email": "secret@domain.com"}');
    
    // The event should be prevented
    expect(wasPrevented).toBe(true);
    
    // DebuggerOverlay should log it
    expect(DebuggerOverlay.log).toHaveBeenCalledWith(
      'S.O.V.A. NetShield',
      'Прихований витік даних на evil.com',
      '#EF4444'
    );

    // Modal should be shown with CRITICAL assessment
    expect(UnifiedFrictionModal.show).toHaveBeenCalledTimes(1);
    const modalArgs = vi.mocked(UnifiedFrictionModal.show).mock.calls[0][0];
    
    expect(modalArgs.type).toBe('form');
    expect(modalArgs.title).toBe('Прихований витік даних (NetShield)');
    expect(modalArgs.badgeLevel).toBe('CRITICAL');
    expect(modalArgs.assessment?.score).toBe(95);
    expect(modalArgs.contextValue).toBe('evil.com');
    expect(modalArgs.vaultMatches?.length).toBe(1);
  });

  it('should ignore requests to the same origin', () => {
    vi.mocked(VaultScanner.scanTextSync).mockReturnValue({
      triggers: [],
      matchedItems: [{
        id: 'email-1', category: 'CUSTOM', label: 'Email', realValue: 'secret@domain.com',
        decoyValue: '', keywords: [], createdAt: Date.now(),
      }],
    });

    // Assuming tests run in localhost or about:blank, let's use window.location.origin
    const localUrl = window.location.href + '/api/save';
    const wasPrevented = dispatchNetEvent(localUrl, '{"email": "secret@domain.com"}');
    
    // Since it's local, it shouldn't scan or prevent
    expect(wasPrevented).toBe(false);
    expect(VaultScanner.scanTextSync).not.toHaveBeenCalled();
    expect(UnifiedFrictionModal.show).not.toHaveBeenCalled();
  });

  it('should ignore legitimate same-site subdomains (api.example.com, auth.olx.ua)', () => {
    expect(NetworkExfiltrationInterceptor.isSameSite('api.example.com', 'example.com')).toBe(true);
    expect(NetworkExfiltrationInterceptor.isSameSite('auth.example.com', 'shop.example.com')).toBe(true);
    expect(NetworkExfiltrationInterceptor.isSameSite('api.olx.ua', 'olx.ua')).toBe(true);
    expect(NetworkExfiltrationInterceptor.isSameSite('auth.olx.ua', 'checkout.olx.ua')).toBe(true);
    expect(NetworkExfiltrationInterceptor.isSameSite('api.rozetka.com.ua', 'rozetka.com.ua')).toBe(true);
    expect(NetworkExfiltrationInterceptor.isSameSite('evil.com', 'example.com')).toBe(false);
    expect(NetworkExfiltrationInterceptor.isSameSite('phishing-olx.com', 'olx.ua')).toBe(false);
  });

  it('does not inject any inline <script> elements into the DOM during init()', () => {
    expect(document.querySelectorAll('script[data-sova="net-shield"]').length).toBe(0);
    expect(document.querySelectorAll('script').length).toBe(0);
  });

  it('defines MV3 MAIN-world document_start content script in entrypoints/net-shield.content.ts', async () => {
    const defineContentScriptMock = vi.fn((definition: any) => definition);
    vi.stubGlobal('defineContentScript', defineContentScriptMock);
    try {
      const mod = await import('../../../entrypoints/net-shield.content');
      expect(defineContentScriptMock).toHaveBeenCalledTimes(1);
      expect(mod.default).toMatchObject({
        matches: ['<all_urls>'],
        runAt: 'document_start',
        world: 'MAIN',
      });
      expect(typeof mod.default.main).toBe('function');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('safely ignores malformed SOVA_NET_REQ events without throwing', () => {
    const nullDetailEvent = new CustomEvent('SOVA_NET_REQ', {
      detail: null,
      cancelable: true,
    });
    expect(() => window.dispatchEvent(nullDetailEvent)).not.toThrow();
    expect(nullDetailEvent.defaultPrevented).toBe(false);
    expect(UnifiedFrictionModal.show).not.toHaveBeenCalled();

    const invalidUrlEvent = new CustomEvent('SOVA_NET_REQ', {
      detail: { url: 12345, body: 'secret' },
      cancelable: true,
    });
    expect(() => window.dispatchEvent(invalidUrlEvent)).not.toThrow();
    expect(invalidUrlEvent.defaultPrevented).toBe(false);
  });

  it('registers NetworkExfiltrationInterceptor synchronously at document_start before storage or DOMContentLoaded awaits', async () => {
    const defineContentScriptMock = vi.fn((definition: any) => definition);
    const events: string[] = [];

    let resolveStorageGet!: (value: Record<string, any>) => void;
    let resolveWhitelist!: () => void;
    let resolveVault!: () => void;

    const initSpy = vi.spyOn(NetworkExfiltrationInterceptor, 'init').mockImplementation(() => {
      events.push('net-shield-init');
    });

    const { GlobalInputInterceptor } = await import('../../../src/heuristics/input-interceptor');
    const { UserWhitelistManager } = await import('../../../src/core/user-whitelist');
    const { PersonalVaultManager } = await import('../../../src/core/personal-vault');

    const inputSpy = vi.spyOn(GlobalInputInterceptor, 'init').mockImplementation(() => {
      events.push('input-init');
    });
    const whitelistSpy = vi.spyOn(UserWhitelistManager, 'init').mockImplementation(() => {
      events.push('whitelist-start');
      return new Promise<void>((resolve) => {
        resolveWhitelist = () => {
          events.push('whitelist-done');
          resolve();
        };
      });
    });
    const vaultSpy = vi.spyOn(PersonalVaultManager, 'init').mockImplementation(() => {
      events.push('vault-start');
      return new Promise<void>((resolve) => {
        resolveVault = () => {
          events.push('vault-done');
          resolve();
        };
      });
    });

    const origReadyState = Object.getOwnPropertyDescriptor(document, 'readyState');
    Object.defineProperty(document, 'readyState', {
      configurable: true,
      get: () => 'loading',
    });

    vi.stubGlobal('defineContentScript', defineContentScriptMock);
    vi.stubGlobal('chrome', {
      runtime: {
        sendMessage: vi.fn().mockResolvedValue({}),
        getURL: (p: string) => p,
        onMessage: { addListener: vi.fn() },
      },
      storage: {
        local: {
          get: vi.fn(() => {
            events.push('storage-get-start');
            return new Promise<Record<string, any>>((resolve) => {
              resolveStorageGet = (v) => {
                events.push('storage-get-done');
                resolve(v);
              };
            });
          }),
          set: vi.fn(),
        },
        onChanged: { addListener: vi.fn() },
      },
    });

    try {
      const contentMod = await import('../../../entrypoints/content');
      expect(contentMod.default).toMatchObject({
        matches: ['<all_urls>'],
        runAt: 'document_start',
      });

      const mainPromise = (contentMod.default as unknown as { main(): Promise<void> }).main();

      // Synchronously BEFORE any awaited promise resolves or DOMContentLoaded fires:
      expect(initSpy).toHaveBeenCalledTimes(1);
      expect(events[0]).toBe('net-shield-init');
      expect(events).toContain('storage-get-start');
      expect(events).toContain('whitelist-start');
      expect(events).toContain('vault-start');
      expect(events).not.toContain('storage-get-done');
      expect(events).not.toContain('whitelist-done');
      expect(events).not.toContain('vault-done');

      // Cleanly complete the pending main() promises so no dangling listeners leak
      resolveStorageGet({});
      resolveWhitelist();
      resolveVault();
      document.dispatchEvent(new Event('DOMContentLoaded'));
      await mainPromise.catch(() => {});
    } finally {
      inputSpy.mockRestore();
      whitelistSpy.mockRestore();
      vaultSpy.mockRestore();
      initSpy.mockRestore();
      if (origReadyState) {
        Object.defineProperty(document, 'readyState', origReadyState);
      } else {
        delete (document as any).readyState;
      }
      vi.unstubAllGlobals();
    }
  });

  it('intercepts cross-origin payment card + CVV JSON exfiltration even without Vault items, without blocking benign telemetry', () => {
    vi.mocked(VaultScanner.scanTextSync).mockReturnValue({ triggers: [], matchedItems: [] });

    const blocked = dispatchNetEvent(
      'https://evil-collector.sova-demo.invalid/exfil',
      '{"card":"4149 4991 1234 5674","cvv":"739","source":"js_skimmer_demo"}'
    );
    expect(blocked).toBe(true);
    expect(UnifiedFrictionModal.show).toHaveBeenCalledTimes(1);

    vi.mocked(UnifiedFrictionModal.show).mockClear();
    const benignBlocked = dispatchNetEvent(
      'https://analytics.example.net/event',
      '{"event":"ping","count":123}'
    );
    expect(benignBlocked).toBe(false);
    expect(UnifiedFrictionModal.show).not.toHaveBeenCalled();
  });
});
