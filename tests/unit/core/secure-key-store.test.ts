import { describe, it, expect, beforeEach } from 'vitest';
import { SecureKeyStore } from '../../../src/core/secure-key-store';
import { CryptoService } from '../../../src/core/crypto-service';

describe('SecureKeyStore (TDD Suite)', () => {
  let mockLocalStorage: Record<string, any> = {};
  let mockSessionStorage: Record<string, any> = {};

  beforeEach(() => {
    mockLocalStorage = {};
    mockSessionStorage = {};
    SecureKeyStore.clearMemory();

    // @ts-ignore
    globalThis.chrome = {
      runtime: { id: 'test_extension_id' },
      storage: {
        local: {
          get: async (keys: string | string[]) => {
            if (typeof keys === 'string') {
              return { [keys]: mockLocalStorage[keys] };
            }
            const res: Record<string, any> = {};
            for (const k of keys) {
              if (mockLocalStorage[k] !== undefined) res[k] = mockLocalStorage[k];
            }
            return res;
          },
          set: async (items: Record<string, any>) => {
            Object.assign(mockLocalStorage, items);
          },
          remove: async (keys: string | string[]) => {
            const arr = Array.isArray(keys) ? keys : [keys];
            for (const k of arr) delete mockLocalStorage[k];
          },
        },
        session: {
          get: async (keys: string | string[]) => {
            if (typeof keys === 'string') {
              return { [keys]: mockSessionStorage[keys] };
            }
            const res: Record<string, any> = {};
            for (const k of keys) {
              if (mockSessionStorage[k] !== undefined) res[k] = mockSessionStorage[k];
            }
            return res;
          },
          set: async (items: Record<string, any>) => {
            Object.assign(mockSessionStorage, items);
          },
          remove: async (keys: string | string[]) => {
            const arr = Array.isArray(keys) ? keys : [keys];
            for (const k of arr) delete mockSessionStorage[k];
          },
        },
      },
    } as any;
  });

  describe('createKeyHint', () => {
    it('should correctly mask API key for safe UI preview', () => {
      const hint = SecureKeyStore.createKeyHint('AIzaSyAbcd1234Efgh5678');
      expect(hint).toBe('AIzaSy...5678');
      expect(hint).not.toContain('1234');
    });

    it('should return bullets for short keys', () => {
      expect(SecureKeyStore.createKeyHint('12345')).toBe('••••••••');
      expect(SecureKeyStore.createKeyHint('')).toBe('');
    });
  });

  describe('Device-Encrypted Mode (Default Automated Protection)', () => {
    it('should encrypt API key using device key and decrypt accurately', async () => {
      const realKey = 'AIzaSy_Secret_Gemini_Key_999';
      await SecureKeyStore.saveApiKey('gemini', realKey, 'device_encrypted');

      // Check that raw API key is NOT stored in plain text in local storage
      const storedEnc = mockLocalStorage['threat_shield_llm_key_enc_gemini'];
      expect(storedEnc).toBeDefined();
      expect(storedEnc.storageMode).toBe('device_encrypted');
      expect(storedEnc.payload).toBeDefined();
      expect(storedEnc.payload.ciphertext).toBeInstanceOf(Array);
      expect('fallbackKey' in storedEnc).toBe(false);
      expect(JSON.stringify(storedEnc)).not.toContain(realKey);
      expect(JSON.stringify(storedEnc)).not.toContain(btoa(encodeURIComponent(realKey)));

      // Wipe in-memory and session to simulate fresh browser session
      SecureKeyStore.clearMemory();
      mockSessionStorage = {};

      // Decrypt using device key
      const decrypted = await SecureKeyStore.getApiKey('gemini');
      expect(decrypted).toBe(realKey);
    });
  });

  describe('Session-Only Mode (RAM-Only / Ephemeral)', () => {
    it('should store key only in session storage, leaving local storage completely empty', async () => {
      const ephemeralKey = 'sk-proj-ephemeral-openai-key';
      await SecureKeyStore.saveApiKey('openai', ephemeralKey, 'session_only');

      // Local storage must be completely empty of this key
      expect(mockLocalStorage['threat_shield_llm_key_enc_openai']).toBeUndefined();

      // Session storage must hold the key
      expect(mockSessionStorage['threat_shield_llm_key_session_openai']).toBe(ephemeralKey);

      // Decrypt/fetch
      const fetched = await SecureKeyStore.getApiKey('openai');
      expect(fetched).toBe(ephemeralKey);
    });
  });

  describe('Vault-Encrypted Mode (Master Password Protection)', () => {
    it('should encrypt with Personal Vault master key and fail when vault is locked', async () => {
      const salt = CryptoService.generateSalt();
      const masterKey = await CryptoService.deriveKey('super_master_password', salt);
      const claudeKey = 'sk-ant-api03-claude-key-top-secret';

      await SecureKeyStore.saveApiKey('claude', claudeKey, 'vault_encrypted', masterKey);

      const storedEnc = mockLocalStorage['threat_shield_llm_key_enc_claude'];
      expect(storedEnc.storageMode).toBe('vault_encrypted');
      expect('fallbackKey' in storedEnc).toBe(false);
      expect(JSON.stringify(storedEnc)).not.toContain(claudeKey);
      expect(JSON.stringify(storedEnc)).not.toContain(btoa(encodeURIComponent(claudeKey)));

      // Clear RAM and session
      SecureKeyStore.clearMemory();
      mockSessionStorage = {};

      // Attempt to retrieve without master key -> must return null (locked)
      const lockedResult = await SecureKeyStore.getApiKey('claude', null);
      expect(lockedResult).toBeNull();

      // Provide master key (vault unlocked) -> returns decrypted key
      const unlockedResult = await SecureKeyStore.getApiKey('claude', masterKey);
      expect(unlockedResult).toBe(claudeKey);
    });
  });

  describe('Fail-Closed Security & Legacy fallbackKey Scrubbing', () => {
    it('returns null on tampered device_encrypted ciphertext even if legacy fallbackKey is present', async () => {
      const realKey = 'gsk_super_secret_device_key_12345';
      await SecureKeyStore.saveApiKey('groq', realKey, 'device_encrypted');

      const record = mockLocalStorage['threat_shield_llm_key_enc_groq'];
      const tamperedCiphertext = [...record.payload.ciphertext];
      tamperedCiphertext[0] ^= 0xff;
      mockLocalStorage['threat_shield_llm_key_enc_groq'] = {
        ...record,
        payload: { ...record.payload, ciphertext: tamperedCiphertext },
        fallbackKey: btoa(encodeURIComponent(realKey)),
      };

      SecureKeyStore.clearMemory();
      mockSessionStorage = {};

      const result = await SecureKeyStore.getApiKey('groq');
      expect(result).toBeNull();
      expect('fallbackKey' in mockLocalStorage['threat_shield_llm_key_enc_groq']).toBe(false);
    });

    it('returns null when vault_encrypted key is decrypted with wrong CryptoKey even with legacy fallbackKey', async () => {
      const salt = CryptoService.generateSalt();
      const correctKey = await CryptoService.deriveKey('correct_master_password', salt);
      const wrongKey = await CryptoService.deriveKey('wrong_master_password', salt);
      const secretKey = 'sk-ant-api03-vault-protected-999';

      await SecureKeyStore.saveApiKey('claude', secretKey, 'vault_encrypted', correctKey);

      const record = mockLocalStorage['threat_shield_llm_key_enc_claude'];
      mockLocalStorage['threat_shield_llm_key_enc_claude'] = {
        ...record,
        fallbackKey: btoa(encodeURIComponent(secretKey)),
      };

      SecureKeyStore.clearMemory();
      mockSessionStorage = {};

      const result = await SecureKeyStore.getApiKey('claude', wrongKey);
      expect(result).toBeNull();
      expect('fallbackKey' in mockLocalStorage['threat_shield_llm_key_enc_claude']).toBe(false);
    });

    it('decrypts valid legacy record via AES-GCM and scrubs fallbackKey from storage', async () => {
      const realKey = 'AIzaSy_Legacy_Valid_Record_777';
      await SecureKeyStore.saveApiKey('gemini', realKey, 'device_encrypted');

      const record = mockLocalStorage['threat_shield_llm_key_enc_gemini'];
      mockLocalStorage['threat_shield_llm_key_enc_gemini'] = {
        ...record,
        fallbackKey: btoa(encodeURIComponent('wrong_legacy_plaintext')),
      };

      SecureKeyStore.clearMemory();
      mockSessionStorage = {};

      const decrypted = await SecureKeyStore.getApiKey('gemini');
      expect(decrypted).toBe(realKey);
      expect('fallbackKey' in mockLocalStorage['threat_shield_llm_key_enc_gemini']).toBe(false);
    });
  });

  describe('Key Deletion & Management', () => {
    it('should delete keys from both local and session storage', async () => {
      await SecureKeyStore.saveApiKey('groq', 'gsk_groq_api_token_123', 'device_encrypted');
      expect(await SecureKeyStore.getApiKey('groq')).toBe('gsk_groq_api_token_123');

      await SecureKeyStore.deleteApiKey('groq');

      expect(mockLocalStorage['threat_shield_llm_key_enc_groq']).toBeUndefined();
      expect(mockSessionStorage['threat_shield_llm_key_session_groq']).toBeUndefined();
      expect(await SecureKeyStore.getApiKey('groq')).toBeNull();
    });

    it('should return key hint without revealing full key', async () => {
      await SecureKeyStore.saveApiKey('gemini', 'AIzaSy_1234567890_abcdef', 'device_encrypted');
      const hint = await SecureKeyStore.getKeyHint('gemini');
      expect(hint).toBe('AIzaSy...cdef');
    });
  });

  describe('Config Management', () => {
    it('should save and retrieve LLM configuration', async () => {
      const initial = await SecureKeyStore.getConfig();
      expect(initial.provider).toBe('groq');

      const updated = await SecureKeyStore.saveConfig({
        provider: 'groq',
        model: 'llama-3.3-70b-versatile',
        timeoutMs: 2500,
        enabled: true,
      });

      expect(updated.provider).toBe('groq');
      expect(updated.model).toBe('llama-3.3-70b-versatile');
      expect(updated.timeoutMs).toBe(2500);
      expect(updated.enabled).toBe(true);

      SecureKeyStore.clearMemory();
      const freshFetch = await SecureKeyStore.getConfig();
      expect(freshFetch.provider).toBe('groq');
    });

    it('encrypts gemini_decisions API key without fallbackKey and persists decision config fields', async () => {
      const secret = 'AQ.TestDecisionSecretKey123456';
      await SecureKeyStore.saveApiKey('gemini_decisions', secret, 'device_encrypted');
      const storedEnc = mockLocalStorage['threat_shield_llm_key_enc_gemini_decisions'];
      expect(storedEnc).toBeDefined();
      expect(storedEnc.storageMode).toBe('device_encrypted');
      expect('fallbackKey' in storedEnc).toBe(false);
      expect(JSON.stringify(storedEnc)).not.toContain(secret);

      const cfg = await SecureKeyStore.saveConfig({
        decisionEngineEnabled: true,
        decisionModel: 'gemini-decision-2',
        decisionCascadeGroqXai: false,
      });
      expect(cfg.decisionEngineEnabled).toBe(true);
      expect(cfg.decisionModel).toBe('gemini-decision-2');
      expect(cfg.decisionCascadeGroqXai).toBe(false);

      SecureKeyStore.clearMemory();
      mockSessionStorage = {};
      expect(await SecureKeyStore.getApiKey('gemini_decisions')).toBe(secret);
      expect(await SecureKeyStore.getKeyHint('gemini_decisions')).toBe('AQ.Tes...3456');

      const reloaded = await SecureKeyStore.getConfig();
      expect(reloaded.decisionEngineEnabled).toBe(true);
      expect(reloaded.decisionModel).toBe('gemini-decision-2');
      expect(reloaded.decisionCascadeGroqXai).toBe(false);
    });
  });
});
