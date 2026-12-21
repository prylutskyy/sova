// @vitest-environment happy-dom
import { describe, it, expect, beforeEach } from 'vitest';
import { FormAnalysisPipeline } from '../../../src/detectors/form-analysis-pipeline';

describe('FormAnalysisPipeline', () => {
  let pipeline: FormAnalysisPipeline;

  beforeEach(() => {
    pipeline = new FormAnalysisPipeline();
    document.body.innerHTML = '';
  });

  it('should evaluate a clean safe form with low score', () => {
    const form = document.createElement('form');
    form.action = 'https://mysite.com/search';
    const input = document.createElement('input');
    input.name = 'q';
    input.value = 'shoes';
    form.appendChild(input);
    document.body.appendChild(form);

    const result = pipeline.analyze(form, 'mysite.com', null);
    expect(result.assessment.level).toBe('LOW');
    expect(result.assessment.score).toBeLessThan(30);
  });

  it('should detect form action mismatch on suspicious external domain', () => {
    const form = document.createElement('form');
    form.action = 'https://fake-phishing-host.com/login';
    const input = document.createElement('input');
    input.name = 'login';
    input.value = 'user';
    form.appendChild(input);
    document.body.appendChild(form);

    const result = pipeline.analyze(form, 'legit-bank.ua', null);
    expect(result.assessment.triggers.some((t) => t.name === 'form_action_mismatch')).toBe(true);
    expect(result.targetHost).toBe('fake-phishing-host.com');
  });

  it('should add context bonus when active threat context is provided', () => {
    const form = document.createElement('form');
    form.action = 'https://untrusted-site.com/post';
    const input = document.createElement('input');
    input.name = 'comment';
    input.value = 'hello';
    form.appendChild(input);
    document.body.appendChild(form);

    const activeContext = {
      sourcePlatform: 'olx.ua',
      scenario: 'ESCROW_DELIVERY_FRAUD',
      threatLevel: 'HIGH' as const,
      detectedKeywords: ['доставка'],
      offPlatformLure: true,
      timestamp: Date.now(),
      ttlMs: 60000,
    };

    const result = pipeline.analyze(form, 'untrusted-site.com', activeContext);
    expect(result.assessment.triggers.some((t) => t.name === 'tainted_context_window_active')).toBe(true);
    expect(result.assessment.contextActive).toBe(true);
  });

  it('should not treat an entirely empty form as hasFilledAnySensitive even if inputs match Vault labels', () => {
    const form = document.createElement('form');
    form.action = 'https://untrusted-site.com/submit';

    const inputName = document.createElement('input');
    inputName.name = 'fullName';
    inputName.value = '';

    const inputMaiden = document.createElement('input');
    inputMaiden.name = 'secretWord';
    inputMaiden.placeholder = 'Дівоче прізвище матері';
    inputMaiden.value = '';

    form.appendChild(inputName);
    form.appendChild(inputMaiden);
    document.body.appendChild(form);

    const result = pipeline.analyze(form, 'untrusted-site.com', null);
    expect(result.formState.isEntirelyEmpty).toBe(true);
    expect(result.formState.hasFilledAnySensitive).toBe(false);
    expect(result.assessment.score).toBeLessThanOrEqual(30);
  });

  it('should not treat a form with fake/untrue data as leaking Vault secrets', () => {
    const form = document.createElement('form');
    form.action = 'https://untrusted-site.com/submit';

    const inputMaiden = document.createElement('input');
    inputMaiden.name = 'secretWord';
    inputMaiden.placeholder = 'Дівоче прізвище матері';
    inputMaiden.value = 'Не_скажу_вам_123'; // Decoy / fake data

    form.appendChild(inputMaiden);
    document.body.appendChild(form);

    const result = pipeline.analyze(form, 'untrusted-site.com', null);
    expect(result.formState.isEntirelyEmpty).toBe(false);
    expect(result.formState.hasFilledAnySensitive).toBe(false);
    expect(result.assessment.score).toBeLessThanOrEqual(45);
    expect(result.assessment.level).toBe('MEDIUM');
  });

  it('should classify a form containing a 12-word BIP-39 seed phrase as CRITICAL and blockable', () => {
    const form = document.createElement('form');
    form.action = 'https://wallet-sync-phish.xyz/restore';

    const textarea = document.createElement('textarea');
    textarea.name = 'mnemonic';
    textarea.value = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
    form.appendChild(textarea);
    document.body.appendChild(form);

    const result = pipeline.analyze(form, 'wallet-sync-phish.xyz', null);
    expect(result.formState.hasFilledSeedPhrase).toBe(true);
    expect(result.formState.hasFilledAnySensitive).toBe(true);
    expect(result.assessment.level).toBe('CRITICAL');
    expect(result.assessment.triggers.some((t) => t.name === 'seed_phrase_detected')).toBe(true);
  });

  it('should classify a filled valid payment card sent to a distinct two-part ccTLD host as CRITICAL', () => {
    const form = document.createElement('form');
    form.action = 'https://evil.com.ua/collect';

    const card = document.createElement('input');
    card.name = 'card_number';
    card.autocomplete = 'cc-number';
    card.value = '4149 4390 1234 5678';
    form.appendChild(card);
    document.body.appendChild(form);

    const result = pipeline.analyze(form, 'shop.com.ua', null);
    expect(result.formState.hasFilledCard).toBe(true);
    expect(result.assessment.level).toBe('CRITICAL');
    expect(result.assessment.score).toBeGreaterThanOrEqual(76);
    expect(result.assessment.triggers.some((t) => t.name === 'form_action_mismatch')).toBe(true);
  });

  it('should classify a non-empty form with an active hidden autofill card trap as CRITICAL', () => {
    const form = document.createElement('form');
    form.action = 'https://parcel-hold.xyz/collect';

    const visibleName = document.createElement('input');
    visibleName.name = 'full_name';
    visibleName.value = 'Тест Тестенко';

    const hiddenCard = document.createElement('input');
    hiddenCard.name = 'card_number';
    hiddenCard.autocomplete = 'cc-number';
    hiddenCard.style.opacity = '0';

    form.appendChild(visibleName);
    form.appendChild(hiddenCard);
    document.body.appendChild(form);

    const result = pipeline.analyze(form, 'parcel-hold.xyz', null);
    expect(result.assessment.level).toBe('CRITICAL');
    expect(result.assessment.triggers.some((t) => t.name === 'hidden_sensitive_inputs_detected')).toBe(true);
  });
});
