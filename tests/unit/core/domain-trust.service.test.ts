import { describe, it, expect, beforeEach, vi } from 'vitest';
import { DomainTrustService } from '../../../src/core/domain-trust.service';
import { UserWhitelistManager } from '../../../src/core/user-whitelist';

describe('DomainTrustService (Centralized Domain Trust & Subdomain Evaluation)', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  describe('normalizeDomain', () => {
    it('normalizes various URL formats and hostnames', () => {
      expect(DomainTrustService.normalizeDomain('https://www.example.com/path?arg=1')).toBe('example.com');
      expect(DomainTrustService.normalizeDomain('http://api.sub.domain.ua:8080/')).toBe('api.sub.domain.ua');
      expect(DomainTrustService.normalizeDomain('  WWW.LiqPay.UA  ')).toBe('liqpay.ua');
      expect(DomainTrustService.normalizeDomain('localhost:3000')).toBe('localhost');
      expect(DomainTrustService.normalizeDomain('')).toBe('');
    });
  });

  describe('getRegistrableDomain (eTLD+1)', () => {
    it('correctly extracts eTLD+1 for standard gTLD and multi-part ccTLD', () => {
      expect(DomainTrustService.getRegistrableDomain('sub.example.com')).toBe('example.com');
      expect(DomainTrustService.getRegistrableDomain('api.auth.example.com')).toBe('example.com');
      expect(DomainTrustService.getRegistrableDomain('auth.olx.ua')).toBe('olx.ua');
      expect(DomainTrustService.getRegistrableDomain('api.rozetka.com.ua')).toBe('rozetka.com.ua');
      expect(DomainTrustService.getRegistrableDomain('my.shop.co.uk')).toBe('shop.co.uk');
      expect(DomainTrustService.getRegistrableDomain('localhost')).toBe('localhost');
      expect(DomainTrustService.getRegistrableDomain('127.0.0.1')).toBe('127.0.0.1');
    });
  });

  describe('isSameSite', () => {
    it('recognizes identical hosts and sibling subdomains on the same registrable domain', () => {
      expect(DomainTrustService.isSameSite('example.com', 'example.com')).toBe(true);
      expect(DomainTrustService.isSameSite('api.example.com', 'example.com')).toBe(true);
      expect(DomainTrustService.isSameSite('auth.example.com', 'shop.example.com')).toBe(true);
      expect(DomainTrustService.isSameSite('api.olx.ua', 'olx.ua')).toBe(true);
      expect(DomainTrustService.isSameSite('m.olx.ua', 'checkout.olx.ua')).toBe(true);
      expect(DomainTrustService.isSameSite('api.rozetka.com.ua', 'rozetka.com.ua')).toBe(true);
    });

    it('rejects cross-site and lookalike domains', () => {
      expect(DomainTrustService.isSameSite('evil.com', 'example.com')).toBe(false);
      expect(DomainTrustService.isSameSite('olx-delivery.ua', 'olx.ua')).toBe(false);
      expect(DomainTrustService.isSameSite('fake-rozetka.com.ua', 'rozetka.com.ua')).toBe(false);
    });
  });

  describe('isGovernmentDomain', () => {
    it('verifies official Ukrainian government domains', () => {
      expect(DomainTrustService.isGovernmentDomain('diia.gov.ua')).toBe(true);
      expect(DomainTrustService.isGovernmentDomain('mvs.gov.ua')).toBe(true);
      expect(DomainTrustService.isGovernmentDomain('sub.portal.gov.ua')).toBe(true);
      expect(DomainTrustService.isGovernmentDomain('fake-gov.ua.com')).toBe(false);
      expect(DomainTrustService.isGovernmentDomain('gov.ua.phishing.org')).toBe(false);
    });
  });

  describe('isPaymentGateway & isInfrastructureWhitelisted', () => {
    it('identifies accredited payment gateways and whitelisted infrastructure', () => {
      expect(DomainTrustService.isPaymentGateway('liqpay.ua')).toBe(true);
      expect(DomainTrustService.isPaymentGateway('secure.wayforpay.com')).toBe(true);
      expect(DomainTrustService.isPaymentGateway('evil-payments.com')).toBe(false);

      expect(DomainTrustService.isInfrastructureWhitelisted('google.com')).toBe(true);
      expect(DomainTrustService.isInfrastructureWhitelisted('privatbank.ua')).toBe(true);
      expect(DomainTrustService.isInfrastructureWhitelisted('scam-site.org')).toBe(false);
    });
  });

  describe('isMonitoredPlatform', () => {
    it('identifies social engineering platforms that require active chat scanning', () => {
      expect(DomainTrustService.isMonitoredPlatform('olx.ua')).toBe(true);
      expect(DomainTrustService.isMonitoredPlatform('m.olx.ua')).toBe(true);
      expect(DomainTrustService.isMonitoredPlatform('prom.ua')).toBe(true);
      expect(DomainTrustService.isMonitoredPlatform('google.com')).toBe(false);
    });
  });

  describe('isExemptFromFormScanning', () => {
    it('grants immunity to government portals and accredited gateways', () => {
      expect(DomainTrustService.isExemptFromFormScanning('diia.gov.ua')).toBe(true);
      expect(DomainTrustService.isExemptFromFormScanning('liqpay.ua')).toBe(true);
    });

    it('DENIES automatic immunity to monitored platforms (e.g. OLX) to ensure user protection', () => {
      expect(DomainTrustService.isExemptFromFormScanning('olx.ua')).toBe(false);
      expect(DomainTrustService.isExemptFromFormScanning('prom.ua')).toBe(false);
    });

    it('honors UserWhitelistManager even on monitored platforms if explicitly allowed by user', () => {
      vi.spyOn(UserWhitelistManager, 'isDomainAllowedSync').mockReturnValue(true);
      expect(DomainTrustService.isExemptFromFormScanning('olx.ua')).toBe(true);
    });
  });

  describe('isExemptFromNetworkExfiltration', () => {
    it('allows same-site subdomains, whitelisted gateways and user allowed domains', () => {
      expect(DomainTrustService.isExemptFromNetworkExfiltration('api.my-shop.com', 'my-shop.com')).toBe(true);
      expect(DomainTrustService.isExemptFromNetworkExfiltration('liqpay.ua', 'my-shop.com')).toBe(true);
      expect(DomainTrustService.isExemptFromNetworkExfiltration('evil-exfil.com', 'my-shop.com')).toBe(false);
    });
  });

  describe('isTrusted', () => {
    it('returns true for trusted domains (gov, gateways, infrastructure) and false for untrusted/monitored', () => {
      expect(DomainTrustService.isTrusted('diia.gov.ua')).toBe(true);
      expect(DomainTrustService.isTrusted('liqpay.ua')).toBe(true);
      expect(DomainTrustService.isTrusted('google.com')).toBe(true);
      expect(DomainTrustService.isTrusted('olx.ua')).toBe(false);
      expect(DomainTrustService.isTrusted('evil-phish.com')).toBe(false);
    });
  });

  describe('assessDomain', () => {
    it('returns structured domain assessment', () => {
      const govAssessment = DomainTrustService.assessDomain('mvs.gov.ua');
      expect(govAssessment.category).toBe('GOVERNMENT');
      expect(govAssessment.isTrusted).toBe(true);
      expect(govAssessment.isExemptFromFormScanning).toBe(true);

      const gatewayAssessment = DomainTrustService.assessDomain('liqpay.ua');
      expect(gatewayAssessment.category).toBe('ACCREDITED_GATEWAY');
      expect(gatewayAssessment.isTrusted).toBe(true);

      const monitoredAssessment = DomainTrustService.assessDomain('olx.ua');
      expect(monitoredAssessment.category).toBe('MONITORED_PLATFORM');
      expect(monitoredAssessment.isMonitoredPlatform).toBe(true);
      expect(monitoredAssessment.isExemptFromFormScanning).toBe(false);

      const unknownAssessment = DomainTrustService.assessDomain('unknown-random-site.net');
      expect(unknownAssessment.category).toBe('UNTRUSTED');
      expect(unknownAssessment.isTrusted).toBe(false);
      expect(unknownAssessment.isExemptFromFormScanning).toBe(false);
    });
  });
});
