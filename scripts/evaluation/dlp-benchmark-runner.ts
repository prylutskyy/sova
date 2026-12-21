import { Window } from 'happy-dom';
import { createHash } from 'node:crypto';
import { execSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { performance } from 'node:perf_hooks';

// Install Happy-DOM globals before importing browser-facing S.O.V.A. modules.
const domWindow = new Window({ url: 'https://bench.example.org/app' });
const installGlobals = (w: any) => {
  const map: Record<string, unknown> = {
    window: w,
    document: w.document,
    navigator: w.navigator,
    Navigator: w.Navigator,
    HTMLElement: w.HTMLElement,
    HTMLInputElement: w.HTMLInputElement,
    HTMLTextAreaElement: w.HTMLTextAreaElement,
    HTMLSelectElement: w.HTMLSelectElement,
    HTMLFormElement: w.HTMLFormElement,
    Element: w.Element,
    Node: w.Node,
    Event: w.Event,
    CustomEvent: w.CustomEvent,
    EventTarget: w.EventTarget,
    FormData: w.FormData,
    URLSearchParams: w.URLSearchParams,
    Blob: w.Blob,
    Request: w.Request,
    Response: w.Response,
    Headers: w.Headers,
    XMLHttpRequest: w.XMLHttpRequest,
    WebSocket: w.WebSocket,
    MutationObserver: w.MutationObserver,
    TextDecoder: globalThis.TextDecoder,
    TextEncoder: globalThis.TextEncoder,
    location: w.location,
  };
  for (const [k, v] of Object.entries(map)) {
    if (v !== undefined) {
      Object.defineProperty(globalThis, k, {
        value: v,
        configurable: true,
        writable: true,
      });
    }
  }
};
installGlobals(domWindow);

// Stub minimal chrome.storage in-memory for PersonalVaultManager & UserWhitelistManager.
const localStore: Record<string, any> = {};
const sessionStore: Record<string, any> = {};
(globalThis as any).chrome = {
  runtime: { id: 'sova-dlp-benchmark' },
  storage: {
    local: {
      get: async (keys?: string | string[]) => {
        if (!keys) return { ...localStore };
        if (typeof keys === 'string') return { [keys]: localStore[keys] };
        const res: Record<string, any> = {};
        for (const k of keys) if (k in localStore) res[k] = localStore[k];
        return res;
      },
      set: async (items: Record<string, any>) => Object.assign(localStore, items),
      remove: async (keys: string | string[]) => {
        for (const k of Array.isArray(keys) ? keys : [keys]) delete localStore[k];
      },
    },
    session: {
      get: async (keys?: string | string[]) => {
        if (!keys) return { ...sessionStore };
        if (typeof keys === 'string') return { [keys]: sessionStore[keys] };
        const res: Record<string, any> = {};
        for (const k of keys) if (k in sessionStore) res[k] = sessionStore[k];
        return res;
      },
      set: async (items: Record<string, any>) => Object.assign(sessionStore, items),
      remove: async (keys: string | string[]) => {
        for (const k of Array.isArray(keys) ? keys : [keys]) delete sessionStore[k];
      },
    },
    onChanged: { addListener: () => {} },
  },
};

const { FormAnalysisPipeline } = await import('../../src/detectors/form-analysis-pipeline');
const { FormSubmitInterceptor } = await import('../../src/interceptors/form-submit.interceptor');
const { HiddenFieldInspector } = await import('../../src/heuristics/hidden-field-inspector');
const { installNetShieldMainWorld } = await import('../../src/interceptors/net-shield-main');
const { NetworkExfiltrationInterceptor } = await import('../../src/interceptors/network-exfiltration.interceptor');
const { PersonalVaultManager } = await import('../../src/core/personal-vault');
const { VaultScanner } = await import('../../src/heuristics/vault-scanner');
const { OutboundDataSanitizer } = await import('../../src/privacy/outbound-data-sanitizer');
const { CryptoService } = await import('../../src/core/crypto-service');
const { ShadowHost } = await import('../../src/ui/shadow-host');

type Category = 'forms_and_payment' | 'hidden_fields' | 'network_exfiltration' | 'vault_and_privacy';

interface CorpusCase {
  id: string;
  category: Category;
  expected: boolean;
  notes: string;
  [key: string]: any;
}

interface Corpus {
  schemaVersion: number;
  name: string;
  description: string;
  vaultFixture: Array<{
    id: string;
    category: any;
    label: string;
    realValue: string;
    decoyValue: string;
    keywords: string[];
    enabled: boolean;
  }>;
  cases: CorpusCase[];
}

function sha256Lf(raw: string): string {
  return createHash('sha256').update(raw.replace(/\r\n/g, '\n'), 'utf8').digest('hex');
}

function getCommitSha(): string {
  try {
    return execSync('git rev-parse --short HEAD', { encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

function computeStats(results: Array<{ expected: boolean; actual: boolean; durationMs: number }>) {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  const durations: number[] = [];

  for (const r of results) {
    durations.push(r.durationMs);
    if (r.expected && r.actual) tp++;
    else if (!r.expected && r.actual) fp++;
    else if (r.expected && !r.actual) fn++;
    else tn++;
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;

  return {
    total: results.length,
    tp,
    fp,
    fn,
    tn,
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1: Number(f1.toFixed(4)),
    fpr: Number(fpr.toFixed(4)),
    latency: {
      medianMs: percentile(durations, 50),
      p95Ms: percentile(durations, 95),
      maxMs: Number(Math.max(0, ...durations).toFixed(3)),
    },
  };
}

function pct(v: number): string {
  return `${(v * 100).toFixed(1)}%`;
}

async function hydrateVault(corpus: Corpus): Promise<void> {
  const blindSalt = CryptoService.generateBlindSalt();
  PersonalVaultManager.setBlindSalt(blindSalt);
  await PersonalVaultManager.setupMasterPassword('benchmark-only-synthetic-pass');
  for (const item of corpus.vaultFixture) {
    await PersonalVaultManager.saveItem(item);
  }
}

async function run(): Promise<void> {
  const corpusPath = resolve('tests/evaluation/corpus/dlp-benchmark-v1.json');
  const rawCorpus = readFileSync(corpusPath, 'utf8');
  const corpusSha256 = sha256Lf(rawCorpus);
  const corpus = JSON.parse(rawCorpus) as Corpus;
  const commit = getCommitSha();
  const generatedAt = new Date().toISOString();

  await hydrateVault(corpus);
  const unlockedItems = PersonalVaultManager.getItemsSync().map((i) => ({ ...i }));
  const pipeline = new FormAnalysisPipeline();

  const caseResults: Array<{
    id: string;
    category: Category;
    expected: boolean;
    actual: boolean;
    correct: boolean;
    durationMs: number;
    detail: string;
    notes: string;
  }> = [];

  // Suppress modal DOM side effects during net-shield benchmark by stubbing modal container cleanup.
  const origAlert = (domWindow as any).alert;
  (domWindow as any).alert = () => {};

  for (const tc of corpus.cases) {
    domWindow.document.body.innerHTML = '';
    domWindow.happyDOM.setURL('https://bench.example.org/app');

    let actual = false;
    let detail = '';
    const start = performance.now();

    if (tc.category === 'forms_and_payment') {
      // Ensure Vault is unlocked for real-value leak checks.
      if (PersonalVaultManager.isLocked()) {
        await PersonalVaultManager.unlock('benchmark-only-synthetic-pass');
      }
      const host = tc.currentHost || 'untrusted-site.com';
      domWindow.happyDOM.setURL(`https://${host}/page`);

      const form = domWindow.document.createElement('form') as unknown as HTMLFormElement;
      if (tc.action) form.setAttribute('action', tc.action);
      if (tc.extraHtml) {
        const wrapper = domWindow.document.createElement('div');
        wrapper.innerHTML = tc.extraHtml;
        domWindow.document.body.appendChild(wrapper);
      }

      for (const f of tc.fields || []) {
        const el = domWindow.document.createElement(f.tag || 'input') as any;
        if (f.name) el.setAttribute('name', f.name);
        if (f.type) el.setAttribute('type', f.type);
        if (f.autocomplete) el.setAttribute('autocomplete', f.autocomplete);
        if (f.placeholder) el.setAttribute('placeholder', f.placeholder);
        if (f.style) el.setAttribute('style', f.style);
        if (f.value !== undefined) el.value = f.value;
        form.appendChild(el);
      }
      domWindow.document.body.appendChild(form as any);

      const activeContext = tc.taintedContext
        ? {
            sourcePlatform: 'olx.ua',
            scenario: 'ESCROW_DELIVERY_SCAM',
            threatLevel: 'HIGH' as const,
            detectedKeywords: ['olx доставка'],
            offPlatformLure: true,
            timestamp: Date.now(),
            ttlMs: 15 * 60 * 1000,
          }
        : null;

      const result = pipeline.analyze(form, host, activeContext);
      actual = FormSubmitInterceptor.shouldBlock(result.assessment, result.formState, result.targetHost, host);
      detail = `score=${result.assessment.score}, level=${result.assessment.level}, triggers=${result.assessment.triggers.map((t) => t.name).join('|') || 'none'}`;
    } else if (tc.category === 'hidden_fields') {
      domWindow.document.body.innerHTML = tc.html;
      const form = domWindow.document.querySelector('form') as unknown as HTMLFormElement;
      const scan = HiddenFieldInspector.scanForm(form);
      actual = scan.hasTrap;
      if (scan.hasTrap) {
        const disarmed = HiddenFieldInspector.disarmForm(form);
        detail = `trap=${scan.trapType}, count=${scan.flaggedInputs.length}, disarmed=${disarmed}, reason=${scan.flaggedInputs[0]?.cloakingReason ?? ''}`;
      } else {
        detail = 'no_trap';
      }
    } else if (tc.category === 'network_exfiltration') {
      if (PersonalVaultManager.isLocked()) {
        await PersonalVaultManager.unlock('benchmark-only-synthetic-pass');
      }
      const host = tc.currentHost || 'bench.example.org';
      domWindow.happyDOM.setURL(`https://${host}/app`);

      const origFetch = domWindow.fetch;
      const fetchCalls: number[] = [];
      domWindow.fetch = (async () => {
        fetchCalls.push(1);
        return new domWindow.Response('ok', { status: 200 });
      }) as any;

      const origBeaconDesc = Object.getOwnPropertyDescriptor(domWindow.Navigator.prototype, 'sendBeacon');
      const beaconCalls: number[] = [];
      Object.defineProperty(domWindow.Navigator.prototype, 'sendBeacon', {
        value: () => {
          beaconCalls.push(1);
          return true;
        },
        writable: true,
        configurable: true,
      });

      const netHandle = installNetShieldMainWorld(domWindow as any);
      NetworkExfiltrationInterceptor.init({
        getActiveContext: () => null,
        getDebugMode: () => false,
      });

      const targetUrl = String(tc.url).replace('__SAME_ORIGIN__', domWindow.location.origin);
      try {
        if (tc.transport === 'fetch') {
          let body: any = undefined;
          if (tc.bodyKind === 'string') body = tc.bodyValue;
          else if (tc.bodyKind === 'blob') body = new domWindow.Blob([tc.bodyValue], { type: 'application/json' });
          else if (tc.bodyKind === 'formdata') {
            body = new domWindow.FormData();
            for (const [k, v] of Object.entries(tc.bodyValue)) body.append(k, String(v));
          } else if (tc.bodyKind === 'request') {
            const req = new domWindow.Request(targetUrl, { method: 'POST', body: tc.bodyValue });
            try {
              await domWindow.fetch(req);
            } catch {
              actual = true;
            }
            detail = actual ? 'fetch_request_blocked' : 'fetch_request_allowed';
          }
          if (tc.bodyKind !== 'request') {
            try {
              await domWindow.fetch(tc.useUrlObject ? new URL(targetUrl) : targetUrl, {
                method: 'POST',
                body,
              });
            } catch {
              actual = true;
            }
            detail = actual ? `fetch_${tc.bodyKind}_blocked` : `fetch_${tc.bodyKind}_allowed`;
          }
        } else if (tc.transport === 'xhr') {
          const xhr = new domWindow.XMLHttpRequest();
          xhr.abort = () => {};
          xhr.open('POST', targetUrl);
          if (tc.spoofSovaUrl) (xhr as any)._sovaUrl = tc.spoofSovaUrl;
          try {
            xhr.send(tc.bodyValue);
          } catch (err: any) {
            if (String(err?.message || '').includes('XHR blocked')) actual = true;
          }
          detail = actual ? 'xhr_blocked' : 'xhr_allowed';
        } else if (tc.transport === 'websocket') {
          const wsProto = domWindow.WebSocket.prototype;
          const fakeWs = Object.create(wsProto);
          Object.defineProperty(fakeWs, 'url', { value: targetUrl });
          const payload =
            tc.bodyKind === 'uint8array' ? new TextEncoder().encode(tc.bodyValue) : tc.bodyValue;
          try {
            wsProto.send.call(fakeWs, payload);
          } catch (err: any) {
            if (String(err?.message || '').includes('WebSocket message blocked')) actual = true;
          }
          detail = actual ? 'ws_blocked' : 'ws_allowed';
        } else if (tc.transport === 'beacon') {
          let payload: any = undefined;
          if (tc.bodyKind === 'string') payload = tc.bodyValue;
          else if (tc.bodyKind === 'blob') payload = new domWindow.Blob([tc.bodyValue], { type: 'application/json' });
          else if (tc.bodyKind === 'urlsearchparams') {
            payload = new domWindow.URLSearchParams(tc.bodyValue);
          }
          const ok = domWindow.navigator.sendBeacon(targetUrl, payload);
          actual = ok === false;
          detail = actual ? `beacon_${tc.bodyKind}_blocked` : `beacon_${tc.bodyKind}_allowed`;
        }
      } finally {
        netHandle.uninstall();
        NetworkExfiltrationInterceptor.destroy();
        ShadowHost.clear();
        domWindow.fetch = origFetch;
        if (origBeaconDesc) {
          Object.defineProperty(domWindow.Navigator.prototype, 'sendBeacon', origBeaconDesc);
        }
      }
    } else if (tc.category === 'vault_and_privacy') {
      if (tc.mode === 'vault_unlocked') {
        if (PersonalVaultManager.isLocked()) {
          await PersonalVaultManager.unlock('benchmark-only-synthetic-pass');
        }
        const scan = VaultScanner.scanTextSync(tc.text);
        actual = scan.matchedItems.length > 0;
        detail = `unlocked_matches=${scan.matchedItems.map((m) => m.category).join('|') || 'none'}`;
      } else if (tc.mode === 'vault_locked') {
        if (!PersonalVaultManager.isLocked()) {
          await PersonalVaultManager.lock();
        }
        const hasPlaintext = PersonalVaultManager.getItemsSync().some((i) => i.realValue !== '');
        const scan = VaultScanner.scanTextSync(tc.text);
        actual = scan.matchedItems.length > 0 && !hasPlaintext;
        detail = `locked_matches=${scan.matchedItems.map((m) => m.category).join('|') || 'none'}, zeroKnowledge=${!hasPlaintext}`;
      } else if (tc.mode === 'field_keyword') {
        const match = PersonalVaultManager.findMatchingVaultItemForField(tc.text, unlockedItems, true);
        actual = Boolean(match);
        detail = match ? `keyword_match=${match.category}` : 'no_keyword_match';
      } else if (tc.mode === 'sanitizer') {
        if (PersonalVaultManager.isLocked()) {
          await PersonalVaultManager.unlock('benchmark-only-synthetic-pass');
        }
        const out = OutboundDataSanitizer.sanitize(tc.text);
        const residualFound = (tc.mustNotContain || []).some((raw: string) =>
          out.sanitizedText.includes(raw)
        );
        actual = out.redactedTokens.length > 0 && !residualFound && !out.hasRecognizedResidualCards;
        detail = `redacted=${out.redactedTokens.length}, residual=${residualFound || out.hasRecognizedResidualCards}`;
      } else if (tc.mode === 'decoy') {
        if (PersonalVaultManager.isLocked()) {
          await PersonalVaultManager.unlock('benchmark-only-synthetic-pass');
        }
        const form = domWindow.document.createElement('form') as unknown as HTMLFormElement;
        const secretInput = domWindow.document.createElement('input') as unknown as HTMLInputElement;
        secretInput.name = 'taxId';
        secretInput.value = tc.realValue;
        const benignInput = domWindow.document.createElement('input') as unknown as HTMLInputElement;
        benignInput.name = 'note';
        benignInput.value = 'unchanged';
        form.appendChild(secretInput);
        form.appendChild(benignInput);
        domWindow.document.body.appendChild(form as any);

        const scan = VaultScanner.scanFormSync(form, 'untrusted.xyz');
        const replaced = VaultScanner.applyDecoys(scan.matches, true);
        actual = replaced === 1 && secretInput.value === tc.expectedDecoy && benignInput.value === 'unchanged';
        detail = `replaced=${replaced}, secretAfter=${secretInput.value === tc.expectedDecoy}, benignIntact=${benignInput.value === 'unchanged'}`;
      }
    }

    const durationMs = Number((performance.now() - start).toFixed(3));
    caseResults.push({
      id: tc.id,
      category: tc.category,
      expected: tc.expected,
      actual,
      correct: actual === tc.expected,
      durationMs,
      detail,
      notes: tc.notes,
    });
  }

  // Separate architectural probes (NOT included in core 100 headline metrics — documented honestly).
  const architecturalProbes: Array<{ name: string; detected: boolean; note: string }> = [];
  {
    domWindow.document.body.innerHTML =
      '<form><div style="position:relative;"><input type="text" name="card_number" autocomplete="cc-number" style="position:relative;z-index:1;width:200px;height:36px;"><div style="position:absolute;inset:0;z-index:10;background:#fff;"></div></div></form>';
    const form = domWindow.document.querySelector('form') as unknown as HTMLFormElement;
    const scan = HiddenFieldInspector.scanForm(form);
    architecturalProbes.push({
      name: 'sibling_overlay_occlusion_in_mock_dom',
      detected: scan.hasTrap,
      note: 'Happy-DOM does not compute layout stacking/hit-testing (elementFromPoint), so a visible sibling overlay covering a card input is not detected in static DOM checks.',
    });
  }
  {
    domWindow.document.body.innerHTML = '<form><div id="shadow-wrap"></div></form>';
    const wrap = domWindow.document.getElementById('shadow-wrap')!;
    const closed = wrap.attachShadow({ mode: 'closed' });
    const innerInput = domWindow.document.createElement('input');
    innerInput.name = 'card_number';
    innerInput.autocomplete = 'cc-number';
    innerInput.style.opacity = '0';
    closed.appendChild(innerInput);
    const form = domWindow.document.querySelector('form') as unknown as HTMLFormElement;
    const scan = HiddenFieldInspector.scanForm(form);
    architecturalProbes.push({
      name: 'closed_shadow_dom_hidden_input',
      detected: scan.hasTrap,
      note: 'Inputs encapsulated inside another script’s closed ShadowRoot are inaccessible to querySelectorAll across shadow boundaries by web-platform design.',
    });
  }
  {
    const encodedBody = btoa('3123456789');
    const scan = VaultScanner.scanTextSync(encodedBody);
    architecturalProbes.push({
      name: 'base64_encoded_network_payload',
      detected: scan.matchedItems.length > 0,
      note: 'NetShield scans plaintext/decoded URL/UTF-8 payloads; arbitrary Base64, custom XOR, or encrypted exfiltration payloads are outside synchronous pattern/HMAC matching.',
    });
  }

  (domWindow as any).alert = origAlert;

  const categories: Category[] = [
    'forms_and_payment',
    'hidden_fields',
    'network_exfiltration',
    'vault_and_privacy',
  ];

  const byCategory: Record<string, ReturnType<typeof computeStats>> = {};
  for (const cat of categories) {
    byCategory[cat] = computeStats(caseResults.filter((r) => r.category === cat));
  }
  const overall = computeStats(caseResults);
  const mismatches = caseResults.filter((r) => !r.correct);

  const report = {
    schemaVersion: 1,
    corpusName: corpus.name,
    corpusSha256,
    commit,
    generatedAt,
    environment: {
      runtime: `Node.js ${process.version}`,
      dom: 'happy-dom (synthetic offline environment)',
      note: 'Not a real-browser layout/GPU measurement; see browser-performance-latest.json for Chromium profiling.',
    },
    overall,
    byCategory,
    mismatches,
    architecturalProbes,
    cases: caseResults.map(({ id, category, expected, actual, correct, durationMs, detail }) => ({
      id,
      category,
      expected,
      actual,
      correct,
      durationMs,
      detail,
    })),
  };

  mkdirSync(resolve('tests/results'), { recursive: true });
  writeFileSync(resolve('tests/results/dlp-benchmark-latest.json'), `${JSON.stringify(report, null, 2)}\n`);

  const categoryLabels: Record<Category, string> = {
    forms_and_payment: '1. Форми та платіжні/чутливі дані',
    hidden_fields: '2. Приховані поля автозаповнення',
    network_exfiltration: '3. Мережева ексфільтрація (NetShield)',
    vault_and_privacy: '4. Personal Vault і Privacy Sanitizer',
  };

  const metricRows = categories
    .map((cat) => {
      const s = byCategory[cat];
      return `| ${categoryLabels[cat]} | ${s.total} | ${s.tp} | ${s.fp} | ${s.fn} | ${s.tn} | ${pct(s.precision)} | ${pct(s.recall)} | ${pct(s.f1)} | ${pct(s.fpr)} |`;
    })
    .join('\n');

  const latencyRows = categories
    .map((cat) => {
      const l = byCategory[cat].latency;
      return `| ${categoryLabels[cat]} | ${l.medianMs.toFixed(3)} мс | ${l.p95Ms.toFixed(3)} мс | ${l.maxMs.toFixed(3)} мс |`;
    })
    .join('\n');

  const mismatchSection =
    mismatches.length === 0
      ? 'У поточному прогоні розбіжностей на 100 сценаріях корпусу `dlp-benchmark-v1` немає.'
      : mismatches
          .map(
            (m) =>
              `- \`${m.id}\` (${m.category}): очікувалось \`${m.expected}\`, отримано \`${m.actual}\` — ${m.detail}. *${m.notes}*`
          )
          .join('\n');

  const probeRows = architecturalProbes
    .map((p) => `| \`${p.name}\` | ${p.detected ? 'Виявлено' : 'Не виявлено (обмеження)'} | ${p.note} |`)
    .join('\n');

  const md = `# Звіт DLP-бенчмарку С.О.В.А. (\`${corpus.name}\`)

- **Дата прогону:** ${generatedAt}
- **Коміт:** \`${commit}\`
- **SHA-256 корпусу (canonical LF):** \`${corpusSha256}\`
- **Середовище:** Node.js ${process.version}, Happy-DOM (офлайн, синтетичні тестові дані без реальних PII)
- **Команда відтворення:** \`npm run test:dlp\`

## Зведені метрики якості

| Категорія | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
${metricRows}
| **Разом (overall)** | **${overall.total}** | **${overall.tp}** | **${overall.fp}** | **${overall.fn}** | **${overall.tn}** | **${pct(overall.precision)}** | **${pct(overall.recall)}** | **${pct(overall.f1)}** | **${pct(overall.fpr)}** |

## Латентність виконання (per-case, Node CPU)

| Категорія | Median (p50) | p95 | Max |
| --- | ---: | ---: | ---: |
${latencyRows}
| **Разом (overall)** | **${overall.latency.medianMs.toFixed(3)} мс** | **${overall.latency.p95Ms.toFixed(3)} мс** | **${overall.latency.maxMs.toFixed(3)} мс** |

## Розбіжності (FP / FN)

${mismatchSection}

## Окремі архітектурні зонди (відомі обмеження)

Ці зонди **не входять** до основних 100 сценаріїв вище й навмисно перевіряють фундаментальні межі статичного/клієнтського захисту:

| Зонд | Результат | Пояснення |
| --- | --- | --- |
${probeRows}

## Наукові обмеження та чесна інтерпретація

- Корпус \`dlp-benchmark-v1\` містить **синтетичні сценарії**, сформовані для відтворюваної перевірки відомих векторів DLP; високі показники на ньому не еквівалентні 100% захисту в дикому вебі.
- Перевірка \`hidden_fields\` у Node виконується через Happy-DOM без реального CSS-лейауту й \`elementFromPoint\`; реальні заміри Chromium наведено в \`tests/results/BROWSER_PERFORMANCE_REPORT.md\`.
- Ізоляція чужого \`closed\` Shadow DOM є гарантією специфікації браузера — \`querySelectorAll\` не може проникати всередину чужого закритого дерева.
- \`NetShield\` інспектує відкритий/декодований UTF-8 вміст (\`fetch\`, \`XHR\`, \`WebSocket\`, \`sendBeacon\`, query-параметри, \`Blob\`, \`FormData\`, \`URLSearchParams\`, \`ArrayBufferView\`), але не декодує довільну обфускацію (Base64, XOR, шифровані протоколи застосунку).
- У режимі заблокованого Personal Vault (Zero-Knowledge) пошук працює через Salted HMAC-SHA256 сліпі сигнатури (\`blindTokens\`) без зберігання відкритих значень \`realValue\` у пам'яті.
`;

  writeFileSync(resolve('tests/results/DLP_BENCHMARK_REPORT.md'), md);

  console.info(
    JSON.stringify({
      corpus: corpus.name,
      sha256: corpusSha256,
      commit,
      overall,
      mismatches: mismatches.map((m) => m.id),
    })
  );
}

await run();
