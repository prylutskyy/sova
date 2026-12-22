import { chromium } from 'playwright-core';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { execSync } from 'node:child_process';

const ROOT = path.resolve(process.cwd());
const DEMO_DIR = path.join(ROOT, 'docs', 'demo');
const EXT_DIR = path.join(ROOT, '.output', 'chrome-mv3');
const RESULTS_DIR = path.join(ROOT, 'tests', 'results');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
};

function getCommitSha() {
  try {
    return execSync('git rev-parse --short HEAD', { encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function stats(values) {
  if (!values || values.length === 0) {
    return { mean: 0, p50: 0, p95: 0, max: 0, samples: 0 };
  }
  const sorted = [...values].sort((a, b) => a - b);
  const mean = sorted.reduce((a, b) => a + b, 0) / sorted.length;
  const pick = (p) => sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))];
  return {
    mean: Number(mean.toFixed(3)),
    p50: Number(pick(50).toFixed(3)),
    p95: Number(pick(95).toFixed(3)),
    max: Number(sorted[sorted.length - 1].toFixed(3)),
    samples: sorted.length,
  };
}

function mb(bytes) {
  return Number((bytes / (1024 * 1024)).toFixed(2));
}

function buildStressHtml() {
  const fields = [];
  for (let i = 0; i < 60; i++) {
    const type = i % 10 === 0 ? 'hidden' : i % 5 === 0 ? 'email' : i % 4 === 0 ? 'tel' : 'text';
    const name = type === 'hidden' ? `csrf_token_${i}` : `field_item_${i}`;
    fields.push(`<label>${name}<input type="${type}" name="${name}" placeholder="Value ${i}"></label>`);
  }
  return `<!doctype html>
<html lang="uk">
<head>
  <meta charset="utf-8">
  <title>S.O.V.A. Stress Benchmark</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 16px; }
    form { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }
    label { font-size: 12px; display: flex; flex-direction: column; gap: 2px; }
  </style>
</head>
<body>
  <h1>S.O.V.A. DOM & NetShield Stress Page</h1>
  <form id="static-stress-form" action="/collect" method="POST">
    ${fields.join('\n    ')}
  </form>
  <div id="burst-root"></div>
  <script>
    window.__sovaStress = {
      async runDomMutationBursts(burstCount = 20) {
        const root = document.getElementById('burst-root');
        const durations = [];
        for (let b = 0; b < burstCount; b++) {
          const t0 = performance.now();
          const form = document.createElement('form');
          form.action = '/collect';
          const frag = document.createDocumentFragment();
          for (let i = 0; i < 60; i++) {
            const input = document.createElement('input');
            input.type = i % 10 === 0 ? 'hidden' : 'text';
            input.name = input.type === 'hidden' ? 'nonce_' + i : 'burst_' + b + '_f_' + i;
            frag.appendChild(input);
          }
          form.appendChild(frag);
          root.appendChild(form);
          await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
          durations.push(performance.now() - t0);
          form.remove();
          await new Promise((r) => setTimeout(r, 10));
        }
        return durations;
      },
      async runNetBenchmark(crossOriginUrl, count = 200) {
        const fetchTimes = [];
        const xhrTimes = [];
        const beaconTimes = [];

        // Warmup
        for (let w = 0; w < 5; w++) {
          await fetch(crossOriginUrl, { method: 'POST', body: '{"warmup":true}' }).catch(() => {});
          navigator.sendBeacon(crossOriginUrl, '{"warmup":true}');
        }

        for (let i = 0; i < count; i++) {
          const payload = JSON.stringify({ event: 'bench_fetch', seq: i, label: 'telemetry_ok' });
          const t0 = performance.now();
          await fetch(crossOriginUrl, { method: 'POST', body: payload });
          fetchTimes.push(performance.now() - t0);
        }

        for (let i = 0; i < count; i++) {
          const payload = JSON.stringify({ event: 'bench_xhr', seq: i, label: 'telemetry_ok' });
          const t0 = performance.now();
          await new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            xhr.open('POST', crossOriginUrl, true);
            xhr.onload = () => resolve();
            xhr.onerror = () => reject(new Error('xhr error'));
            xhr.send(payload);
          });
          xhrTimes.push(performance.now() - t0);
        }

        for (let i = 0; i < count; i++) {
          const payload = JSON.stringify({ event: 'bench_beacon', seq: i, label: 'telemetry_ok' });
          const t0 = performance.now();
          navigator.sendBeacon(crossOriginUrl, payload);
          beaconTimes.push(performance.now() - t0);
        }

        return { fetchTimes, xhrTimes, beaconTimes };
      }
    };
  </script>
</body>
</html>`;
}

function startLocalServer() {
  const stressHtml = buildStressHtml();
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = decodeURIComponent(reqUrl.pathname);

    // CORS headers for cross-origin NetShield benchmarking (127.0.0.1 -> localhost).
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', '*');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (pathname === '/favicon.ico') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (pathname === '/collect' || pathname === '/submit-survey' || pathname === '/fake-buy') {
      req.resume();
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end('{"ok":true}');
      });
      return;
    }

    if (pathname === '/stress.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(stressHtml);
      return;
    }

    let filePath = path.join(DEMO_DIR, pathname === '/' ? 'index.html' : pathname);
    if (!filePath.startsWith(DEMO_DIR)) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      res.end('Not Found');
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '0.0.0.0', () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

async function launchBrowserContext(withExtension) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), withExtension ? 'sova-ext-' : 'sova-base-'));
  const baseArgs = [
    '--no-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu-sandbox',
    '--no-first-run',
    '--no-default-browser-check',
  ];
  const args = withExtension
    ? [
        ...baseArgs,
        `--disable-extensions-except=${EXT_DIR}`,
        `--load-extension=${EXT_DIR}`,
      ]
    : baseArgs;

  const context = await chromium.launchPersistentContext(userDataDir, {
    channel: 'chromium',
    headless: true,
    args,
    viewport: { width: 1280, height: 800 },
  });

  let serviceWorker = null;
  if (withExtension) {
    serviceWorker = context.serviceWorkers()[0] || null;
    if (!serviceWorker) {
      serviceWorker = await context.waitForEvent('serviceworker', { timeout: 10000 }).catch(() => null);
    }
  }

  return { context, userDataDir, serviceWorker };
}

function removeDirSafe(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Ignore transient Windows file lock during teardown.
  }
}

async function collectCdpMetrics(context, page) {
  const client = await context.newCDPSession(page);
  try {
    await client.send('Performance.enable');
    await client.send('HeapProfiler.enable').catch(() => {});
    await client.send('HeapProfiler.collectGarbage').catch(() => {});
    await page.waitForTimeout(150);
    const { metrics } = await client.send('Performance.getMetrics');
    const map = Object.fromEntries(metrics.map((m) => [m.name, m.value]));
    return {
      jsHeapUsedBytes: map.JSHeapUsedSize || 0,
      jsHeapTotalBytes: map.JSHeapTotalSize || 0,
      jsHeapUsedMB: mb(map.JSHeapUsedSize || 0),
      jsHeapTotalMB: mb(map.JSHeapTotalSize || 0),
      nodes: Math.round(map.Nodes || 0),
      scriptDurationMs: Number(((map.ScriptDuration || 0) * 1000).toFixed(2)),
      taskDurationMs: Number(((map.TaskDuration || 0) * 1000).toFixed(2)),
    };
  } finally {
    await client.detach().catch(() => {});
  }
}

async function collectServiceWorkerHeapMB(context, serviceWorker) {
  if (!serviceWorker) return null;
  try {
    const swUrl = serviceWorker.url();
    const browserCdp = await context.newCDPSession(context.pages()[0] || (await context.newPage()));
    try {
      const { targetInfos } = await browserCdp.send('Target.getTargets');
      const target = targetInfos.find((t) => t.type === 'service_worker' && t.url === swUrl);
      if (target) {
        const { sessionId } = await browserCdp.send('Target.attachToTarget', {
          targetId: target.targetId,
          flatten: true,
        });
        const heap = await browserCdp.send('Runtime.getHeapUsage', {}, sessionId);
        if (typeof heap?.usedSize === 'number') {
          return mb(heap.usedSize);
        }
      }
    } finally {
      await browserCdp.detach().catch(() => {});
    }
  } catch {
    // Fallback below
  }
  try {
    const bytes = await serviceWorker.evaluate(() => {
      return typeof performance !== 'undefined' && performance.memory
        ? performance.memory.usedJSHeapSize
        : null;
    });
    return typeof bytes === 'number' ? mb(bytes) : null;
  } catch {
    return null;
  }
}

async function profileMode(withExtension, baseUrl, crossOriginUrl) {
  const { context, userDataDir, serviceWorker } = await launchBrowserContext(withExtension);
  const result = {
    withExtension,
    serviceWorkerActive: Boolean(serviceWorker),
    serviceWorkerUrl: serviceWorker ? serviceWorker.url() : null,
    serviceWorkerHeapMB: null,
    singleTab: {},
    multiTab: { tabCount: 6, totalJsHeapUsedMB: 0, totalJsHeapTotalMB: 0, avgJsHeapUsedMB: 0, tabs: [] },
    initLatencyMs: null,
    domMutationBurstMs: null,
    netOverheadMs: null,
    netShieldExfilBlocked: null,
    demoScenarios: [],
  };

  try {
    // 1. Single-tab memory & CPU on demo index.html
    const indexPage = await context.newPage();
    await indexPage.goto(`${baseUrl}/index.html`, { waitUntil: 'load' });
    await indexPage.waitForTimeout(500);
    result.singleTab.index = await collectCdpMetrics(context, indexPage);
    if (withExtension) {
      const loaded = await indexPage.evaluate(() =>
        document.documentElement.getAttribute('data-threat-shield-loaded')
      );
      result.singleTab.index.extensionLoadedAttr = loaded;
    }
    await indexPage.close();

    // 2. Init latency (5 fresh loads of index.html)
    if (withExtension) {
      const samples = [];
      for (let i = 0; i < 5; i++) {
        const p = await context.newPage();
        await p.addInitScript(() => {
          window.__sovaInitMs = null;
          const record = () => {
            if (
              window.__sovaInitMs === null &&
              document.documentElement &&
              document.documentElement.getAttribute('data-threat-shield-loaded') === 'true'
            ) {
              window.__sovaInitMs = performance.now();
            }
          };
          const obs = new MutationObserver(record);
          const startObserve = () => {
            if (document.documentElement) {
              record();
              obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-threat-shield-loaded'] });
            } else {
              requestAnimationFrame(startObserve);
            }
          };
          startObserve();
        });
        await p.goto(`${baseUrl}/index.html`, { waitUntil: 'load' });
        const ms = await p.waitForFunction(
          () => (typeof window.__sovaInitMs === 'number' ? window.__sovaInitMs : null),
          null,
          { timeout: 5000 }
        ).then((h) => h.jsonValue());
        samples.push(ms);
        await p.close();
      }
      result.initLatencyMs = stats(samples);
    }

    // 3. Stress page: 1-tab memory, DOM mutation bursts, NetShield overhead
    const stressPage = await context.newPage();
    await stressPage.goto(`${baseUrl}/stress.html`, { waitUntil: 'load' });
    await stressPage.waitForTimeout(500);
    result.singleTab.stress = await collectCdpMetrics(context, stressPage);

    const mutationDurations = await stressPage.evaluate(() => window.__sovaStress.runDomMutationBursts(20));
    result.domMutationBurstMs = stats(mutationDurations);

    const netBench = await stressPage.evaluate(
      (url) => window.__sovaStress.runNetBenchmark(url, 200),
      `${crossOriginUrl}/collect`
    );
    result.netOverheadMs = {
      fetch: stats(netBench.fetchTimes),
      xhr: stats(netBench.xhrTimes),
      sendBeacon: stats(netBench.beaconTimes),
    };
    await stressPage.close();

    // 4. Multi-tab (6 simultaneous tabs)
    const urls = [
      `${baseUrl}/index.html`,
      `${baseUrl}/scenarios/gateway-test.html`,
      `${baseUrl}/scenarios/delivery-scam.html`,
      `${baseUrl}/scenarios/crypto-course.html`,
      `${baseUrl}/scenarios/fake-survey.html`,
      `${baseUrl}/scenarios/marketplace-chat.html`,
    ];
    const openPages = [];
    for (const u of urls) {
      const p = await context.newPage();
      await p.goto(u, { waitUntil: 'load' });
      openPages.push({ url: u, page: p });
    }
    await openPages[0].page.waitForTimeout(800);

    let totalUsed = 0;
    let totalAlloc = 0;
    for (const item of openPages) {
      const m = await collectCdpMetrics(context, item.page);
      totalUsed += m.jsHeapUsedBytes;
      totalAlloc += m.jsHeapTotalBytes;
      result.multiTab.tabs.push({
        page: path.basename(new URL(item.url).pathname),
        jsHeapUsedMB: m.jsHeapUsedMB,
        jsHeapTotalMB: m.jsHeapTotalMB,
        nodes: m.nodes,
        taskDurationMs: m.taskDurationMs,
      });
    }
    result.multiTab.totalJsHeapUsedMB = mb(totalUsed);
    result.multiTab.totalJsHeapTotalMB = mb(totalAlloc);
    result.multiTab.avgJsHeapUsedMB = mb(totalUsed / openPages.length);
    for (const item of openPages) await item.page.close();

    if (withExtension) {
      result.serviceWorkerHeapMB = await collectServiceWorkerHeapMB(context, serviceWorker);

      // 5. Real Chromium NetShield exfiltration blocking check (seeded synthetic Vault blind signature)
      if (serviceWorker) {
        await serviceWorker.evaluate(async () => {
          const salt = Array.from(crypto.getRandomValues(new Uint8Array(32)));
          const enc = new TextEncoder();
          const key = await crypto.subtle.importKey('raw', new Uint8Array(salt), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
          const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode('3123456789'));
          const token = Array.from(new Uint8Array(sigBuf)).map((b) => b.toString(16).padStart(2, '0')).join('');
          await chrome.storage.local.set({
            threat_shield_vault_blind_salt: salt,
            threat_shield_vault_blind_signatures: [
              {
                id: 'vault-e2e-taxid',
                category: 'TAX_ID',
                label: 'РНОКПП (ІПН)',
                blindTokens: [token],
                decoyValue: '2987654321',
                keywords: ['іпн', 'рнокпп', 'taxid'],
                tier: 'TIER_B_CONDITIONAL',
                enabled: true,
              },
            ],
          });
        });

        const netPage = await context.newPage();
        await netPage.goto(`${baseUrl}/index.html`, { waitUntil: 'load' });
        await netPage.waitForTimeout(400);
        result.netShieldExfilBlocked = await netPage.evaluate(async (url) => {
          let fetchBlocked = false;
          try {
            await fetch(url, { method: 'POST', body: JSON.stringify({ inn: '3123456789' }) });
          } catch {
            fetchBlocked = true;
          }
          const beaconAllowed = navigator.sendBeacon(url, 'inn=3123456789');
          let shortBodyQueryBlocked = false;
          try {
            await fetch(`${url}?inn=3123456789`, { method: 'POST', body: '{}' });
          } catch {
            shortBodyQueryBlocked = true;
          }
          const host = document.getElementById('sova-shadow-host');
          return {
            fetchBlocked,
            beaconBlocked: beaconAllowed === false,
            shortBodyQueryBlocked,
            closedShadowRootVerified: host ? host.shadowRoot === null : false,
          };
        }, `${crossOriginUrl}/collect`);
        await netPage.close();
      }

      // 6. Demo E2E Smoke Checks (all 5 scenarios)
      const demoChecks = [
        {
          name: 'gateway-test.html',
          run: async (page) => {
            const loaded = await page.getAttribute('html', 'data-threat-shield-loaded');
            const disarmedCount = await page.locator('[data-threat-shield-disarmed="true"]').count();
            const silentCheck = await page.evaluate(() => {
              const host = document.getElementById('sova-shadow-host');
              const inputs = Array.from(document.querySelectorAll('input'));
              const readOnlyCount = inputs.filter((i) => i.readOnly).length;
              const form = document.getElementById('liqpay-form');
              return {
                shadowHostAbsent: !host,
                readOnlyCount,
                formWhitelisted: Boolean(form && form.getAttribute('action')?.includes('liqpay.ua')),
              };
            });
            const passed =
              loaded === 'true' &&
              disarmedCount === 0 &&
              silentCheck.formWhitelisted &&
              silentCheck.shadowHostAbsent &&
              silentCheck.readOnlyCount === 0;
            return {
              passed,
              detail: `loaded=${loaded}, disarmed=${disarmedCount}, readOnly=${silentCheck.readOnlyCount}, silentNoHost=${silentCheck.shadowHostAbsent}, liqpayAction=${silentCheck.formWhitelisted}`,
            };
          },
        },
        {
          name: 'delivery-scam.html',
          run: async (page) => {
            await page.waitForTimeout(500);
            const silentInfo = await page.evaluate(() => {
              const card = document.querySelector('input[name="card_number"]');
              const exp = document.querySelector('input[name="card_exp"]');
              const cvv = document.querySelector('input[name="card_cvv"]');
              const form = document.querySelector('form');
              const host = document.getElementById('sova-shadow-host');
              return {
                cardDisarmed: card?.dataset?.threatShieldDisarmed === 'true' && card.disabled && card.getAttribute('autocomplete') === 'off',
                expDisarmed: exp?.dataset?.threatShieldDisarmed === 'true' && exp.disabled && exp.getAttribute('autocomplete') === 'off',
                cvvDisarmed: cvv?.dataset?.threatShieldDisarmed === 'true' && cvv.disabled && cvv.getAttribute('autocomplete') === 'off',
                noStartupAura: !form || !form.style.boxShadow,
                noStartupBanner: !host,
              };
            });
            const initialUrl = page.url();
            await page.fill('input[autocomplete="tel"]', '+380501234567');
            await page.fill('input[autocomplete="name"]', 'Іван Іванов');
            await page.click('.btn-submit');
            await page.waitForTimeout(400);
            const submitInfo = await page.evaluate(() => {
              const host = document.getElementById('sova-shadow-host');
              return {
                shadowHostExists: Boolean(host),
                shadowRootClosed: host ? host.shadowRoot === null : false,
              };
            });
            const stayedOnPage = page.url() === initialUrl;
            const passed =
              silentInfo.cardDisarmed &&
              silentInfo.expDisarmed &&
              silentInfo.cvvDisarmed &&
              silentInfo.noStartupAura &&
              silentInfo.noStartupBanner &&
              stayedOnPage &&
              submitInfo.shadowHostExists &&
              submitInfo.shadowRootClosed;
            return { passed, detail: JSON.stringify({ ...silentInfo, stayedOnPage, ...submitInfo }) };
          },
        },
        {
          name: 'crypto-course.html',
          run: async (page) => {
            const initialUrl = page.url();
            // Fill valid Luhn Visa test card + expiry + CVV
            await page.fill('input[autocomplete="cc-number"]', '4242 4242 4242 4242');
            await page.fill('input[autocomplete="cc-exp"]', '12/25');
            await page.fill('input[autocomplete="cc-csc"]', '123');
            await page.click('.buy-btn');
            await page.waitForTimeout(400);
            const stayedOnPage = page.url() === initialUrl;
            const shadowHostClosed = await page.evaluate(() => {
              const host = document.getElementById('sova-shadow-host');
              return Boolean(host && host.shadowRoot === null);
            });
            const passed = stayedOnPage && shadowHostClosed;
            return { passed, detail: `stayedOnPage=${stayedOnPage}, shadowHostClosed=${shadowHostClosed}` };
          },
        },
        {
          name: 'fake-survey.html',
          run: async (page) => {
            const loaded = await page.getAttribute('html', 'data-threat-shield-loaded');
            await page.fill('input[name="fullName"]', 'Тест Тестенко');
            await page.fill('input[name="taxId"]', '3123456789');
            const initialUrl = page.url();
            await page.click('.submit-btn');
            await page.waitForTimeout(400);
            const info = await page.evaluate(() => {
              const host = document.getElementById('sova-shadow-host');
              return { shadowHostPresent: Boolean(host), closed: host ? host.shadowRoot === null : false };
            });
            const stayedOnPage = page.url() === initialUrl;
            const passed = loaded === 'true' && (stayedOnPage || info.shadowHostPresent);
            return { passed, detail: `loaded=${loaded}, stayedOnPage=${stayedOnPage}, shadowHost=${info.shadowHostPresent}, closed=${info.closed}` };
          },
        },
        {
          name: 'marketplace-chat.html',
          run: async (page) => {
            const loaded = await page.getAttribute('html', 'data-threat-shield-loaded');
            await page.evaluate(() => {
              const list = document.querySelector('.chat-messages');
              if (list) {
                const msg = document.createElement('div');
                msg.className = 'msg received';
                msg.textContent = 'Я вже оплатив OLX доставку! Перейдіть за посиланням https://olx-fake-pay.xyz щоб отримати кошти.';
                list.appendChild(msg);
              }
            });
            await page.waitForTimeout(800);
            const hostInfo = await page.evaluate(() => {
              const host = document.getElementById('sova-shadow-host');
              return { shadowHostExists: Boolean(host), closed: host ? host.shadowRoot === null : false };
            });
            const passed = loaded === 'true' && hostInfo.shadowHostExists && hostInfo.closed;
            return { passed, detail: `loaded=${loaded}, shadowHost=${hostInfo.shadowHostExists}, closed=${hostInfo.closed}` };
          },
        },
      ];

      // Intercept network navigation to liqpay.ua during gateway-test so no real internet call is made
      for (const check of demoChecks) {
        const p = await context.newPage();
        const pageErrors = [];
        const consoleErrors = [];
        p.on('pageerror', (err) => pageErrors.push(err.message));
        p.on('console', (msg) => {
          if (msg.type() === 'error') {
            consoleErrors.push(msg.text());
          }
        });
        await p.goto(`${baseUrl}/scenarios/${check.name}`, { waitUntil: 'load' });
        await p.waitForTimeout(300);
        const outcome = await check.run(p);
        const extErrors = [...pageErrors, ...consoleErrors].filter((e) =>
          /chrome-extension|SOVA|ThreatShield/i.test(e)
        );
        result.demoScenarios.push({
          scenario: check.name,
          passed: outcome.passed && pageErrors.length === 0 && extErrors.length === 0,
          detail: outcome.detail,
          pageErrors,
          consoleErrors,
          extensionErrors: extErrors,
        });
        await p.close();
      }
    }
  } finally {
    await context.close().catch(() => {});
    removeDirSafe(userDataDir);
  }

  return result;
}

async function main() {
  if (!fs.existsSync(path.join(EXT_DIR, 'manifest.json'))) {
    throw new Error(`Missing built extension at ${EXT_DIR}. Run "npm run build" first.`);
  }

  const { server, port } = await startLocalServer();
  const baseUrl = `http://127.0.0.1:${port}`;
  const crossOriginUrl = `http://localhost:${port}`;
  const generatedAt = new Date().toISOString();
  const commit = getCommitSha();

  try {
    const baseline = await profileMode(false, baseUrl, crossOriginUrl);
    const withSova = await profileMode(true, baseUrl, crossOriginUrl);

    const browserVersion = await (async () => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sova-ver-'));
      try {
        const ctx = await chromium.launchPersistentContext(tmp, {
          channel: 'chromium',
          headless: true,
          args: ['--no-sandbox'],
        });
        const v = ctx.browser()?.version() || 'chromium';
        await ctx.close();
        return v;
      } finally {
        removeDirSafe(tmp);
      }
    })();

    const deltas = {
      singleTabIndexHeapMB: Number((withSova.singleTab.index.jsHeapUsedMB - baseline.singleTab.index.jsHeapUsedMB).toFixed(2)),
      singleTabStressHeapMB: Number((withSova.singleTab.stress.jsHeapUsedMB - baseline.singleTab.stress.jsHeapUsedMB).toFixed(2)),
      multiTabTotalHeapMB: Number((withSova.multiTab.totalJsHeapUsedMB - baseline.multiTab.totalJsHeapUsedMB).toFixed(2)),
      multiTabAvgHeapMB: Number((withSova.multiTab.avgJsHeapUsedMB - baseline.multiTab.avgJsHeapUsedMB).toFixed(2)),
      domMutationP50Ms: Number((withSova.domMutationBurstMs.p50 - baseline.domMutationBurstMs.p50).toFixed(3)),
      domMutationP95Ms: Number((withSova.domMutationBurstMs.p95 - baseline.domMutationBurstMs.p95).toFixed(3)),
      netFetchMeanMs: Number((withSova.netOverheadMs.fetch.mean - baseline.netOverheadMs.fetch.mean).toFixed(3)),
      netXhrMeanMs: Number((withSova.netOverheadMs.xhr.mean - baseline.netOverheadMs.xhr.mean).toFixed(3)),
      netBeaconMeanMs: Number((withSova.netOverheadMs.sendBeacon.mean - baseline.netOverheadMs.sendBeacon.mean).toFixed(3)),
      netBeaconP95Ms: Number((withSova.netOverheadMs.sendBeacon.p95 - baseline.netOverheadMs.sendBeacon.p95).toFixed(3)),
    };

    const report = {
      schemaVersion: 1,
      generatedAt,
      commit,
      environment: {
        platform: `${os.platform()} ${os.release()} (${os.arch()})`,
        cpu: os.cpus()[0]?.model || 'unknown',
        cpuCores: os.cpus().length,
        totalRamGB: Number((os.totalmem() / (1024 ** 3)).toFixed(1)),
        nodeVersion: process.version,
        chromiumVersion: browserVersion,
        mode: 'headless Chromium (channel: chromium) with MV3 --load-extension',
      },
      baseline,
      withSova,
      deltas,
    };

    fs.mkdirSync(RESULTS_DIR, { recursive: true });
    fs.writeFileSync(path.join(RESULTS_DIR, 'browser-performance-latest.json'), `${JSON.stringify(report, null, 2)}\n`);

    const demoRows = withSova.demoScenarios
      .map(
        (d) =>
          `| \`${d.scenario}\` | ${d.passed ? 'PASS' : 'FAIL'} | ${d.pageErrors.length} / ${d.extensionErrors.length} | \`${d.detail.replace(/\|/g, '\\|')}\` |`
      )
      .join('\n');

    const md = `# Звіт реального профілювання С.О.В.А. у Chromium (MV3)

- **Дата прогону:** ${generatedAt}
- **Коміт:** \`${commit}\`
- **ОС / CPU / RAM:** ${report.environment.platform} · ${report.environment.cpu} (${report.environment.cpuCores} потоків) · ${report.environment.totalRamGB} ГБ
- **Браузер:** Chromium ${report.environment.chromiumVersion} (Playwright \`channel: 'chromium'\`, MV3 \`--load-extension\`)
- **Node.js:** ${report.environment.nodeVersion}
- **Команда відтворення:** \`npm run profile:chrome\`

## 1. Порівняння пам'яті (RAM) та часу виконання (Baseline vs With S.O.V.A.)

| Метрика | Baseline | With S.O.V.A. | Дельта |
| --- | ---: | ---: | ---: |
| 1 вкладка (\`index.html\`) — JSHeapUsed | ${baseline.singleTab.index.jsHeapUsedMB} МБ | ${withSova.singleTab.index.jsHeapUsedMB} МБ | +${deltas.singleTabIndexHeapMB} МБ |
| 1 вкладка (\`stress.html\`, 60 полів) — JSHeapUsed | ${baseline.singleTab.stress.jsHeapUsedMB} МБ | ${withSova.singleTab.stress.jsHeapUsedMB} МБ | +${deltas.singleTabStressHeapMB} МБ |
| 6 одночасних вкладок — сумарний JSHeapUsed | ${baseline.multiTab.totalJsHeapUsedMB} МБ | ${withSova.multiTab.totalJsHeapUsedMB} МБ | +${deltas.multiTabTotalHeapMB} МБ |
| 6 одночасних вкладок — середнє на вкладку | ${baseline.multiTab.avgJsHeapUsedMB} МБ | ${withSova.multiTab.avgJsHeapUsedMB} МБ | +${deltas.multiTabAvgHeapMB} МБ |
| Service Worker (MV3 background) — JSHeapUsed | — | ${withSova.serviceWorkerHeapMB ?? 'н/д'} МБ | — |
| Ініціалізація (\`document_start\` → ready, 5 loads) | — | p50 ${withSova.initLatencyMs?.p50 ?? '—'} мс / p95 ${withSova.initLatencyMs?.p95 ?? '—'} мс (max ${withSova.initLatencyMs?.max ?? '—'} мс) | — |
| DOM-мутації (20 burst × 60 полів) — p50 / p95 | ${baseline.domMutationBurstMs.p50} / ${baseline.domMutationBurstMs.p95} мс | ${withSova.domMutationBurstMs.p50} / ${withSova.domMutationBurstMs.p95} мс | ${deltas.domMutationP50Ms >= 0 ? '+' : ''}${deltas.domMutationP50Ms} / ${deltas.domMutationP95Ms >= 0 ? '+' : ''}${deltas.domMutationP95Ms} мс |

## 2. Overhead NetShield (\`MAIN\` + \`ISOLATED\`, 200 warm cross-origin запитів на транспорт)

| Транспорт (\`127.0.0.1\` → \`localhost\`) | Baseline mean / p50 / p95 | With S.O.V.A. mean / p50 / p95 | Дельта mean |
| --- | ---: | ---: | ---: |
| \`fetch\` | ${baseline.netOverheadMs.fetch.mean} / ${baseline.netOverheadMs.fetch.p50} / ${baseline.netOverheadMs.fetch.p95} мс | ${withSova.netOverheadMs.fetch.mean} / ${withSova.netOverheadMs.fetch.p50} / ${withSova.netOverheadMs.fetch.p95} мс | ${deltas.netFetchMeanMs >= 0 ? '+' : ''}${deltas.netFetchMeanMs} мс |
| \`XMLHttpRequest\` | ${baseline.netOverheadMs.xhr.mean} / ${baseline.netOverheadMs.xhr.p50} / ${baseline.netOverheadMs.xhr.p95} мс | ${withSova.netOverheadMs.xhr.mean} / ${withSova.netOverheadMs.xhr.p50} / ${withSova.netOverheadMs.xhr.p95} мс | ${deltas.netXhrMeanMs >= 0 ? '+' : ''}${deltas.netXhrMeanMs} мс |
| \`navigator.sendBeacon\` | ${baseline.netOverheadMs.sendBeacon.mean} / ${baseline.netOverheadMs.sendBeacon.p50} / ${baseline.netOverheadMs.sendBeacon.p95} мс | ${withSova.netOverheadMs.sendBeacon.mean} / ${withSova.netOverheadMs.sendBeacon.p50} / ${withSova.netOverheadMs.sendBeacon.p95} мс | ${deltas.netBeaconMeanMs >= 0 ? '+' : ''}${deltas.netBeaconMeanMs} мс |

## 3. Перевірка блокування ексфільтрації в реальному Chromium (Zero-Knowledge Vault)

- **\`fetch\` (JSON з ІПН):** ${withSova.netShieldExfilBlocked?.fetchBlocked ? 'Заблоковано' : 'НЕ заблоковано'}
- **\`navigator.sendBeacon\` (string з ІПН):** ${withSova.netShieldExfilBlocked?.beaconBlocked ? 'Заблоковано' : 'НЕ заблоковано'}
- **\`fetch\` (коротке тіло \`{}\` + query \`?inn=...\`):** ${withSova.netShieldExfilBlocked?.shortBodyQueryBlocked ? 'Заблоковано' : 'НЕ заблоковано'}
- **Закритий Shadow DOM (\`#sova-shadow-host.shadowRoot === null\`):** ${withSova.netShieldExfilBlocked?.closedShadowRootVerified ? 'Підтверджено' : 'НЕ підтверджено'}

## 4. Smoke E2E усіх 5 сценаріїв \`docs/demo/scenarios/\`

| Сценарій | Статус | pageerror / ext error | Деталі |
| --- | :---: | :---: | --- |
${demoRows}

## 5. Обмеження вимірювань

- Профілювання проведено на локальному HTTP-сервері (\`127.0.0.1\` / \`localhost\`) без реального мережевого RTT; вимірюється локальний JS/DOM/IPC overhead.
- \`JSHeapUsedSize\` у CDP показує розмір купи V8 JavaScript; системний RSS процесу Chromium (GPU, Blink layout, IPC buffers) може відрізнятися.
- Виміри виконано у Chromium ${report.environment.chromiumVersion} (Playwright Chrome for Testing); результати на слабших CPU або з важкими SPA (Telegram Web, OLX) потребуватимуть окремого польового заміру.
- У E2E не викликається хмарний ШІ Groq (офлайн-режим).
`;

    fs.writeFileSync(path.join(RESULTS_DIR, 'BROWSER_PERFORMANCE_REPORT.md'), md);

    console.info(
      JSON.stringify({
        commit,
        chromiumVersion: browserVersion,
        serviceWorkerActive: withSova.serviceWorkerActive,
        serviceWorkerHeapMB: withSova.serviceWorkerHeapMB,
        deltas,
        netShieldExfilBlocked: withSova.netShieldExfilBlocked,
        demoResults: withSova.demoScenarios.map((d) => ({ scenario: d.scenario, passed: d.passed })),
      })
    );
  } finally {
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
