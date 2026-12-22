# Звіт реального профілювання С.О.В.А. у Chromium (MV3)

- **Дата прогону:** 2026-12-22T07:36:47.526Z
- **Коміт:** `2e9c401`
- **ОС / CPU / RAM:** win32 10.0.26100 (x64) · AMD Ryzen 7 6800H with Radeon Graphics          (16 потоків) · 31.2 ГБ
- **Браузер:** Chromium 161.0.8219.4 (Playwright `channel: 'chromium'`, MV3 `--load-extension`)
- **Node.js:** v24.18.0
- **Команда відтворення:** `npm run profile:chrome`

## 1. Порівняння пам'яті (RAM) та часу виконання (Baseline vs With S.O.V.A.)

| Метрика | Baseline | With S.O.V.A. | Дельта |
| --- | ---: | ---: | ---: |
| 1 вкладка (`index.html`) — JSHeapUsed | 0.71 МБ | 1.59 МБ | +0.88 МБ |
| 1 вкладка (`stress.html`, 60 полів) — JSHeapUsed | 0.69 МБ | 1.78 МБ | +1.09 МБ |
| 6 одночасних вкладок — сумарний JSHeapUsed | 4.52 МБ | 11.01 МБ | +6.49 МБ |
| 6 одночасних вкладок — середнє на вкладку | 0.75 МБ | 1.84 МБ | +1.09 МБ |
| Service Worker (MV3 background) — JSHeapUsed | — | 0.61 МБ | — |
| Ініціалізація (`document_start` → ready, 5 loads) | — | p50 82.1 мс / p95 91.9 мс (max 91.9 мс) | — |
| DOM-мутації (20 burst × 60 полів) — p50 / p95 | 3.7 / 12.1 мс | 12 / 15.8 мс | +8.3 / +3.7 мс |

## 2. Overhead NetShield (`MAIN` + `ISOLATED`, 200 warm cross-origin запитів на транспорт)

| Транспорт (`127.0.0.1` → `localhost`) | Baseline mean / p50 / p95 | With S.O.V.A. mean / p50 / p95 | Дельта mean |
| --- | ---: | ---: | ---: |
| `fetch` | 1.161 / 1.1 / 1.5 мс | 1.637 / 1.6 / 2 мс | +0.476 мс |
| `XMLHttpRequest` | 1.099 / 1.1 / 1.4 мс | 1.565 / 1.5 / 2 мс | +0.466 мс |
| `navigator.sendBeacon` | 0.104 / 0.1 / 0.2 мс | 0.121 / 0.1 / 0.2 мс | +0.017 мс |

## 3. Перевірка блокування ексфільтрації в реальному Chromium (Zero-Knowledge Vault)

- **`fetch` (JSON з ІПН):** Заблоковано
- **`navigator.sendBeacon` (string з ІПН):** Заблоковано
- **`fetch` (коротке тіло `{}` + query `?inn=...`):** Заблоковано
- **Закритий Shadow DOM (`#sova-shadow-host.shadowRoot === null`):** Підтверджено

## 4. Smoke E2E усіх 5 сценаріїв `docs/demo/scenarios/`

| Сценарій | Статус | pageerror / ext error | Деталі |
| --- | :---: | :---: | --- |
| `gateway-test.html` | PASS | 0 / 0 | `loaded=true, disarmed=0, readOnly=0, silentNoHost=true, liqpayAction=true` |
| `delivery-scam.html` | PASS | 0 / 0 | `{"cardDisarmed":true,"expDisarmed":true,"cvvDisarmed":true,"noStartupAura":true,"noStartupBanner":true,"stayedOnPage":true,"shadowHostExists":true,"shadowRootClosed":true}` |
| `crypto-course.html` | PASS | 0 / 0 | `stayedOnPage=true, shadowHostClosed=true` |
| `fake-survey.html` | PASS | 0 / 0 | `loaded=true, stayedOnPage=true, shadowHost=true, closed=true` |
| `marketplace-chat.html` | PASS | 0 / 0 | `loaded=true, shadowHost=true, closed=true` |

## 5. Обмеження вимірювань

- Профілювання проведено на локальному HTTP-сервері (`127.0.0.1` / `localhost`) без реального мережевого RTT; вимірюється локальний JS/DOM/IPC overhead.
- `JSHeapUsedSize` у CDP показує розмір купи V8 JavaScript; системний RSS процесу Chromium (GPU, Blink layout, IPC buffers) може відрізнятися.
- Виміри виконано у Chromium 161.0.8219.4 (Playwright Chrome for Testing); результати на слабших CPU або з важкими SPA (Telegram Web, OLX) потребуватимуть окремого польового заміру.
- У E2E не викликається хмарний ШІ Groq (офлайн-режим).
