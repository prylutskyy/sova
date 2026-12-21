# Звіт реального профілювання С.О.В.А. у Chromium (MV3)

- **Дата прогону:** 2026-12-21T12:27:19.269Z
- **Коміт:** `8c495ca`
- **ОС / CPU / RAM:** win32 10.0.26100 (x64) · AMD Ryzen 7 6800H with Radeon Graphics          (16 потоків) · 31.2 ГБ
- **Браузер:** Chromium 161.0.8219.4 (Playwright `channel: 'chromium'`, MV3 `--load-extension`)
- **Node.js:** v24.18.0
- **Команда відтворення:** `npm run profile:chrome`

## 1. Порівняння пам'яті (RAM) та часу виконання (Baseline vs With S.O.V.A.)

| Метрика | Baseline | With S.O.V.A. | Дельта |
| --- | ---: | ---: | ---: |
| 1 вкладка (`index.html`) — JSHeapUsed | 0.7 МБ | 1.56 МБ | +0.86 МБ |
| 1 вкладка (`stress.html`, 60 полів) — JSHeapUsed | 0.69 МБ | 1.76 МБ | +1.07 МБ |
| 6 одночасних вкладок — сумарний JSHeapUsed | 4.46 МБ | 10.92 МБ | +6.46 МБ |
| 6 одночасних вкладок — середнє на вкладку | 0.74 МБ | 1.82 МБ | +1.08 МБ |
| Service Worker (MV3 background) — JSHeapUsed | — | 0.61 МБ | — |
| Ініціалізація (`document_start` → ready, 5 loads) | — | p50 79.9 мс / p95 154.4 мс (max 154.4 мс) | — |
| DOM-мутації (20 burst × 60 полів) — p50 / p95 | 2.7 / 7.3 мс | 11.3 / 12.6 мс | +8.6 / +5.3 мс |

## 2. Overhead NetShield (`MAIN` + `ISOLATED`, 200 warm cross-origin запитів на транспорт)

| Транспорт (`127.0.0.1` → `localhost`) | Baseline mean / p50 / p95 | With S.O.V.A. mean / p50 / p95 | Дельта mean |
| --- | ---: | ---: | ---: |
| `fetch` | 1.177 / 1.1 / 1.5 мс | 1.163 / 1.1 / 1.4 мс | -0.014 мс |
| `XMLHttpRequest` | 1.116 / 1.1 / 1.4 мс | 1.112 / 1.1 / 1.4 мс | -0.004 мс |
| `navigator.sendBeacon` | 0.093 / 0.1 / 0.2 мс | 0.126 / 0.1 / 0.2 мс | +0.033 мс |

## 3. Перевірка блокування ексфільтрації в реальному Chromium (Zero-Knowledge Vault)

- **`fetch` (JSON з ІПН):** Заблоковано
- **`navigator.sendBeacon` (string з ІПН):** Заблоковано
- **`fetch` (коротке тіло `{}` + query `?inn=...`):** Заблоковано
- **Закритий Shadow DOM (`#sova-shadow-host.shadowRoot === null`):** Підтверджено

## 4. Smoke E2E усіх 5 сценаріїв `docs/demo/scenarios/`

| Сценарій | Статус | pageerror / ext error | Деталі |
| --- | :---: | :---: | --- |
| `gateway-test.html` | PASS | 0 / 0 | `loaded=true, disarmed=0, liqpayAction=true` |
| `delivery-scam.html` | PASS | 0 / 0 | `{"cardDisarmed":true,"expDisarmed":true,"cvvDisarmed":true,"shadowHostExists":true,"shadowRootClosed":true}` |
| `crypto-course.html` | PASS | 0 / 0 | `stayedOnPage=true, shadowHostClosed=true` |
| `fake-survey.html` | PASS | 0 / 0 | `loaded=true, stayedOnPage=true, shadowHost=true, closed=true` |
| `marketplace-chat.html` | PASS | 0 / 0 | `loaded=true, shadowHost=true, closed=true` |

## 5. Обмеження вимірювань

- Профілювання проведено на локальному HTTP-сервері (`127.0.0.1` / `localhost`) без реального мережевого RTT; вимірюється локальний JS/DOM/IPC overhead.
- `JSHeapUsedSize` у CDP показує розмір купи V8 JavaScript; системний RSS процесу Chromium (GPU, Blink layout, IPC buffers) може відрізнятися.
- Виміри виконано у Chromium 161.0.8219.4 (Playwright Chrome for Testing); результати на слабших CPU або з важкими SPA (Telegram Web, OLX) потребуватимуть окремого польового заміру.
- У E2E не викликається хмарний ШІ Groq (офлайн-режим).
