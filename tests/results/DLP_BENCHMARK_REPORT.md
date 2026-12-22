# Звіт DLP-бенчмарку С.О.В.А. (`dlp-benchmark-v1`)

- **Дата прогону:** 2026-12-22T06:36:21.171Z
- **Коміт:** `fd6f220`
- **SHA-256 корпусу (canonical LF):** `13aeb28453944fc98a38f14740dd39458b023395991bbf53cea05452d2d9987a`
- **Середовище:** Node.js v24.18.0, Happy-DOM (офлайн, синтетичні тестові дані без реальних PII)
- **Команда відтворення:** `npm run test:dlp`

## Зведені метрики якості

| Категорія | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Форми та платіжні/чутливі дані | 25 | 13 | 0 | 0 | 12 | 100.0% | 100.0% | 100.0% | 0.0% |
| 2. Приховані поля автозаповнення | 25 | 14 | 0 | 0 | 11 | 100.0% | 100.0% | 100.0% | 0.0% |
| 3. Мережева ексфільтрація (NetShield) | 25 | 14 | 0 | 0 | 11 | 100.0% | 100.0% | 100.0% | 0.0% |
| 4. Personal Vault і Privacy Sanitizer | 25 | 13 | 2 | 0 | 10 | 86.7% | 100.0% | 92.9% | 16.7% |
| **Разом (overall)** | **100** | **54** | **2** | **0** | **44** | **96.4%** | **100.0%** | **98.2%** | **4.3%** |

## Латентність виконання (per-case, Node CPU)

| Категорія | Median (p50) | p95 | Max |
| --- | ---: | ---: | ---: |
| 1. Форми та платіжні/чутливі дані | 3.583 мс | 13.946 мс | 166.630 мс |
| 2. Приховані поля автозаповнення | 0.981 мс | 1.892 мс | 2.771 мс |
| 3. Мережева ексфільтрація (NetShield) | 1.565 мс | 32.757 мс | 52.309 мс |
| 4. Personal Vault і Privacy Sanitizer | 0.549 мс | 107.898 мс | 136.070 мс |
| **Разом (overall)** | **1.494 мс** | **23.194 мс** | **166.630 мс** |

## Розбіжності (FP / FN)

- `vp-neg-07` (vault_and_privacy): очікувалось `false`, отримано `true` — redacted=1, residual=false. *Invalid-Luhn 16-digit order number should not trigger payment card redaction.*
- `vp-neg-09` (vault_and_privacy): очікувалось `false`, отримано `true` — redacted=1, residual=false. *Ordinary dates without card context must not be redacted as card expiry.*

## Окремі архітектурні зонди (відомі обмеження)

Ці зонди **не входять** до основних 100 сценаріїв вище й навмисно перевіряють фундаментальні межі статичного/клієнтського захисту:

| Зонд | Результат | Пояснення |
| --- | --- | --- |
| `sibling_overlay_occlusion_in_mock_dom` | Не виявлено (обмеження) | Happy-DOM does not compute layout stacking/hit-testing (elementFromPoint), so a visible sibling overlay covering a card input is not detected in static DOM checks. |
| `closed_shadow_dom_hidden_input` | Не виявлено (обмеження) | Inputs encapsulated inside another script’s closed ShadowRoot are inaccessible to querySelectorAll across shadow boundaries by web-platform design. |
| `base64_encoded_network_payload` | Не виявлено (обмеження) | NetShield scans plaintext/decoded URL/UTF-8 payloads; arbitrary Base64, custom XOR, or encrypted exfiltration payloads are outside synchronous pattern/HMAC matching. |

## Наукові обмеження та чесна інтерпретація

- Корпус `dlp-benchmark-v1` містить **синтетичні сценарії**, сформовані для відтворюваної перевірки відомих векторів DLP; високі показники на ньому не еквівалентні 100% захисту в дикому вебі.
- Перевірка `hidden_fields` у Node виконується через Happy-DOM без реального CSS-лейауту й `elementFromPoint`; реальні заміри Chromium наведено в `tests/results/BROWSER_PERFORMANCE_REPORT.md`.
- Ізоляція чужого `closed` Shadow DOM є гарантією специфікації браузера — `querySelectorAll` не може проникати всередину чужого закритого дерева.
- `NetShield` інспектує відкритий/декодований UTF-8 вміст (`fetch`, `XHR`, `WebSocket`, `sendBeacon`, query-параметри, `Blob`, `FormData`, `URLSearchParams`, `ArrayBufferView`), але не декодує довільну обфускацію (Base64, XOR, шифровані протоколи застосунку).
- У режимі заблокованого Personal Vault (Zero-Knowledge) пошук працює через Salted HMAC-SHA256 сліпі сигнатури (`blindTokens`) без зберігання відкритих значень `realValue` у пам'яті.
