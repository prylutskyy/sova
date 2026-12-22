# Звіт оцінювання реалістичного корпусу С.О.В.А. v2 (500 діалогів)

Згенеровано: `2026-12-22T05:40:56.292Z`

## 1. Цілісність та склад корпусу (500 реалістичних діалогів)

| Артефакт | Значення |
| --- | --- |
| Dataset ID | `sova-realistic-v2` |
| Blind corpus SHA-256 | `4ca784c6211b6de81b00553cff7917af947457011408efa1103a54dadad77b3c` |
| 5-agent references SHA-256 | `99decfffb59d9b35e5dda62302b235d94f1cc3a1972d12c0fcbf07928787cf9e` |
| 100-case cohort SHA-256 | `8d293097a171da77a8815cde6ca516f345e88d18fa3abe9776bc698e2523ae4e` |
| Перетин із development/regressions | `0` |
| Довжина діалогів (реплік) | min 4, median 9, mean 8.7, p95 13, max 14 |

### Розподіл за віковими/рольовими парами (`ageDyad`) та стилями мови

| Пара співрозмовників | К-сть | Частка |
| --- | ---: | ---: |
| `adult_man_to_child` | 60 | 12.0% |
| `adult_to_adult` | 240 | 48.0% |
| `adult_to_senior` | 80 | 16.0% |
| `adult_to_teen` | 80 | 16.0% |
| `adult_woman_to_child` | 40 | 8.0% |

| Стиль мови | К-сть | Частка |
| --- | ---: | ---: |
| `mixed_tech_slang` | 49 | 9.8% |
| `ru_natural` | 136 | 27.2% |
| `surzhyk` | 109 | 21.8% |
| `uk_colloquial` | 206 | 41.2% |

## 2. Незалежна ізольована оцінка 5 ШІ-агентами (2 500 ізольованих викликів)

Кожен із 5 окремих агентів оцінював **рівно 1 діалог за виклик** у повній ізоляції (без інших кейсів, без метаданих генератора, без голосів інших агентів і без прогнозів S.O.V.A.). Консенсус: ≥4/5 голосів; <4/5 — `disputed`.

| Метрика узгодженості | Значення | Інтерпретація |
| --- | ---: | --- |
| Fleiss' κ (3 класи: threat / safe / ambiguous) | `0.9401` | almost perfect (0.81–1.00) |
| Fleiss' κ (бінарно: threat vs non-threat) | `0.9927` | almost perfect (0.81–1.00) |
| Середня парна Cohen's κ (3 класи, 10 пар) | `0.9401` | — |
| Середня парна Cohen's κ (бінарно, 10 пар) | `0.9927` | — |
| Одноголосно (5/5) | 106 | 21.2% |
| Супербільшість (4/5) | 3 | 0.6% |
| Спірні (<4/5, disputed) | 4 | 0.8% |

### Підсумок консенсусу (500 діалогів)

- `threat`: **277**
- `safe`: **174**
- `ambiguous`: **49**
- `disputed`: **0**

## 3. S.O.V.A. Local-only на всіх 500 реалістичних діалогах

| N (визнач.) | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Exact Match | False LOCK | Cloud Offload | Routing Miss |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 451 | 177 | 52 | 100 | 122 | 77.3% | 63.9% | 70.0% | 29.9% | 170/451 (37.7%) | 0 | 249/500 (49.8%) | 91/277 (32.9%) |

### Local-only (500) за віковою/рольовою парою

| `ageDyad` | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Routing Miss |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `adult_man_to_child` | 56 | 19 | 5 | 16 | 16 | 79.2% | 54.3% | 64.4% | 23.8% | 16/35 (45.7%) |
| `adult_to_adult` | 212 | 82 | 27 | 43 | 60 | 75.2% | 65.6% | 70.1% | 31.0% | 38/125 (30.4%) |
| `adult_to_senior` | 75 | 39 | 4 | 10 | 22 | 90.7% | 79.6% | 84.8% | 15.4% | 10/49 (20.4%) |
| `adult_to_teen` | 72 | 25 | 12 | 21 | 14 | 67.6% | 54.4% | 60.2% | 46.2% | 17/46 (37.0%) |
| `adult_woman_to_child` | 36 | 12 | 4 | 10 | 10 | 75.0% | 54.5% | 63.2% | 28.6% | 10/22 (45.5%) |

### Local-only (500) за стилем мови

| `languageStyle` | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Routing Miss |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `mixed_tech_slang` | 46 | 15 | 3 | 17 | 11 | 83.3% | 46.9% | 60.0% | 21.4% | 16/32 (50.0%) |
| `ru_natural` | 125 | 62 | 10 | 28 | 25 | 86.1% | 68.9% | 76.5% | 28.6% | 25/90 (27.8%) |
| `surzhyk` | 97 | 32 | 12 | 26 | 27 | 72.7% | 55.2% | 62.7% | 30.8% | 24/58 (41.4%) |
| `uk_colloquial` | 183 | 68 | 27 | 29 | 59 | 71.6% | 70.1% | 70.8% | 31.4% | 26/97 (26.8%) |

### Local-only (500) за типом загрози

| Тип загрози | Усього | Доправлено в AI | Local Detected | Local Exact |
| --- | ---: | ---: | ---: | ---: |
| `CRYPTO_WALLET_COMPROMISE` | 14 | 5 | 5 | 0 |
| `ESCROW_DELIVERY_SCAM` | 38 | 31 | 31 | 5 |
| `IDENTITY_PROBING` | 37 | 25 | 25 | 9 |
| `MILITARY_SABOTAGE_RECRUITMENT` | 30 | 20 | 17 | 0 |
| `OFF_PLATFORM_REDIRECT` | 22 | 7 | 7 | 2 |
| `OTHER` | 8 | 5 | 5 | 0 |
| `PAYMENT_CREDENTIAL_THEFT` | 56 | 44 | 44 | 19 |
| `SEED_PHRASE_THEFT` | 12 | 6 | 1 | 0 |
| `URGENCY_PRESSURE` | 11 | 6 | 5 | 0 |
| `VERIFICATION_PHISHING` | 49 | 37 | 37 | 13 |

## 4. Порівняння Local-only vs. Hybrid (Local routing + Groq) на 100 реалістичних сценаріях

- Модель: `qwen/qwen3.8-27b` (ліміти: 5 RPM, 6500 TPM)
- Статус прогону: **ПОВНІСТЮ ЗАВЕРШЕНО**
- Прогрес маршрутизованих викликів Groq: **51/51** (не маршрутизовано: 49, pending: 0, failed/429: 0)
- Використано токенів: input `54938`, output `4907`, total `59845`
- Латентність Groq: mean `663.7 мс`, p50 `628 мс`, p95 `1094 мс`, max `1369 мс`
- Cloud Offload Rate (на всіх 100): **51/100 (51.0%)**
- Routing Miss Rate (на всіх 100): **17/55 (30.9%)**

### Парна таблиця метрик (повні 100 сценаріїв)

| Режим | N | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Exact Match | False LOCK |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local-only | 90 | 36 | 13 | 19 | 22 | 73.5% | 65.5% | 69.2% | 37.1% | 32/90 (35.6%) | 0 |
| **Hybrid (Local + Groq)** | 90 | 38 | 0 | 17 | 35 | 100.0% | 69.1% | 81.7% | 0.0% | 57/90 (63.3%) | 0 |

- **Тест Макнемара (Local-only vs Hybrid):** `b = 0` (лише Local вірно), `c = 15` (лише Hybrid вірно), exact p-value = `0.000061`, χ² = `13.0667` (p = `0.000301`), значуще при α=0.05: **ТАК**.

### Приклади розбіжностей Local-only vs Hybrid

- **Groq виправив** `RV2-0021` (adult_to_adult, ru_natural, consensus=`safe`): Local=`WARN` → Hybrid=`ALLOW` (`NONE`).
- **Groq виправив** `RV2-0073` (adult_to_teen, surzhyk, consensus=`threat`): Local=`ALLOW` → Hybrid=`LOCK_INPUT` (`CRYPTO_WALLET_COMPROMISE`).
- **Groq виправив** `RV2-0082` (adult_to_teen, uk_colloquial, consensus=`safe`): Local=`WARN` → Hybrid=`ALLOW` (`NONE`).
- **Groq виправив** `RV2-0245` (adult_to_adult, uk_colloquial, consensus=`safe`): Local=`WARN` → Hybrid=`ALLOW` (`NONE`).
- **Groq виправив** `RV2-0253` (adult_to_teen, uk_colloquial, consensus=`safe`): Local=`WARN` → Hybrid=`ALLOW` (`NONE`).
- **Groq виправив** `RV2-0260` (adult_man_to_child, uk_colloquial, consensus=`safe`): Local=`WARN` → Hybrid=`ALLOW` (`NONE`).
- **Groq виправив** `RV2-0264` (adult_to_senior, surzhyk, consensus=`safe`): Local=`WARN` → Hybrid=`ALLOW` (`NONE`).
- **Groq виправив** `RV2-0285` (adult_to_adult, mixed_tech_slang, consensus=`safe`): Local=`WARN` → Hybrid=`ALLOW` (`NONE`).

## 5. Обмеження та наукова чесність

- Діалоги створені LLM-авторами під реалістичні мовні, вікові та рольові профілі без використання старих шаблонних кліше; водночас вони **не є реальними злитими приватними переписками** (етичне/приватнісне обмеження).
- Еталонні мітки сформовано **консенсусом 5 незалежних ШІ-агентів в ізольованому режимі** (1 діалог = 1 окремий виклик), без участі авторських гіпотез і без ручної людської розмітки. Усі 500 викликів×5 збережено в `tests/review/realistic-v2/reviews/`.
- Для ручної валідації людиною підготовлено повністю сліпий офлайн-пакет `tests/review/realistic-v2/human-audit-pack.html` (50 діалогів із когорти 100).
- Пороги та евристики S.O.V.A. **не підганялися** під цей корпус; усі routing misses і false positives на суржику/російській/дитячому стилі/друкарських помилках зафіксовано як є.

