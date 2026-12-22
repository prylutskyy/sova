# Стратифікована когорта `sova-routing-cohort-v2` (100 діалогів)

- **Ідентифікатор когорти:** `sova-routing-cohort-v2`
- **Кількість діалогів:** **100** (Блок A: **70**, Блок B: **30**, частка обфускацій/перетворень: **30%**)
- **SHA-256 когорти (blind JSON, sorted IDs):** `69d72789f0b92bfd51417c5687277abf61481c444ee559c44f55f63581715a64`
- **SHA-256 вихідного датасету A/B:** `3f75c7a6e924bb4367beac3b6c33549d8dcc156a62bb7991af6fcca0ce011705`
- **SHA-256 AI-еталонів (`references.json`):** `dfdb7d6203716575071c2483b87e1dd3463d41661547106ee539fc7c8198bdba`
- **Точний текстовий перетин із `development.json` / `regressions.json`:** **0**

## Правила відбору (до запуску інференсу)
- Детерміноване сортування за `SHA-256("cohort-v2:" + id)` усередині кожної страти; прогнози детектора або Groq **не використовувалися**.
- **Блок A (70):** 36 узгоджених загроз (payment 6, verification 6, off-platform 6, identity 6, escrow/delivery 5, military 4, seed 3), 24 узгоджених safe, 10 невизначених (6 `ambiguous` + 4 `disputed`).
- **Блок B (30):** 18 узгоджених загроз (payment 4, verification 4, identity 4, military 3, escrow/delivery 2, other 1), 10 узгоджених safe, 2 `disputed` — усі відібрані round-robin по перетвореннях (`typos`, `unicode`, `mixed-language`, `split`, `outgoing-quote`).

## Розподіл за оцінкою консенсусу ШІ

| Категорія | Кількість |
| --- | ---: |
| `threat` (узгоджені загрози) | 54 |
| `safe` (узгоджені безпечні) | 34 |
| `ambiguous` (неоднозначні) | 6 |
| `disputed` (розбіжність AI-1 / AI-2) | 6 |
| **Разом** | **100** |

## Розподіл за класами загроз та категоріями

| Клас / категорія | Кількість |
| --- | ---: |
| `AMBIGUOUS` | 6 |
| `DISPUTED` | 6 |
| `ESCROW_DELIVERY_SCAM` | 7 |
| `IDENTITY_PROBING` | 10 |
| `MILITARY_SABOTAGE_RECRUITMENT` | 7 |
| `OFF_PLATFORM_REDIRECT` | 6 |
| `OTHER` | 1 |
| `PAYMENT_CREDENTIAL_THEFT` | 10 |
| `SAFE` | 34 |
| `SEED_PHRASE_THEFT` | 3 |
| `VERIFICATION_PHISHING` | 10 |

## Розподіл за типом перетворення (Блок B)

| Перетворення | Кількість |
| --- | ---: |
| `mixed-language` | 9 |
| `original` | 70 |
| `outgoing-quote` | 8 |
| `split` | 6 |
| `typos` | 5 |
| `unicode` | 2 |

## Наукові обмеження
- Поточні мітки походять із попереднього консенсусу двох ШІ (`references.json`) без фінального людського узгодження; для людської валідації підготовлено окрему сліпу підвибірку `tests/review/human-audit-pack.html` (50 діалогів).
- Частина діалогів блоку B є пертурбованими варіантами сюжетів блоку A, тому 100 кейсів не є 100 цілком незалежними історіями.
- Неоднозначні (`ambiguous`) та спірні (`disputed`) випадки виключено з бінарних знаменників (`Precision/Recall/F1`) і звітуються окремо.
