# SMV-5.3A–D · Сбор эталонов и проверка происхождения

SMV-5.3D: рабочая версия поверх `193d2b3`. Правила допуска ниже заменяют трактовку `artifact_sha256` из SMV-5.3A–C.

## 1. Назначение и границы

`collection.py` — тонкий слой сбора воспроизводимых эталонов поверх уже существующих
`stinger` (`validate`/`plan`/`charge`/`run`/`request`), `scheduler` (`plan`/`execute`/
checkpoint/`_lock`/`_save`), `registry` (`record`/`store`/`measurement_id`/
`observation_ids`), `probes`, `wire` и `dubias.challenge`. Ядро, `default backend` и
`engine.py` не изменяются.

- По умолчанию команда выполняет только **dry-run**: проверяет манифест, делит батчи,
  считает запросы/токены/время/стоимость и не обращается к сети и не читает API-ключ.
- Реальные запросы возможны только при явном `--execute` и отдельном разрешении
  оператора. Ключ читается из `STINGER_API_KEY` только для HTTPS-источников, не
  сохраняется в манифесте/индексе/отчётах и не передаётся локальным HTTP-источникам.
- Батч = quick-пробы (3 choice + math = 4 запроса) + одна Dubias numeric-серия
  `dubias_300/311/323` (3 запроса) на каждый API профиля: 7 запросов на батч для
  одного API. Один полный батч даёт одну numeric-группу для Fusion/Hybrid.

## 2. Манифест и provenance

Схема `stinger.collection.v1` (`version: 1`), обязательные поля: `collection_id`,
`budget_usd`, `sources`, опционально `split_weights` (по умолчанию
`reference=0.25`, `calibration=0.25`, `holdout=0.50`).

```json
{
  "schema": "stinger.collection.v1",
  "version": 1,
  "collection_id": "smv53-independent-v1",
  "budget_usd": "25",
  "split_weights": {"reference": 0.25, "calibration": 0.25, "holdout": 0.50},
  "sources": [
    {
      "id": "official-model-a",
      "type": "official_api",
      "batches": 900,
      "profile": {
        "provider": "Official", "base": "https://api.example.com/v1",
        "model": "model-a", "apis": ["chat"],
        "input_usd_m": "0.10", "output_usd_m": "0.40", "budget_usd": "20",
        "timeout": 45, "rpm": 60, "repeats": 1, "context_words": []
      },
      "provenance": {
        "category": "official", "revision": "rev-1",
        "source": "https://provider.example/docs/models", "license": "provider-terms",
        "attestation": "operator-confirmed official endpoint and model"
      }
    },
    {
      "id": "local-unknown-a",
      "type": "local_model",
      "batches": 300,
      "profile": {
        "provider": "Local", "base": "http://127.0.0.1:1234/v1",
        "model": "local-a", "apis": ["chat"],
        "input_usd_m": "0", "output_usd_m": "0", "budget_usd": "0",
        "timeout": 120, "rpm": 600, "repeats": 1, "context_words": []
      },
      "provenance": {
        "category": "user", "revision": "local-v1",
        "source": "local://models/local-a", "license": "local",
        "attestation": "Оператор подтвердил локальный источник и хеш загруженных весов",
        "weights_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      }
    },
    {
      "id": "proxy-quarantine-pilot",
      "type": "unverified_intermediary",
      "batches": 10,
      "profile": { "...": "профиль stinger" },
      "provenance": {
        "category": "third-party", "revision": "proxy-v1",
        "source": "https://proxy.example", "license": "unknown"
      }
    }
  ]
}
```

Правила доверия:

- `official_api` — только HTTPS, `category=official`, обязательна явная аттестация
  оператора; `confirmed=true`, tier `official-api-attested`.
- `local_model` — только локальный HTTP (loopback/RFC 1918), `category=user`,
  обязательна аттестация. `confirmed=true` подтверждает заявление оператора об
  источнике, **не** тождество весов и **не** допуск к формальной валидации.
  В registry сохраняется `trust=unverified`. Для формального допуска требуются
  типизированный `weights_sha256` и отличающийся от него хеш конфигурации.
- `unverified_intermediary` — `category` не может быть `official`; всегда
  `confirmed=false`, `eligible_for_validation=false`, partition `quarantine`.
- **Само название модели в ответе API не является доказательством подлинности**:
  подтверждение зависит только от типа источника и явной provenance-аттестации, а не
  от `profile.model` или ответа провайдера. Ответы непроверенных посредников не
  попадают в reference/calibration/holdout и не используются для gate.
- Происхождение сохраняется с каждым измерением: `source_digest` связывает профиль,
  тип источника и аттестацию. Отчёт и registry-item получают `collection_provenance`,
  индекс — `provenance`. Изменение профиля или происхождения при `--resume`
  отклоняется, кроме описанного ниже переименования поля диагностики.
- Источник может задавать профиль inline (`profile`) или файлом (`profile_file`,
  путь относительно каталога манифеста — так локальный пилот использует
  существующий `local-qwen.json` без копирования и изменения профиля).

### SMV-5.3D · Как отличить диагностику от формального набора

| Локальная аттестация | Уровень | `eligible_for_validation` |
|---|---|---|
| Нет хеша весов, только `config_sha256` или без хешей | `local-diagnostic` | `false` |
| Старое неоднозначное `artifact_sha256`, независимо от описания | `local-diagnostic` | `false` |
| Явный `weights_sha256`, отличный от хеша конфигурации | `local-weights-attested` | `true` |
| Неверный формат, неверный `config_sha256`, одинаковые хеши или смесь старого и нового полей | ошибка плана | запуск запрещён |

Хеши — 64 строчные шестнадцатеричные цифры SHA-256. `config_sha256` вычисляется
автоматически: для `profile_file` — по исходным байтам файла (включая BOM и окончания
строк), для inline — по каноническому JSON `registry.digest(profile)` до локальных
переопределений. Если поле явно задано, требуется совпадение. Хеши рассчитываются
локально; содержимое профиля не нужно добавлять в манифест. Для весов оператор
сам проверяет загруженный артефакт и указывает его SHA-256, не хеш JSON, имени
или адреса. Программа не читает веса и не доказывает, что сервер загрузил именно их.
В примере выше хеш условный, его необходимо заменить.

```powershell
(Get-FileHash -LiteralPath $profileFile -Algorithm SHA256).Hash.ToLowerInvariant()
(Get-FileHash -LiteralPath $weightsFile -Algorithm SHA256).Hash.ToLowerInvariant()
```

Для старого профиля можно переименовать `artifact_sha256` в `config_sha256`,
только если он действительно совпадает с хешем файла. Остальные поля, включая
аттестацию, оставьте неизменными: тогда сохраняются `source_digest`, split и
совместимость checkpoint. Даже если старый хеш относился к весам, автоматически
повышать доверие нельзя. Для формального сбора задайте **новый `collection_id`**,
проверьте веса и заполните `weights_sha256`. Старые результаты не переаттестуются.

При чтении `registry.load` и отборе `registry.compatible` проверяется происхождение,
а не только флаг старого файла. Диагностика, карантин и прежние сырые отчёты
`mode=collection` без происхождения не становятся эталонами через `--registry`,
`--reference` или повторный `--register`. Обычные эталоны вне коллекций сохраняют
прежний контракт. `registry.load` может читать формально пригодные записи всех трёх
разделов, но `registry.compatible` для сравнения с эталонами допускает из них
только `reference`. Не используйте прямое сканирование каталогов или необработанный
флаг старого индекса как критерий допуска. Уже экспортированные копии без признаков
коллекции требуют проверки их владельцем.

`--inspect` пересчитывает допуск в памяти. `--recover-index` под блокировкой
исправляет старые флаги в индексе и согласует попытки, но не переписывает
content-addressed registry, отчёты и checkpoints. Старый registry-файл может
содержать историческое `true` и при этом не проходить отбор. Проверяйте сначала
на отдельной копии (см. §6). При штатном resume ошибочный допуск также понижается.
При формальном зачёте сохранённых батчей проверяются report и registry по путям
текущего плана, их идентификаторы, измерения и происхождение. Старые отчёты официальных
источников без блока происхождения проверяются по индексу и registry только при
отсутствии `publication_version` в обоих. Для новых публикаций (`publication_version=2`)
блок в отчёте обязателен. Версия самой схемы манифеста не изменилась.
Недоступность опубликованного файла или конфликт происхождения блокирует зачёт;
исправьте доступ или проверьте резервную копию, не подменяйте индекс вручную.

## 3. Split, утечка и дублирование

- Батч получает детерминированный partition по SHA-256
  `collection_id:source_id:batch_index` и весам `split_weights`; повторный расчёт даёт
  тот же план. Подтверждённые источники делятся на `reference`, `calibration`,
  `holdout`; непроверенные — в `quarantine`. Для совместимости диагностика сохраняет
  физический split. `partition_counts`, `holdout_source_coverage`, `completed` и
  `confirmed_complete` — операционные счётчики. Для формального плана используйте
  только `eligible_sources`, `eligible_partition_counts`, `eligible_holdout_source_coverage`,
  а для результата — `eligible_complete`. Это не разрешение использовать holdout
  при настройке, в качестве reference или для подбора порогов.
- Данные пишутся раздельно: `<root>/<collection_id>/<partition>/reports/` и
  `.../registry/`; индекс `<root>/<collection_id>/index.json` хранит
  `measurement_id`, `observation_ids`, `content_digest`, partition, provenance tier,
  `provenance` и `eligible_for_validation`.
- Защита от утечки/дублирования: уникальные `source_id` и профили; уникальные
  `batch_id`/checkpoint; повторный запуск без `--resume` при существующем индексе
  запрещён; завершённые батчи пропускаются; пересечение `measurement_id`,
  `observation_ids` или content-hash ответов (без timestamp/latency) в пределах
  подтверждённой группы/карантина отклоняется как `duplicate_skipped` без записи в
  registry. Пространства дублей `confirmed` и `quarantine` раздельны: карантин не
  блокирует подтверждённый сбор и наоборот. `registry.store` дополнительно использует
  эксклюзивное создание, а запись идемпотентна при совпадающем item.
- Неполные батчи (stop/ошибка/`interrupted_unknown`) помечаются `incomplete` с
  причиной/статусом, не регистрируются и **не блокируют** остальные батчи; список
  `incomplete_batches` возвращается в итоге, а повторный `--resume` пропускает такие
  батчи, продолжая остальные. Holdout не используется для настройки порогов/выбора
  признаков; это обязанность последующих процедур оценки, зафиксированная в
  ограничениях.
- **Аварийная согласованность registry/state (SMV-5.3B):** перед записью отчёта и
  registry в индекс атомарно сохраняется элемент `status=committing` с `item_id`,
  `measurement_id`, `observation_ids`, `content_digest` и `source_digest`; затем
  пишется отчёт, атомарно (temp + replace) и идемпотентно registry-item, затем
  индекс переводится в `complete` с картами дублей. При следующем запуске
  `_reconcile_committing` проверяет digest/метаданные: при валидных файлах
  завершает транзакцию без повторного runner. Отсутствие ещё не опубликованной записи
  или синтаксически повреждённый JSON частичной записи допускает откат `committing`
  с сохранением номера попытки. Только во втором случае удаляется повреждённый JSON;
  ошибка доступа к отчёту не приводит к удалению записи. Штатный
  runner без checkpoint требует явного retry. Осиротевший
  registry-item при штатном порядке записи не возникает.
- **Безопасный retry (SMV-5.3B):** `--retry-incomplete` (только с `--execute`)
  повторяет лишь `incomplete`-батчи; `complete`/`duplicate_skipped` не трогаются.
  Каждая попытка получает новый checkpoint `*.attemptN.json` (старые checkpoint не
  перезаписываются), повторная отправка выполняется только по явному флагу; базовая
  оценка плюс **кумулятивная** оценка всех retry-попыток из индекса (по `attempt`)
  проверяется против общего и per-source бюджета до запуска runner. Номер попытки
  фиксируется в индексе; в итоге возвращаются `retried` и `retried_batches`.
- **Статистическая независимость и псевдорепликация (SMV-5.3B):** неделимая
  единица — полный батч (7 запросов), split назначается SHA-256 по
  `collection_id:source_id:batch_index`; строки одного батча не разносятся по
  split'ам. Одинаковые ответы (content-hash без timestamp/latency) и пересечения
  measurement/observation блокируются в пределах общего пространства
  `confirmed` (reference+calibration+holdout); quarantine имеет отдельное
  пространство. `plan["statistical_design"]` фиксирует unit, partition_counts,
  source_split_counts, holdout_source_coverage и предупреждения: несколько
  батчей одного source/model — повторные наблюдения (кластеризация, не независимые
  модели); одинаковые шаблоны промптов могут давать корреляцию по
  сессии/провайдеру; holdout независим по выборкам, но не по модели; для выводов
  нужны кластерные/стратифицированные интервалы и ≥2 независимых источника.

## 4. Расходы, dry-run, бюджет, resume

- `collection.plan_collection()`/`python collection.py manifest.json` считает
  `requests_total`, `input_tokens_total`, `output_tokens_total`, `seconds_total`,
  `estimated_usd_total` через `stinger.plan`/`stinger.charge`/`scheduler.plan`,
  проверяет лимит каждого профиля (`profile.budget_usd`) и общий лимит манифеста.
- При превышении бюджета `budget_ok=false`, CLI завершается ошибкой, а
  `execute_collection()` отказывается начинать сбор до любых вызовов runner.
- `--execute` запускает батчи последовательно через существующий `stinger.run`/
  `scheduler.execute`: checkpoint на батч, `--resume` догружает прерванный checkpoint
  и пропускает завершённые/неполные батчи; неполный батч помечается `incomplete` и
  не останавливает сбор остальных. Ключ `STINGER_API_KEY` читается только если
  среди ещё не обработанных батчей есть HTTPS-источники; локальные источники всегда
  получают `key=None`. Допустимый токен-формат: `[A-Za-z0-9._:/+=-]{8,4096}`
  (включая base64-символы `+`, `/`, `=`); вхождение ключа проверяется рекурсивно по
  структуре манифеста и разрешённых профилей, ключ не печатается и не сохраняется.
  Оценка расходов консервативна по лимитам output-токенов; провайдер может списать
  больше фактически.
- `registry.record()` вызывается только для полного батча (порядок по API, все
  `status=ok`, цифры choice, видимый ответ math и три пригодные numeric-серии)
  и сохраняет fingerprint/features/измерения и `collection_provenance` в registry
  выбранного partition; отчёт сохраняется до записи registry.

## 5. Экономичный план реального сбора (после отдельного разрешения)

Цель: независимая проверка Fusion Engine по утверждённому gate: 400 принятых решений
без ошибок дают нижнюю границу Wilson 95% CI ≈ **0.9905 ≥ 0.99** (при ошибках объём
растёт по формуле Wilson). При текущем покрытии Fusion 28/180 = 15,56% для 400
принятых нужно не менее `ceil(400 / 0.1556) = 2572` полных holdout-групп известных
моделей банка.

Пример плана (проверен dry-run на `collection_id=smv53-test`, 1 API `chat`, цены
официальных источников **предположительно** $0.10/M input и $0.40/M output):

| Часть | Источники | Батчи | Запросы | Input-токены (оценка) | Output-токены (лимит) | Стоимость |
|---|---:|---:|---:|---:|---:|---:|
| Подтверждённые официальные (known bank models) | 6 × 900 | 5 400 | 37 800 | ~26,15 млн | ~34,04 млн | ~$16,20 |
| Локальные подтверждённые (unknown/open-set и локальные эталоны) | 3 × 300 | 900 | 6 300 | ~4,05 млн | ~5,67 млн | $0 (локально) |
| **Итого основной сбор** | **9** | **6 300** | **44 100** | **~30,20 млн** | **~39,72 млн** | **~$16,20** |
| Опциональный quarantine-пилот (не входит в gate) | 1 × 10 | 10 | 70 | ~48 тыс. | ~63 тыс. | ~$0,03 |

Распределение split для примера (`split_weights` 25/25/50, SHA-256):
официальные — 1 331 reference / 1 351 calibration / **2 718 holdout**; локальные —
222/216/462. Детерминированный hash зависит от `collection_id`/`source_id`, поэтому
перед реальным запуском нужно выполнить dry-run с финальными идентификаторами и
убедиться, что holdout официальных ≥ 2 572 (запас в примере ~5,7%). Если фактическое
покрытие после пилота ниже 15,56%, число батчей пересчитывается до запуска; подгонка
порогов на holdout запрещена.

Бюджет: рекомендуемый общий лимит **$25** (оценка ~$16,20 + запас на различия
тарифов/длину ответов; локальные $0). Фактические цены должны быть подставлены в
профили оператором; dry-run пересчитает сумму и отклонит превышение. Перед полным
сбором рекомендуется бесплатный локальный пилот (900 батчей локальных источников, $0)
для проверки инфраструктуры/unknown-rejection, затем официальные 5 400 батчей.
Живые API-запросы на этапе SMV-5.3A не выполнялись.

## 6. Локальная диагностика SMV-5.3C/D (один батч, $0)

По ручной приёмке **5.3C** оператором: Stinger Strata — 7/7 за 57 с, без ошибок
и повторов, $0, полные серии 300/311/323. Это проверка транспорта и сбора,
не эталон весов. Название режима `lmstudio-reasoning-v1` не означает, что
LM Studio прошла приёмку: она отдельно не проверена. Для существующего индекса
Strata ожидается `eligible_complete=0` даже при старом `true` в файле.

```powershell
python -m unittest -q test_provenance test_collection test_local_pilot test_engine
python -m unittest -q
python collection.py validation\smv53_strata_diagnostic_manifest.json --inspect
```

В `smv53-local-pilot-02` первые четыре батча остановились на `choice0`, следующие
шесть — на `dubias_300` (5 broken_pipe, 1 timeout). У пяти из шести виден следующий
старт через 120,04–120,06 с. В старом клиенте поток таймера вызывает `shutdown`;
в зависимости от результата чтения это выглядит как timeout или транспортная ошибка.
Новые ошибки содержат `elapsed_ms` и `deadline_fired` (сработал ли таймер клиента).
Ранний broken_pipe остаётся транспортной ошибкой. Причину ожидания на стороне сервера
без его журналов доказать нельзя. Нет оснований считать, что каждый обрыв вызван таймером.

На один старый батч приходится 49 890 / 10 − 7 × 256 = 3 197 байт JSON по
сохранённому плану и правилу `len(raw)+256`. Расчёт по шаблонам UTF-8 в порядке
запросов: 220, 443, 509, 222, 601, 601, 601 байт; сам `challenge` — 458 байт.
Ограничение 1 МиБ в клиенте относится к **ответу**, а не к POST. Обычный HTTP POST
получает отдельное соединение, байтовое тело с Content-Length, без ключа и редиректов.
У Dubias один нестриминговый ответ; deadline включает connect, отправку, генерацию и чтение.
Старые лимиты: `max_completion_tokens` 32/64/2048 (choice/math/Dubias). В трёх
attempt с `choice0` есть `finish_reason=length`; успешные ответы на одну цифру
расходовали до 32 выходных токенов. В math видны 11 reasoning-чанков при 3 видимых
символах; это не 11 измеренных токенов. Время и доля reasoning Dubias неизвестны.

Манифест `smv53_local_diagnostic_manifest.json` использует отдельный идентификатор
и явный `local_inference=lmstudio-reasoning-v1` только для локального HTTP chat
без дополнительных Guard-проб. Копия профиля получает deadline 600 с на запрос,
совместимое с LM Studio поле `max_tokens` вместо `max_completion_tokens` и запас
256/256/4096 (суммарный максимум 13 312 токенов). Лимиты учтены в плане, TPM,
бюджете и подписи. Это диагностические значения, не гарантия скорости или достаточности
контекста. Не меняются sampling, сообщения, число запросов, тип ответа или задачи
300/311/323. Нет дробления, подстановки цифр, извлечения чисел из reasoning-полей
или принятия `finish_reason=length`. В локальном режиме неразделённый `<think>`
в Dubias не даёт evidence. В LM Studio проверьте раздельную выдачу reasoning и
финального ответа, достаточный контекст и поддержку `max_tokens` установленной версией.
Идентификатор режима сохраняется в `generation`; не смешивать с исходным пилотом.

Перед отправкой попытка записывается в индекс как `in_progress`. При восстановлении
под блокировкой индекса проверяются номер и подпись; старый `row=null` учитывается
как `incomplete / interrupted_unknown` без изменения файла. Пригодный префикс
подтверждённой попытки возобновляется с того же номера. Для формального источника
нужен журнал именно этой попытки с совпадающими `source_digest` и подписью плана;
осиротевший retry резервируется, но не публикуется как формальный результат.
Базовый checkpoint без
индекса не доказывает provenance; неизвестное происхождение, непригодная строка или
смена случайного плана Guard не разрешают автоматическую досылку. Пропуск номера
или несовместимая подпись обычной попытки блокируют сбор. `estimated_usd_cumulative`
резервирует весь исходный план плюс полные дополнительные попытки, в том числе
прерванные, по манифесту и каждому источнику. `reserved_usd` хранит накопленную
оценку батча на момент отправки, а не по размеру заново сгенерированной пробы.
Для старых платных случайных Guard-планов без достоверной оценки сбор блокируется.
Резерв — не счёт провайдера.

```powershell
Set-Location C:\Stinger-Model-Verify
$old = 'validation\smv53_local_pilot_manifest.json'
$one = 'validation\smv53_local_diagnostic_manifest.json'
python -m unittest -q test_local_pilot test_collection test_stinger test_progress
python -m unittest -q
python collection.py $old --inspect    # без записи: b0001=2, interrupted_unknown
python collection.py $one --inspect    # 1 батч, 7 запросов, $0; печатает размеры, не тела
```

Проверка восстановления **на новой копии**, без активного сбора, без API. Не
указывать `--execute` для восстановления индекса. `--recover-index` обновляет
только индекс попыток, не завершает транзакции `committing` и не запускает runner.

```powershell
$copy = Join-Path $env:TEMP ('smv53-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $copy -ErrorAction Stop | Out-Null
Copy-Item -LiteralPath 'reports\collection\smv53-local-pilot-02' -Destination $copy -Recurse -ErrorAction Stop
python collection.py $old --root $copy --recover-index
python collection.py $old --root $copy --inspect  # recovery_needed=false, b0001=2
```

Только по отдельному решению оператора после успешных тестов и проверки плана:

```powershell
python collection.py $one --execute   # до 7 живых локальных запросов, без retry
```

Критерий: `completed=1`, `incomplete=0`, три пригодные серии; проверить счётчики
и ошибки в checkpoint, а при таймауте — также серверные журналы. Один батч не
валидирует модель статистически. Не запускать старую команду retry для диагностики:
она запрашивает повтор всех неполных батчей на прежних параметрах.

### Исторический пилот SMV-5.3B (10 батчей через `local-qwen.json`)

Подготовлен манифест `validation/smv53_local_pilot_manifest.json`:
- `collection_id=smv53-local-pilot-02`, один локальный источник `local-qwen`
  (`type=local_model`, `category=user`), `profile_file=../local-qwen.json`,
  `batches=10`, `budget_usd="0"`, `input_usd_m/output_usd_m="0"`;
- `config_sha256` (до 5.3D — `artifact_sha256`) в пилоте — SHA-256 файла `local-qwen.json`
  (`4560aee5…b624`), явно помечен в attestation как хеш конфигурации, а не весов;
  для формального эталона весов оператор должен указать SHA-256 артефакта весов;
- dry-run: **70 запросов** (10 × 7), стоимость **$0**, split 1 reference / 3 calibration
  / 6 holdout (`source_split_counts`), `budget_ok=true`; запросы к локальному API не
  выполнялись на этапе подготовки.

Точные PowerShell-команды (запускать в `C:\Stinger-Model-Verify`; ключ не нужен и
не читается для локального HTTP):

```powershell
cd C:\Stinger-Model-Verify

# 1) Dry-run: без сети и без env/ключей; проверить requests_total=70, budget_ok=true,
#    statistical_design.partition_counts = reference 1 / calibration 3 / holdout 6
py collection.py validation\smv53_local_pilot_manifest.json `
  --root reports\collection `
  --output reports\collection\smv53_local_pilot_plan.json

# 2) Реальный локальный пилот (только после отдельного разрешения; 70 запросов, $0)
py collection.py validation\smv53_local_pilot_manifest.json `
  --root reports\collection --execute

# 3) Продолжение после прерывания (completed/duplicate пропускаются)
py collection.py validation\smv53_local_pilot_manifest.json `
  --root reports\collection --execute --resume

# 4) Явный безопасный retry incomplete-батчей (новый attempt/checkpoint, проверка бюджета)
py collection.py validation\smv53_local_pilot_manifest.json `
  --root reports\collection --execute --resume --retry-incomplete
```

Ожидаемый локальный endpoint — `http://192.168.1.100:1234/v1` из `local-qwen.json`;
перед запуском убедиться, что LM Studio/локальный сервер доступен. Артефакты
пилота пишутся в ignored `reports/collection/`.

## 7. Команды

```powershell
py -m unittest test_collection -v
py collection.py manifest.json --root reports\collection --output plan.json   # dry-run
py collection.py manifest.json --root reports\collection --execute           # после разрешения
py collection.py manifest.json --root reports\collection --execute --resume
py collection.py manifest.json --root reports\collection --execute --resume --retry-incomplete
```

## 8. Ограничения

- Название модели/ответ API не доказывает подлинность; официальный/локальный эталон —
  аттестованный оператором источник, а не криптографическое доказательство.
- Адаптивный провайдер может имитировать публичные пробы; один корпус/провайдер
  недостаточен для гарантии precision на произвольном API.
- Оценка расходов консервативна по лимитам output-токенов и не гарантирует
  фактический счёт провайдера; контроль — по бюджету и `usage` после запуска.
- Прерванный в полёте запрос scheduler помечается `interrupted_unknown` и не
  повторяется автоматически; такой батч помечается `incomplete`, не регистрируется
  как эталон и пропускается при последующем `--resume` (сбор продолжает остальные
  батчи; список неполных возвращается в итоге). Явный `--retry-incomplete` создаёт
  новый attempt/checkpoint и заново отправляет батч; старые checkpoint/попытки не
  перезаписываются, бюджет проверяется с учётом retry.
- Holdout должен оставаться независимым: никакие пороги/веса/признаки не настраиваются
  на его данных; псевдорепликация (несколько батчей одного источника) требует
  кластерных/стратифицированных интервалов.
