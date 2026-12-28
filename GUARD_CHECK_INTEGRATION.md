# Интеграция офлайн-механизмов Guard Check (Stage 4.4A–4.4C/4.3B)

Документ фиксирует происхождение перенесённого кода, лицензии, объём интеграции, ограничения и порядок проверки.

## Stage 4.4C + 4.3B · отображение Guard Check и сравнение

- Ветка `feature/smv-stage3-deepseek`; риск средний. Изменены только `report.py`, `compare.py`, `demo_report.py`, `test_report.py`, `test_compare.py`, документация; замороженное ядро (идентификация, scheduler, transport, бюджетирование), сеть, новые зависимости и алгоритмы не затронуты; бюджет $0; коммит/push не выполнялись.
- `report.py`: существующий простой/экспертный режим дополнен отображением записанных `guard_check_offline`/`guard_check_advanced` (токенизатор, usage, SSE/TTFT/скорость, cache, Vision, tool calling, structured output, long context, logprobs, криптонаблюдения). Только чтение записанных полей, без пересчёта и без объединения в вероятность подлинности; невыполненные проверки не создают пустых карточек; ошибка измерений показывается в простом режиме; экспертный режим содержит подробности. Старые JSON без Guard Check совместимы.
- `compare.py`: добавлена компактная таблица Guard Check по записанным полям; проверяется совместимость профиля токенизатора и источника потоковых измерений; устранены раскрытие абсолютных путей, ложная стабильность при нуле успешных/нулевых попытках, кандидат при технической ошибке, смешение отсутствующих значений с нулём, дубли счётчиков/ограничений, сравнительные выводы в группах из одного участника и сравнение несопоставимых наборов проб; длинные идентификаторы переносятся.
- Синтетические данные Guard Check добавлены в `demo_report.py`; демо HTML перегенерированы. Проверка: `py -m py_compile ...` успешно, `py -m unittest test_report test_compare` — 41/41 OK, полный `py -m unittest` — 198 тестов OK, `git diff --check` без ошибок. Ограничения: без живых криптопоследовательностей/верификатора и калибровки; `baselines.json` не импортировался.

## Stage 4.4B.1 · минимальный патч перед заморозкой

- Ветка `feature/smv-stage3-deepseek`; риск высокий (исправление криптографической доказательности и resume). Без сети, живых запросов, новых зависимостей, архитектурных слоёв и изменений алгоритмов Native/Hybrid/Hellinger; бюджет $0; коммит/push не выполнялись.
- **Дефект 1 (криптодоказательность импортированного JSON):** импортированный JSON с заявленным отпечатком доверенного верификатора и HTTP-статусами replay/tamper не является криптографически аутентифицированным доказательством. `analyze_crypto_records` больше не выставляет `valid` на основании этих полей: записи, которые ранее были бы `valid`, получают `unverified` с причиной `offline_evidence_not_authenticated`; `invalid`/`unsupported`/`insufficient` сохраняются, а записанные `replay_checks`, заявленный `verifier` и `prefix`-данные остаются диагностическими. `all_valid` для импортированного JSON недостижим; новая криптоинфраструктура не добавлялась.
- **Дефект 2 (подпись resume и смешивание случайных challenge):** `scheduler._signature` больше не нормализует `guard_*` до фиктивного стабильного вида: в подпись входят полные параметры задания, включая nonce/metки/PNG и ожидаемые значения. Resume с другим случайным challenge отклоняется проверкой checkpoint до отправки запросов и повторных списаний; порядок `guard_cache_cold` → `guard_cache_warm` и дальнейших заданий сохраняется; повторный запуск с тем же планом продолжает с невыполненных заданий без повтора уже учтённых. Для обычных `context_*` прежняя нормализация случайной метки сохранена.
- **Регрессионные тесты:** обновлены крипто-ожидания (`unverified` вместо `valid` для импортированного JSON), добавлен регрессионный тест на отклонение resume с новым challenge и сохранение порядка cold/warm без повторной отправки/списаний; всего `test_guard_check_advanced.py` — 46 тестов.
- **Проверка:** `py -m py_compile ...` успешно, `py -m unittest -v test_guard_check_advanced test_scheduler` — 52 теста OK, полный `py -m unittest` — 186 тестов OK, `git diff --check` без ошибок. Файлы Stage 4.4B по-прежнему untracked; коммит/push не выполнялись. К 4.4C/4.3B не переходить.

## Stage 4.4B · расширенная диагностика (P0 криптоцелостность, P1 возможности API)

- Ветка `feature/smv-stage3-deepseek`; риск высокий (криптографические наблюдения и новые opt-in сетевые пробы, но без новых зависимостей и без изменения алгоритмов Native/Hybrid/Hellinger). Сеть и живые запросы не выполнялись; бюджет $0; коммит/push не выполнялись.
- Изучены upstream-файлы `layer1_crypto.py`, `layer3_capabilities.py`, `layer4_fingerprint.py`, `layer6_visual.py`, `layer5_streaming.py`, `runner.py`, `protocols/client.py`, `models/schemas.py` и тесты локальной копии `C:\Guard-Check-Upstream` (SHA `b149c5626882e2cb5f8ba157651c10d4d6f5e15f`).

### Матрица Stage 4.4B: upstream → Stinger → дополнение

| Upstream-возможность | Что уже было в Stinger | Что добавлено в Stage 4.4B | Отложено / причина |
| --- | --- | --- | --- |
| P0: разбор подписей/шифрованных блоков, replay/tamper/forged, cross-verifier, привязка к system-prefix (`layer1_crypto.py`) | Не было | `guard_check_advanced.analyze_crypto_records`/`analyze_evidence`: офлайн-анализ записанных наблюдений, статусы `invalid`/`unsupported`/`unverified`/`insufficient`/`mixed` (`valid` для импортированного JSON запрещён в 4.4B.1); заявленный `provider_replay` `key_fingerprint` сверяется с `--trusted-fingerprint` только как диагностическая заявка; локальный SHA-256 `signed_payload` — только `verified_local_integrity_only`, не подпись; обнаружение повторного использования артефакта между challenge; `cross_verifier.prefix_mismatch=true` → `unverified`; отсутствующие prefix-хеши → `not_checked` | Живые replay/tamper-последовательности (несколько зависимых платных запросов + доверенный верификатор провайдера) не автоматизированы: требуют бюджета/сети и внешнего верификатора |
| P1: prompt caching (`layer3_capabilities.py`) | Не было | Opt-in проба `guard_probes=["cache"]`: cold/warm запросы (chat/responses/anthropic), анализ `cache_read`/`cache_write`/согласованности usage: `observed`/`not_observed`/`inconsistent_usage`/`unsupported`/`insufficient`; пороги upstream не применяются как вердикт, отсутствующие поля `null` | Нет |
| P1: vision | Не было | Opt-in `guard_probes=["vision"]`: синтетический PNG `VRF-XXXX` + цветная фигура генерируется stdlib в памяти (свой 5×7 шрифт, `struct`/`zlib`, без Pillow), PNG 480×180; анализ `task_completed`/`partial`/`not_recognized`/`unsupported`/`insufficient`; отсутствие поддержки — не доказательство подмены | Серверные/визуальные артефакты layer6 (SVG/HTML, XSS-санитайзер) требуют браузера/инфраструктуры и не дают объективной идентификации |
| P1: long context | Проба `context_*` (одна метка) уже была в `probes.py`/`wire.py` | Opt-in `guard_probes=["long_context"]`: трёхметочная задача (`ALPHA/BETA/GAMMA`) на позициях 10/50/90% из `offline.make_neutral_base`; статусы `all_found`/`partial`/`none_found`/`unsupported`/`insufficient`; существующие `context_*` не изменены | Нет |
| P1: logprobs (`layer4_fingerprint.py`) | Не было | Opt-in `guard_probes=["logprobs"]` только для `chat`: проверка наличия/структуры/числовой корректности (`logprob <= 0`, `probability=exp(logprob)`, сортировка `top_logprobs`, масса ≤ 1, ранг выбранного токена) и диагностический summary; `unsupported`/`insufficient` при отсутствии | Для `responses`/`anthropic` не выполняется: ограничение протокола/шлюза Stinger |
| P1: tool calling | Проба `tool` в `wire.py`/`probes.py` уже была | Для записанных вызовов добавлен `guard_details`: `analyze_tool_calls` (id, имена, JSON-аргументы, дубли, ожидаемый вызов) и `validate_tool_transcript` (последовательность assistant `tool_calls` → результат, orphan/duplicate, Anthropic-блоки `tool_result`); дублирование существующей сетевой пробы исключено | Нет |
| P1: structured output / JSON Schema | Проба `structured` уже была | Строгий валидатор подмножества JSON Schema `validate_schema_value` + `analyze_structured_text` (дубли полей, NaN/Infinity, неподдерживаемые ключевые слова → `unsupported`, не ложный `valid`); `guard_details` для записанной пробы `structured` | Нет |
| P1: upstream `baselines.json`, scorer/вердикт | Не импортировались | Не импортируются | Лицензия/происхождение данных не подтверждены; единый scorer смешивает каналы доказательств |

### Интеграция в Stinger (Stage 4.4B)

- `guard_check_advanced.py` (новый stdlib-модуль): офлайн-анализ крипто/tool/schema/cache/vision/long_context/logprobs, документ расширенных доказательств (`version=1`, `kind="stinger.guard-advanced-evidence"`), сборка opt-in заданий `build_jobs`, разбор ответов `parse_advanced`, наблюдения `observation`/`error_observation`, CLI `analyze`.
- `wire.py`: для kind `"tool"` в результат добавляются исходные `tool_calls` (chat) или нормализованные id/name/arguments (responses/anthropic); вынесена `ECHO_SCHEMA`; базовая валидация списка chat `tool_calls` сохранена.
- `stinger.py`: `guard_probes` в конфиге валидируется (`cache`/`vision`/`logprobs`/`long_context`, без дублей); `plan` добавляет opt-in задания `guard_cache_cold`/`guard_cache_warm`/`guard_vision`/`guard_logprobs`/`guard_long_context`; `request` обрабатывает успех/не-200/timeout/transport_error/invalid_response через `error_category_from_body` и `error_observation` (тело ошибки читается ограниченно до 8193 байт, секреты не сохраняются), для `tool`/`structured` добавляет `guard_details`; флаги `--guard-evidence`, `--trusted-fingerprint`, `--guard-probes`; проверки несовместимости с `--bill`/`--register`/offline/`--execute`; `run` пишет `guard_probes` и вызывает `engine.analyze`.
- `scheduler.py`: `_signature` для `guard_*` включает полные параметры задания (включая случайные nonce/метки/PNG); несовместимый resume с другим случайным challenge отклоняется проверкой checkpoint до запросов и списаний (см. 4.4B.1), порядок cold/warm сохраняется; `plan`/budget guard учитывают стоимость opt-in заданий.
- `engine.py`: `analyze(..., guard_evidence=None, trusted_fingerprints=None)` добавляет/удаляет раздел `guard_check_advanced` по наличию доказательств, `guard_probes` или advanced-строк; старый отчёт без них раздел не получает, устаревший раздел очищается.
- `report.py`, `compare.py`, формат JSON `version=1` и алгоритмы Native/Hybrid/Hellinger не изменялись; новые поля опциональны.

### Отклонения и ограничения Stage 4.4B

- `valid` для импортированного JSON не выставляется: заявленные отпечаток и статусы replay/tamper не аутентифицированы; записи сохраняются как диагностические с `unverified`. Локальная контрольная сумма — только целостность, не подпись; идентичность модели не подтверждается.
- Отсутствие поддержки API-функции (cache/vision/tool/structured/long context/logprobs) может быть свойством шлюза и не является доказательством подмены.
- Расширенные механизмы — диагностические сигналы; они не объединяются в единую вероятность подлинности.
- Собственный криптографический протокол не изобретался; неподтверждённые протоколы получают `unsupported`.
- Живые replay/tamper-последовательности, внешний верификатор и калибровка порогов на данных Stinger не выполнялись; новые сетевые пробы только opt-in и требуют отдельного согласования бюджета/сети.

### Проверка Stage 4.4B

- `py -m py_compile guard_check_advanced.py wire.py scheduler.py stinger.py engine.py test_guard_check_advanced.py` — успешно (код 0).
- `py -m unittest -v test_guard_check_advanced` — 45/45 OK (0.899 s).
- `py -m unittest` — 185 тестов OK (46.835 s): 140 прежних + 45 новых, регрессий нет.
- `git diff --check` — без ошибок (предупреждения Git только о LF→CRLF для отслеживаемых файлов).
- `guard_check_advanced.py` и `test_guard_check_advanced.py` пока не добавлены в git (untracked); коммит/push не выполнялись.

## Stage 4.4A.1 · исправления по независимому ревью

### Подтверждённые дефекты и исправления

1. **Несопоставимое ранжирование токенизаторов.** `_score_tokenizer_candidate` и `_tokenizer_groups` теперь группируют кандидатов по фактическому набору сравнимых проб; `match_tokenizer_vector` возвращает только первичную группу, а `analyze_tokenizer` показывает `comparability_groups`, `coverage` (`coverage_measured`, `coverage_upstream`), `excluded_probes`, `probes_used`, `spike_dropped`, `ambiguous`/`top_two_gap_rel_err`, `evidence_status` и `insufficient_reasons`. Неполный эталон больше не конкурирует с полным на индивидуальном пересечении проб; при отсутствии группы, покрывающей все измеренные пробы, статус `insufficient`. Similarity помечен как `heuristic_distance_score_not_probability`, в примечаниях прямо сказано, что это не вероятность подлинности модели.
2. **Буферизация SSE.** Условие проверки исправлено на `ttft_ms > STREAM_BUFFER_TTFT_MS` (1.2 с тишины до текста) вместо `latency_ms`; регрессионный тест подтверждает, что большая общая задержка при малом TTFT не считается буферизацией. В upstream `layer5_streaming.py` в этом месте фактически проверялся `latency_ms` — локальное исправление является намеренным отклонением по требованию ревью.
3. **Throughput.** Заявленные API-токены (`output_tokens`), оценка видимого текста (`text_chars / 4`) и reasoning (`thoughts_tokens`, `reasoning_chunks`) разделены в полях `estimated_visible_tokens`, `output_tokens_reported`, `reported_reasoning_tokens` и `throughput.visible_text|reported_api|reasoning`. Reasoning больше не прибавляется к API-токенам (нет двойного учёта). Для каждой скорости указаны источник и интервал; `tokens_per_sec` — приблизительная оценка видимого текста (`tokens_per_sec_approximate=true`, источник `estimated_visible_text_chars_div_4`), отдельно считается `reported_api_tokens_per_sec` по полной задержке с пометкой о возможном включении reasoning. При отсутствии интервала, токенов или latency соответствующие скорости и поля равны `null`.
4. **Повторный анализ `engine.analyze`.** Раздел `guard_check_offline` теперь всегда пересобирается при переданных профиле/измерениях или наличии `stream_telemetry` и удаляется (`doc.pop`), если после повторного анализа входных данных для него нет; устаревший раздел больше не сохраняется. Архивные отчёты без этого поля не меняются.
5. **Missing vs zero.** `thoughts_tokens` и `reasoning_chunks` по умолчанию равны `null` (неизвестно), явный `0` сохраняется как измеренный ноль. `total_chunks_count` = число текстовых чанков + `reasoning_chunks` (если известно), иначе `null`; в примечаниях и `throughput.reasoning.reason` отсутствие данных не трактуется как ноль.
6. **Безопасная загрузка JSON.** Файл читается не более `limit + 1` байт через поток; `RecursionError` (глубокая вложенность), `OverflowError` и чрезмерно длинные целые/неконечные float отклоняются; `_parse_float`/`_parse_int` контролируют преобразование чисел. Обнаруживаются коллизии идентификаторов моделей после `casefold` как в исходном `baselines.json`, так и в нормализованном профиле (включая модели без `tokenizer_family`).
7. **Валидация SSE.** Проверяются: первая относительная метка текстового чанка равна 0; немонотонность отклоняется; `text_chars=0` несовместим с метками, а непустой текст требует меток; число чанков не больше числа символов; `TTFT <= latency`; последняя относительная метка не позже `latency`; `ttft + последняя метка <= latency` (допуск 1 мс на округление). Для одного чанка `median_gap_ms`, `p95_gap_ms` и `burstiness` равны `null`, а не измеренному нулю; интервал по полной задержке помечается как fallback.
8. **Сверка с upstream.** По локальной копии `C:\Guard-Check-Upstream` (HEAD/SHA `b149c5626882e2cb5f8ba157651c10d4d6f5e15f`) проверено: 16 текстов проб и генератор нейтральной базы совпадают дословно (зафиксированы SHA-256 в тестах), формулы similarity `1 - min(1, rel * 2.2)` и паритета `diff_ratio <= 0.15 or abs_diff <= 12` совпадают. `LICENSE.guard-check` совпадает с upstream `LICENSE` по содержимому (отличается только переводом строк CRLF/LF); уведомление MIT и copyright сохранены. Фактический `baselines.json` upstream не импортировался и не встроен: без подтверждённой лицензии данных импорт не выполнялся; код импорта только предупреждает об этом в `origin`.
9. **Регрессионные тесты.** `test_guard_check_offline.py` расширен до 29 независимых тестов: группы сопоставимости/неполный эталон/покрытие/неоднозначность, буферизация TTFT vs latency, разделение throughput и отсутствие двойного учёта reasoning, stale-раздел `engine.analyze`, missing-vs-zero и `total_chunks_count`, безопасное чтение/вложенность/overflow/casefold-коллизии, валидация согласованности SSE, лицензия и SHA перенесённых данных.

### Известные отклонения от upstream (намеренные)

- Ранжирование ограничено сопоставимой группой проб (в upstream кандидаты сравниваются по индивидуальным пересечениям).
- Условие буферизации проверяет `ttft_ms`, а не `latency_ms`.
- Throughput не складывает `output_tokens` и `thoughts_tokens`.
- Для одного чанка межчанковые метрики — `null`, а не `0`/`1.0`.
- Строгая валидация чисел/схем и безопасное чтение JSON.

## Stage 4.4A.2 · финальное исправление диагностической корректности

### Подтверждённые дефекты и исправления

1. **Доказательность токенизатора.** В Stage 4.4A.1 `evidence_sufficient=true` выставлялся при полном покрытии и неоднозначном ранжировании, единственный кандидат считался достаточным, а при равных по размеру несопоставимых группах выбирался первый по сортировке. Исправлено: `evidence_sufficient` всегда `false`, `calibrated=false`; добавлены раздельные поля `ranking_possible`, `coverage`, `absolute_fit` (метрики best без калиброванного вердикта), `ambiguity_status`/`ambiguous` (`null` для одного кандидата), `evidence_gaps`. Несколько групп одинакового максимального размера не дают первичной группы: `match_tokenizer_vector` возвращает `[]`, `analyze_tokenizer` — `insufficient` без `best`/`ranking` (`primary_group_selected=false`, `ambiguous=null`, `ambiguity_status="not_comparable_groups"`). `expected_tokenizer_status="matched"` заменён на `present_in_comparable_group` (также `present_in_profile_not_in_comparable_group`, `present_in_profile_not_ranked`, `not_in_profile`); отдельно выводятся `expected_rank` и `expected_metrics`/`expected`. `AMBIGUITY_REL_ERR_MARGIN=0.01` помечен как диагностический некалиброванный маркер неоднозначности, не доказательство подлинности.
2. **Происхождение профиля.** `load_profile` больше не присваивает произвольному raw JSON `UPSTREAM_COMMIT`. `origin` разделён на `declared` (заявленные source/commit/license/calibrated_at, для raw JSON — `null`) и `verified` (`source_sha256` исходного файла, `checksum_scope="imported_file_content_only"`, все флаги `upstream_commit_verified`/`origin_verified`/`license_verified=false`, пояснение `VERIFICATION_NOTE`). Попытка загрузить профиль с `true` в этих флагах или иным `checksum_scope` отклоняется. Старые профили с плоской схемой `origin` загружаются: поля переносятся в `declared`, проверенные флаги остаются `false`. `digest` по-прежнему считает только `tokenizers`/`model_tokenizers`.
3. **Потоковые метрики.** Медиана интервалов — стандартная (`gaps_sorted`: средний элемент или среднее двух средних), для интервалов 5/10/15/20 мс даёт 12.5 мс. p95 — nearest-rank `sorted_gaps[ceil(0.95 * n) - 1]` с явным полем `p95_method`; `median_method` также выводится. Убраны искусственное `max(1.0, span)` и `STREAM_RATE_FLOOR_MS`: скорость считается по реальной длительности интервала; при нулевой/недостоверной длительности `tokens_per_sec=null`; при нулевой медиане `burstiness=null`. Для одного чанка межчанкового интервала нет (`tokens_per_sec=null`, `stream_span_source=null`), скорость по общей задержке вынесена в отдельную end-to-end метрику `end_to_end_visible_tokens_per_sec` (`throughput.visible_text_end_to_end.is_generation_rate=false`). Реальный интервал (`throughput.*.interval`) и приблизительная оценка токенов (`estimated_visible_text_chars_div_4`) разделены; для reporting API-токенов — `reported_api_tokens_per_sec` по `total_request_latency`. `buffered_suspected` равен `null` при недостаточных данных (truncated, нет видимого текста, нет TTFT при длинном тексте с >3 чанками), `false` — только когда эвристику можно оценить (например, текст короче порога или TTFT/интервал измерены). `reported_output_exceeds_visible_estimate` равен `null` без `output_tokens` или при отсутствии видимого текста; добавлены `reported_output_vs_visible_estimate_ratio` и пояснение, что превышение грубой оценки (символы/4, множитель 1.8) не доказывает скрытый reasoning.
4. **Валидация.** `_finite` обрабатывает `OverflowError` при преобразовании огромных целых; `analyze_document` перехватывает `ValueError`/`TypeError`/`OverflowError` повреждённых архивных `stream_telemetry`. `MAX_TOKEN_DELTA` одинаково проверяется в `validate_measured_vector` (граница `high`) и `build_tokenizer_vector` (явная проверка дельты). Версии схем проверяются через `_version_matches` (`type(value) is int`), поэтому `true`/`1.0` отклоняются в raw-профиле (`schema_version`), нормализованном профиле (`version`), потоковой телеметрии и измерениях. Для `truncated=true` сохранённые метки не выдаются за полное число чанков: `chunk_count`, `text_chunks_count`, `total_chunks_count` равны `null`, а `chunks_saved_count` отражает число сохранённых меток. Фиктивные reasoning-метрики не добавлялись: `wire.py` собирает только видимые текстовые чанки.
5. **Регрессионные тесты.** `test_guard_check_offline.py` расширен до 38 тестов (было 29): один эталон при 16 пробах, два сильно несовпадающих эталона, ожидаемый токенизатор есть но проигрывает, несопоставимые группы одинакового размера, неподтверждённое происхождение raw-профиля и совместимость legacy-origin, интервалы 5/10/15/20 мс -> медиана 12.5, одинаковые метки времени, один чанк, отсутствующий TTFT (`buffered_suspected=null`), отсутствующий `output_tokens`, truncated telemetry, огромные числа в архивном отчёте, превышение `MAX_TOKEN_DELTA` и строгая типизация версий (`bool`/`1.0`). Тесты, закреплявшие верхнюю медиану и искусственную скорость/floor, удалены/переписаны под корректную семантику.

### Актуальные отклонения от upstream (намеренные)

- Ранжирование ограничено сопоставимой группой проб; равные несопоставимые группы не сводятся к произвольному победителю.
- `evidence_sufficient` не подтверждается без калибровки; similarity — эвристика, не вероятность.
- `origin` разделён на заявленный и проверенный; SHA-256 подтверждает только содержимое файла.
- Условие буферизации проверяет `ttft_ms`, а не `latency_ms`.
- Стандартная медиана и p95 nearest-rank; нет `max(1.0, span)` и floor знаменателя; для одного чанка нет speed по latency; при нулевой медиане нет burstiness.
- Throughput не складывает `output_tokens` и `thoughts_tokens`; `buffered_suspected` и `reported_output_exceeds_visible_estimate` могут быть `null`.
- Строгая валидация чисел/схем, безопасное чтение JSON, обработка overflow.

## Происхождение и лицензия

- Upstream-репозиторий: <https://github.com/guardrelay/guard-check>
- Аудит выполнен по локальной копии upstream в `C:\Guard-Check-Upstream`.
- Проверенный коммит upstream: `b149c5626882e2cb5f8ba157651c10d4d6f5e15f`.
- Лицензия upstream: MIT, `Copyright (c) 2026 Guard Check Contributors`.
- Полный текст лицензии сохранён в репозитории: [`LICENSE.guard-check`](LICENSE.guard-check).
- Метаданные происхождения записываются в каждый результат: `attribution()` в `guard_check_offline.py` и поле `attribution` в JSON-анализе.
- В `guard_check_offline.py` заголовок модуля и комментарии у перенесённых функций указывают upstream-файлы и лицензию.

### Изученные файлы upstream

Аудированы `guard_check/engine/layer2_tokenizer.py`, `guard_check/engine/layer5_streaming.py`, `cli.py`, `runner.py`, `catalog.py`, `schemas.py`, `models/baselines.json`, `server.py`, `storage/db.py`, `protocols/client.py`, `LICENSE` и тесты. В изученных файлах не выявлено скрытых исходящих запросов: телеметрия Guard Check ограничена локальным SQLite и административной статистикой. Происхождение данных `baselines.json` отдельным лицензионным файлом не подтверждено.

## Что перенесено

Выборочно перенесены только детерминированные офлайн-вычисления без сети и внешних зависимостей (stdlib-only модуль `guard_check_offline.py`):

| Upstream-источник | Локальная реализация | Примечание |
| --- | --- | --- |
| `guard_check/engine/layer2_tokenizer.py`: 16 текстов дифференциальных проб | `TOKENIZER_PROBES` | Тексты перенесены дословно |
| `layer2_tokenizer.py`: генератор нейтральной базы | `make_neutral_base` | Детерминированная офлайн-генерация |
| `layer2_tokenizer.py`: `match_tokenizer_vector` | `match_tokenizer_vector` | Формула similarity `1 - min(1, rel * 2.2)`, отбрасывание одного всплеска при достаточном числе проб |
| `layer2_tokenizer.py`: оценка входных токенов | `extract_input_tokens` | Сумма `input_tokens`/`prompt_tokens` и cache-полей, строгие целые |
| `layer2_tokenizer.py`: паритет usage | `usage_parity` | Пороги `diff_ratio <= 0.15` или `abs_diff <= 12` оставлены как помеченная диагностическая эвристика |
| `guard_check/engine/layer5_streaming.py`: метрики SSE | `validate_stream_record`, `analyze_stream` | Стандартная медиана, p95 nearest-rank, burstiness, скорость по реальному интервалу, отдельная end-to-end оценка, эвристика буферизованной выдачи |

Пороговые правила и эвристики помечены `diagnostic_only=true`; единый `overall_score`/`suspected_substitution` не формируется, каналы доказательств (идентификация, функциональность, качество ответов, скорость, маршрутизация, токенизатор, буферизация потока, паритет usage) не смешиваются в одну оценку.

## Что не перенесено

- сетевой клиент и SSRF-политика, сервер и админ-интерфейс;
- SQLite-хранилище и телеметрия;
- криптографическая подпись и её проверка (в Stage 4.4B добавлен только офлайн-анализ записанных наблюдений; живые replay/tamper и внешний верификатор не перенесены);
- capability/vision/инструменты/строгий JSON/длинный контекст и другие живые проверки (в Stage 4.4B добавлены только opt-in пробы и офлайн-валидаторы без новых зависимостей);
- `scorer.py` и единый вердикт с порогами;
- модельные профили Dubias/Relaycheck Guard Check (в том числе `models.*.dubias` из `baselines.json`).

Причины: требуются живые запросы к провайдерам (бюджет $0, сеть запрещена), не проверены офлайн, относятся к другому слою доказательств или содержат неподтверждённые данным происхождение и лицензию.

## Профили эталонов

- Эталонные профили не встроены в репозиторий; фактический `baselines.json` Guard Check не импортировался из-за неподтверждённой лицензии данных.
- `import-profile` принимает исходный `baselines.json` Guard Check или нормализованный `stinger.guard-check-profile`, проверяет ограничение размера, типы, диапазоны и имена, запрещает дубликаты/NaN/Infinity/чрезмерную вложенность/overflow и коллизии casefold, игнорирует `models.*.dubias`, считает контрольную сумму `digest`.
- Запись выполняется только в новый файл; существующий файл не перезаписывается.
- В `origin` раздельно фиксируются заявленные сведения (`declared`: source, путь, коммит, дата калибровки, лицензия — для raw JSON `null`) и проверенные (`verified`: SHA-256 исходного файла с областью `imported_file_content_only`, флаги принадлежности upstream-коммиту/происхождения/лицензии данных равны `false`, пояснение `VERIFICATION_NOTE`). SHA-256 подтверждает только содержимое импортированного файла; принадлежность конкретному upstream-коммиту, происхождение и лицензия данных автоматически не проверяются и не заявляются как проверенные. Юридическая чистота данных не заявляется.

## Интеграция в Stinger

- `wire.py`: для SSE-ответов опционально добавляется `stream_timing` (метки времени текстовых чанков от первого текста, `text_chars`, `truncated`, лимит `MAX_STREAM_TIMESTAMPS=4096`). Существующий результат SSE не изменён по составу обязательных полей.
- `probes.py`: в строку наблюдения добавляется опциональная `stream_telemetry` только при наличии `stream_timing`.
- `engine.py`: `analyze(..., guard_profile=None, guard_measurements=None)` добавляет опциональный раздел `guard_check_offline` при переданных профиле/измерениях или наличии потоковой телеметрии в отчёте. Старые отчёты без телеметрии раздел не получают.
- `stinger.py`: флаги `--guard-profile` и `--guard-measurements`; они несовместимы с `--bill` и `--register`. Сеть, scheduler, budget guard и локальные LLM endpoints не изменены.
- `report.py`, `compare.py`, CLI-контракты и алгоритмы Native/Hybrid/Hellinger не изменены; JSON-отчёты `version=1` остаются совместимыми (новые поля опциональные).

## Матрица возможностей

| Возможность Guard Check | Статус в Stage 4.4A | Комментарий |
| --- | --- | --- |
| 16 проб токенизатора и нейтральная база | Реализовано офлайн | Детерминированно, без сети |
| Сопоставление вектора токенизатора | Реализовано офлайн | Диагностический сигнал, не доказывает модель |
| Извлечение и паритет usage | Реализовано офлайн | Диагностическая эвристика |
| Метрики SSE и эвристика буферизации | Реализовано офлайн | Буферизация не доказывает подмену |
| Импорт совместимых профилей | Реализовано офлайн | Строгая валидация, без Dubias |
| Сбор потоковой телеметрии в Stinger | Реализовано офлайн | Опциональное поле, лимит чанков |
| Живые capability/vision/tool/JSON/context тесты | Не реализовано (Stage 4.4B) | Требует живых запросов и бюджета |
| Криптоподпись | Не реализовано | Требует отдельного аудита |
| Кеш/маршрутизация/логи | Не реализовано | Не проверялось офлайн |
| Единый scorer/вердикт с порогами | Намеренно не перенесено | Смешивание каналов доказательств запрещено |
| Dubias/Relaycheck профили Guard Check | Намеренно не перенесено | Неподтверждённое происхождение/лицензия данных |

## Проверка

- `py -m py_compile guard_check_offline.py test_guard_check_offline.py wire.py probes.py engine.py stinger.py` — успешно (код 0).
- `py -m unittest -v test_guard_check_offline` — 38 тестов OK (0.179 s).
- `py -m unittest` — 140 тестов OK (47.726 s): 102 прежних + 38 тестов модуля.
- `git diff --check` — без ошибок.

## Примеры ручного запуска (офлайн, без сети)

```powershell
py guard_check_offline.py import-profile baselines.json --output reports/guard/profile.json
py guard_check_offline.py analyze measurements.json --profile reports/guard/profile.json --model model-name
py stinger.py report.json --mode offline --guard-profile reports/guard/profile.json
```

## Ограничения Stage 4.4A

- Перенесённые механизмы — диагностические сигналы; они не доказывают подлинность, подмену модели или качество ответов.
- Совпадение токенизатора не доказывает модель; буферизация не доказывает подмену; паритет usage не выявляет скрытые списания.
- Формулы и пороги унаследованы из Guard Check как эвристики и не калибровались на данных Stinger; пороги соответствия токенизатора не калиброваны, поэтому `evidence_sufficient` остаётся `false`, один кандидат/полное покрытие/большой разрыв не доказывают идентичность.
- Скорость потока по видимому тексту приблизительна; медиана/p95/burstiness диагностические, при недостатке данных соответствующие поля равны `null`; превышение оценки видимых токенов не доказывает скрытый reasoning.
- Живые проверки (криптоподпись, кеш, vision, инструменты, строгий JSON, длинный контекст, эталонная калибровка, логи) остаются на Stage 4.4B и требуют отдельного согласования бюджета и сети.
- Лицензия самих эталонных данных `baselines.json` не подтверждена; пользователь импортирует совместимые профили на свой риск и ответственность.
- Коммит и push в Stage 4.4A не выполнялись.