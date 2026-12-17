# dot-harness

[English](README.md) · **Русский** · [Протокол](docs/protocol.md) · [Навык агента](skills/dot-harness/SKILL.md) · [План развития](ROADMAP.md) · [Безопасность](SECURITY.md)

[![CI](https://github.com/Vladimir-Human/dot-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/Vladimir-Human/dot-harness/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Vladimir-Human/dot-harness)](https://github.com/Vladimir-Human/dot-harness/releases) [![Node 24.15.0+, без зависимостей](https://img.shields.io/badge/Node-%3E%3D24.15.0%20%C2%B7%200%20deps-417e38)](package.json) [![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Ревьюер ссылается на строку, которой нет в файле. Код успел измениться или этой строки вообще не было?

Для проверок с привязкой к манифесту (`audit-findings-v2`) `dot-harness` сверяет пути, диапазоны строк и хэши SHA-256 с тем снимком, который вы упаковали, а флаг `--root` отдельно проверяет расхождение с текущим рабочим деревом.

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-replay-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-replay-light.svg">
  <img src="docs/assets/hero-replay-light.svg" width="680" alt="Сценарий работы dot-harness: проверка секретов и скрытых строк проходит чисто с нулём совпадений, dot-stage фиксирует снимок git-tree HEAD и manifestSha256, dot-watch проверяет nlink==1 и 3-секундную стабильность SHA-256, dot-triage --strict сверяет END_OF_REPORT и якоря файл:строка с хэшами, конвейер завершается BATCH_VALID с кодом 0.">
</picture></p>

*Независимый офлайн-CLI; не связан с OpenAI или Graphviz. Изначально проект создавался для ручной передачи файлов в изолированные веб- и облачные ассистенты, но подходит для любого человека-ревьюера, локальной модели или облачного помощника — без cookie, `auth.json` и недокументированных API (полное уведомление о товарных знаках приведено в конце).*

Утилиты работают на Node.js >= 24.15.0 — эта версия даёт встроенный `node:sqlite` без экспериментальных флагов, с нулём внешних npm-зависимостей и без нативной сборки `node-gyp`. CLI работает в трёх режимах ввода: указанные файлы через `--files`, неизменяемые блобы дерева Git через `--git-tree` без чтения рабочего каталога и режим `--diff`. Последний включает сами изменённые и неотслеживаемые файлы плюс отдельный патч, поэтому проверяйте итоговый список перед отправкой, а для узкого отбора берите `--files`. До записи на диск утилита отсеивает типовые секреты и запрещённые имена. По желанию конвейер ведёт учёт ручных передач в локальной очереди SQLite WAL и отслеживает отдельную папку отчётов. Ссылки на код утилита сверяет с манифестом; при передаче `--root` она также проверяет, изменились ли файлы на диске.

## Быстрый старт офлайн

Нужен **Node.js >= 24.15.0** на Linux, macOS или Windows. Учётные записи, ключи API, глобальная установка и доступ к реестру npm не требуются.

Начните с клонированного репозитория (`cd dot-harness`) или распакуйте проверенный по `SHA256SUMS.txt` архив [релиза v0.1.1](https://github.com/Vladimir-Human/dot-harness/releases/tag/v0.1.1) в пустую временную папку:

```sh
tar -xf ./vladimir-human-dot-harness-0.1.1.tgz
cd package
node bin/dot-harness.mjs --version
```

Запустите `node examples/catch.mjs --ask` — 15 секунд без аккаунта, сети и модели: три цитаты из ревью, один изменённый файл; выберите код возврата раньше, чем его выведет живой CLI (без `--ask` прогон идёт автоматически):

```sh
node examples/catch.mjs --ask
# Автоматический прогон без TTY:
node examples/catch.mjs
```

Рядом лежит встроенное 5-шаговое демо (`stage` -> `watch --once` -> чистый `triage` -> расхождение -> поддельный отчёт), которое запускается в отдельной временной папке и не трогает файлы пакета:

```sh
npm run demo
```

Чтобы пройти чистую сверку, выделение расхождений и отказ на поддельных цитатах вручную, убедитесь, что каталоги `./demo-roundtrip` и `./demo-pack` ещё не существуют (для повторного запуска возьмите новую пару имён), скопируйте `examples/offline-roundtrip/` и вызывайте локальный `node bin/dot-harness.mjs`.

POSIX (Linux / macOS):

```sh
cp -R examples/offline-roundtrip ./demo-roundtrip

node bin/dot-harness.mjs stage \
  --root ./demo-roundtrip \
  --files ./demo-roundtrip/src/a.js ./demo-roundtrip/src/b.js \
  --out ./demo-pack \
  --task "Audit error handling"

node bin/dot-harness.mjs triage \
  --report ./demo-roundtrip/canned-report.md \
  --manifest ./demo-pack/manifest.json \
  --root ./demo-roundtrip \
  --strict
echo "clean exit: $?"
```

Windows (PowerShell):

```powershell
Copy-Item -Recurse examples/offline-roundtrip .\demo-roundtrip

node bin/dot-harness.mjs stage `
  --root .\demo-roundtrip `
  --files .\demo-roundtrip\src\a.js .\demo-roundtrip\src\b.js `
  --out .\demo-pack `
  --task "Audit error handling"

node bin/dot-harness.mjs triage `
  --report .\demo-roundtrip\canned-report.md `
  --manifest .\demo-pack\manifest.json `
  --root .\demo-roundtrip `
  --strict
Write-Output "clean exit: $LASTEXITCODE"
```

Чистая сверка завершается с кодом `0`: все диапазоны `файл:строка` и хэши SHA-256 совпали с `./demo-pack/manifest.json`, а поле `taskDisposition` равно `RESOLVED`.

Теперь допишите строку в `./demo-roundtrip/src/a.js` без повторной упаковки и проверьте код возврата сразу после каждого запуска `triage`.

POSIX (Linux / macOS):

```sh
node -e "require('node:fs').appendFileSync('demo-roundtrip/src/a.js','// edited\n')"

node bin/dot-harness.mjs triage \
  --report ./demo-roundtrip/canned-report.md \
  --manifest ./demo-pack/manifest.json \
  --root ./demo-roundtrip \
  --strict --separate-drift
echo "drift exit: $?"
# Ожидается 3 (DRIFT_ONLY): якоря снимка сошлись, изменились только байты на диске.

node bin/dot-harness.mjs triage \
  --report ./demo-roundtrip/canned-tampered.md \
  --manifest ./demo-pack/manifest.json \
  --root ./demo-roundtrip \
  --strict
echo "tampered exit: $?"
# Ожидается 2: выход за пределы строк и неверный SHA-256 отклонены жёстко.
```

Windows (PowerShell):

```powershell
node -e "require('node:fs').appendFileSync('demo-roundtrip/src/a.js','// edited\n')"

node bin/dot-harness.mjs triage `
  --report .\demo-roundtrip\canned-report.md `
  --manifest .\demo-pack\manifest.json `
  --root .\demo-roundtrip `
  --strict --separate-drift
Write-Output "drift exit: $LASTEXITCODE"

node bin/dot-harness.mjs triage `
  --report .\demo-roundtrip\canned-tampered.md `
  --manifest .\demo-pack\manifest.json `
  --root .\demo-roundtrip `
  --strict
Write-Output "tampered exit: $LASTEXITCODE"
```

После проверки удалите только созданные в этом прогоне `./demo-roundtrip` и `./demo-pack`.

### Опциональная глобальная установка

Чтобы команды `dot-harness`, `dot-stage`, `dot-queue`, `dot-watch` и `dot-triage` появились в `PATH`, есть два способа. Для проверки байтов готового пакета по `SHA256SUMS.txt` ставьте офлайн-архив `.tgz`. Для установки исходников по сети подойдёт тег GitHub или фиксированный 40-символьный SHA коммита (тег Git может перемещаться, а SHA коммита фиксирует ревизию исходников, но не заменяет проверку байтов собранного `.tgz`):

```sh
# Офлайн из папки, где лежит проверенный архив .tgz
# (внутри распакованной package/ укажите ../vladimir-human-dot-harness-0.1.1.tgz;
# в PowerShell замените перенос \ на обратный апостроф ` или уберите перенос):
npm install -g --offline --ignore-scripts --no-audit --no-fund \
  ./vladimir-human-dot-harness-0.1.1.tgz

# Быстрая установка исходников по тегу (для жёсткой фиксации укажите 40-символьный SHA):
npm install -g github:Vladimir-Human/dot-harness#v0.1.1

dot-harness --version
```

Глобальная установка добавляет команды в `PATH`, но не копирует `examples/offline-roundtrip/` в текущий каталог. После неё замените `node bin/dot-harness.mjs` на `dot-harness`, скопируйте `examples/offline-roundtrip/` из клона или архива в свежий каталог (например, `./demo-roundtrip`) и передайте его пути в `--root`, `--files` и `--report` для обоих эталонных отчётов.

## Архитектура и разделение на три каталога

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
  <img src="docs/assets/architecture-light.svg" width="860" alt="Три разделённых каталога dot-harness: исходный Git-репозиторий только на чтение передаёт блобы в dot-stage, доверенный каталог состояния хранит очередь SQLite WAL и каталоги staged, verified-copies и receipts отдельно от папки входящих отчётов, а dot-watch и dot-triage проверяют поступившие файлы.">
</picture></p>

`dot-harness` жёстко разделяет три каталога, чтобы недоверенные входящие файлы не пересекались с исходниками и служебным состоянием:

1. Исходный репозиторий открывается только на чтение через `--files`, `--diff <repo>` или неизменяемый `--git-tree <oid> --git-repo <dir>`.
2. Доверенный каталог состояния хранит `queue.sqlite` (SQLite WAL), `policy.json`, `staged/`, `verified-copies/` и `receipts/`. Можно задать явный путь вне репозитория и папки приёма через `--control-dir <dir>` либо оставить путь по умолчанию `<base>/<repo-slug>-<hash8>`: `%LOCALAPPDATA%\dot-harness` на Windows, `$XDG_STATE_HOME/dot-harness` или `~/Library/Application Support/dot-harness` на macOS, `$XDG_STATE_HOME/dot-harness` или `~/.local/state/dot-harness` на Linux.
3. Недоверенная папка входящих отчётов (`--local-out` в `stage`, `--report-dir` в `watch`) принимает файлы `.md` прямо в корне папки, без подпапок. `dot-watch` только читает этот каталог и не создаёт в нём ни временных, ни служебных файлов; после публикации `triage --report-dir` читает уже проверенные копии из доверенного `--verified-dir`.

Общий модуль `lib/paths.mjs` отклоняет симлинки, junction-точки, пути UNC и управляющие символы во всех трёх зонах. На macOS допускаются системные ссылки первого уровня `/var`, `/tmp` и `/etc`, но любые пользовательские симлинки глубже запрещены. Для `--control-dir` утилита `dot-queue` дополнительно блокирует папки OneDrive в Windows, где облачная синхронизация может повредить SQLite WAL, и защищённые скрытые каталоги `.git`, `.ssh`, `.codex`, `.claude`, `.agents` (каталоги синхронизации Dropbox, iCloud и Google Drive тоже лучше не использовать). В `dot-stage` для `--local-out` запрещены корень диска, домашний каталог, системные папки и те же скрытые каталоги.

## Основные команды и коды возврата

`dot-stage` и `dot-triage` работают полностью автономно: для разовых ручных проверок поднимать `dot-queue` и `dot-watch` не требуется. Очередь и наблюдатель остаются опциональной обвязкой для пакетных ревью из 1–4 частей, учёта повторных передач или приёма отчётов через локальную папку.

Единый диспетчер `dot-harness` (`./bin/dot-harness.mjs`) запускает подкоманды `stage`, `queue`, `watch`, `triage` и `install-skill`. У первых четырёх команд есть короткие имена (`dot-stage`, `dot-queue`, `dot-watch`, `dot-triage`), поэтому системный `dot` из Graphviz остаётся свободным.

| Команда | Короткое имя | Что делает |
|---|---|---|
| `dot-harness stage` | `dot-stage` | Упаковывает `--files`, `--diff <repo>` (изменённые и неотслеживаемые файлы плюс отдельный патч — проверьте итоговый список перед отправкой) или `--git-tree <oid>` в пронумерованные пакеты, `manifest.json` и `prompt-<mode>.md` (`--compact-prompt` укладывает промпт в `<= 4096` байт UTF-8) внутри пустого или нового `--out`. Если проверка находит секрет, команда по умолчанию возвращает `2`; флаг `--redact` скрывает совпадения в тексте, но не отменяет запрет на имена файлов. Опциональные `--deny-glob` и `--needle-file` защищают скрытые тестовые корпуса без вывода совпадений; при `--needle-file` создаётся привязанный к манифесту `witness-receipt.json`. |
| `dot-harness queue` | `dot-queue` | Опциональная локальная очередь SQLite WAL с монопольной записью (`init`, `enqueue`, `pop-burst`, `stage`, `permit`, `receipt`, `ack`, `status`, `pause`, `resume`, `cancel`, `gc --dry-run`). Проверяет привязанный к манифесту `witness-receipt.json` на защищённых задачах починки и фиксирует `SEND_INTENT` перед ручной передачей. |
| `dot-harness watch` | `dot-watch` | Опциональный наблюдатель папки отчётов только на чтение (`fs.watch` и резервный обход каждые 5 с). Открывает файлы с `O_NOFOLLOW` на POSIX, проверяет `nlink === 1` и `(dev, ino, size)` до и после чтения, выдерживает не меньше 3000 мс неизменности SHA-256 в режиме публикации и пишет эксклюзивные проверенные копии из памяти в `--verified-dir`. Если при итоговой проверке `dot-watch` обнаружит изменение после стабилизации, он отзовёт проверенные копии этой попытки и вернёт код `2`. |
| `dot-harness triage` | `dot-triage` | Проверяет рамку отчёта (`audit-findings-v2`, `design-md`, `heal-v2`), буквальный маркер `<!-- END_OF_REPORT -->` в конце, цитаты `файл:строка` и хэши SHA-256 по `manifest.json`. Разделяет `deliveryOk` и `taskDisposition` (`RESOLVED`, `UNSAT_OR_CONFLICT`, `NOT_EVALUATED`) и выделяет расхождение с живым рабочим деревом через `--separate-drift` при указанном `--root`. |

Число строк в `manifest.json` вычисляется через `normalizedText.split('\n').length`, поэтому файл с завершающим переводом строки включает пустую конечную координату EOF. Инструментам, которые строят аннотации поверх отчётов, нужно отфильтровывать такие EOF-координаты, не считая их строкой кода.

`dot-triage` намеренно требует точного совпадения номера строки и SHA-256 вместо нечёткой перепривязки через `tree-sitter`. Код `3` (`DRIFT_ONLY`) не даёт молча перенести старое замечание на изменённую логику, где ошибка могла сдвинуться или исчезнуть.

Только первый зафиксированный переход `SEALED -> SEND_INTENT` возвращает `sendAllowed: true` (код `0`). Повторный `permit` со старым `request-id` при неподтверждённой доставке всегда выходит с кодом `5` и `sendAllowed: false` (`AMBIGUOUS_REPLAY_RECONCILE_REQUIRED` в `SEND_INTENT` или `UNKNOWN_DELIVERY_NO_AUTO_RETRY` после `dot-queue receipt --event unknown_delivery`) и удерживает слот до явной сверки.

| Код | Значение | Что делать дальше |
|---|---|---|
| `0` | Запрошенная операция выполнена (без `--strict` отчёт с `UNSAT_OR_CONFLICT` тоже возвращает `0`). | Перед действиями отдельно проверьте статус публикации, покрытие цитат (`citationCheck`) и `taskDisposition` (`RESOLVED`, `UNSAT_OR_CONFLICT`, `NOT_EVALUATED`). |
| `1` | Ошибка аргументов, отсутствующий путь, сбой ввода-вывода или ошибка копирования по `--clip`. | Исправьте параметры или права. При сбое `--clip` упакованные файлы всё равно остаются на диске по выведенным путям. |
| `2` | Нарушены правила обработки данных или формат отчёта, найдены секреты, не совпали хэши, пришлось отозвать копии после обнаруженного изменения файла либо результат не прошёл `--strict` (включая `UNSAT_OR_CONFLICT` при `--strict`). | Отклоните вход или отчёт; посмотрите диагностику, не копируя чувствительные значения. |
| `3` | Только расхождение с изменившимся рабочим деревом (`DRIFT_ONLY`, нужен `--separate-drift` и `--root`). | Цитаты сошлись со снимком; сверьте их с правками в рабочем дереве или переупакуйте пакет. |
| `4` | Неполное поступление, отсутствующие части при `--once` или мягкий таймаут наблюдателя (`--timeout-sec`). | Дождитесь оставшихся файлов или проверьте неполный пакет; не подтверждайте его как завершённый. |
| `5` | `UNKNOWN_DELIVERY` или повторный `permit` в неподтверждённом `SEND_INTENT` (`sendAllowed: false`). | Проверьте исходную отправку и папку приёма; запишите квитанцию и не переотправляйте автоматически. |
| `6` | Ожидание очереди (`HOLD`) в `dot-queue pop-burst`: пауза, пустая очередь, неподтверждённые готовые пакеты, нет свободной ёмкости (`NO_CAPACITY`, `DOT_ROOM_BUSY` или `UNKNOWN_DELIVERY_OCCUPIED`), либо для пакета выбрано меньше частей, чем требует `requiredWidth` (`REQUIRED_WIDTH_UNMET`). | Посмотрите `dot-queue status`; при занятости ждите освобождения слота или снятия паузы, а при `REQUIRED_WIDTH_UNMET` скорректируйте состав или ширину пакета. |

## Навык для ИИ-агентов и интеграция

В репозитории и npm-архиве лежит переносной [навык Agent Skills](skills/dot-harness/SKILL.md) по пути `skills/dot-harness/SKILL.md`.

Офлайн-установщик в локальном CLI копирует физические файлы навыка без симлинков и кладёт маркер владения `.dot-harness-install.json`, чтобы `--uninstall` никогда не удалил чужую папку. Запускайте `dot-harness install-skill` с параметром `--scope project` из корня целевого проекта, а не внутри самого пакета `dot-harness` — установщик отказывается перезаписывать собственный каталог. Флаг `--host` принимает `claude`, `codex`, `cursor`, `agents` (по умолчанию) или `all`, а `--dest <dir>` ставит навык в любой каталог вне пакета:

```sh
# Из каталога целевого проекта (если dot-harness установлен глобально в PATH):
dot-harness install-skill --host all --scope project --dry-run
dot-harness install-skill --host all --scope project
dot-harness install-skill --dest ../custom-skills/dot-harness --dry-run

# Без глобальной установки (из корня клона или распакованной папки package/):
node bin/dot-harness.mjs install-skill --dest ../custom-skills/dot-harness --dry-run
```

Установка навыка по сети (требует доступа в интернет):

```sh
npx skills add Vladimir-Human/dot-harness
```

Отдельно от `install-skill --host` и npm-архива в корне GitHub-репозитория лежат нативные манифесты обнаружения для четырёх клиентов: `.claude-plugin/` для Claude Code, `.codex-plugin/` для Codex, `.cursor-plugin/` для Cursor и `gemini-extension.json` для Gemini CLI. Навык описывает локальный порядок работы для агента и не даёт ему дополнительных прав к файловой системе или сети.

## Когда не стоит использовать

`dot-harness` вводит жёсткий порядок для многофайловых ревью только на чтение, неизменяемых снимков и локальной сверки цитат. В более простых сценариях лучше взять другой инструмент:

- Агент с прямым доступом к рабочему дереву. Если модели разрешено читать файлы, запускать тесты и править код на месте, агентский CLI или агент в IDE сработает быстрее и проще.
- Один небольшой публичный файл. Его проще скопировать вручную.
- Нужна гарантия DLP перед передачей наружу. Сканер на регулярных выражениях ловит типовые секреты и явные строки из `--needle-file`, но не распознаёт произвольный закрытый текст и нестандартные пароли.
- Строгая изоляция внутри общего облачного аккаунта. Локальные скрипты не управляют историей сессий и хранением данных на стороне внешнего сервиса.
- Автоматическое применение патчей без участия человека. `triage` проверяет рамку отчёта и якоря снимка, но не судит, безопасно ли сливать предложенную правку.

| Альтернатива | Сильная сторона | Когда выбрать её вместо dot-harness |
|---|---|---|
| Агентские CLI и IDE-агенты (Claude Code, Codex, Cursor, Aider, MCP) | Прямой доступ к рабочему дереву и тестам через инструменты | Модели разрешено напрямую читать и править репозиторий, а не проверять отдельный снимок, из которого исключены закрытые тесты и эталонные ответы. |
| Repomix | Быстрая сборка репозитория в один текстовый файл | Нужен один общий дамп без фильтров секретов, наблюдателя файлов и проверки цитат. |
| Ручное копирование | Нулевой порог входа | Разовый вопрос по паре файлов без контроля расхождений снимка. |
| Официальные API провайдеров | Программная отправка и биллинг по токенам | Ревью уже автоматизировано через официальный SDK без ручной передачи файлов. |

## Модель угроз и ограничения

Копирование промпта в системный буфер обмена по флагу `--clip` выключено по умолчанию. После копирования `dot-harness` буфер не очищает, поэтому история буфера ОС, облачная синхронизация или другие приложения того же пользователя смогут сохранить или прочитать текст. Оставляйте `--clip` выключенным везде, где буфер обмена пересекает границу доверия.

Эвристический сканер `dot-stage` отсекает типовые шаблоны ключей и имена файлов с учётными данными, а `--deny-glob` и `--needle-file` защищают известные файлы и контрольные наборы. Тем не менее ни один сканер на регулярных выражениях не доказывает, что пакет полностью безопасен для передачи наружу. На чувствительных репозиториях сочетайте `dot-stage` со специализированными сканерами вроде `gitleaks` или `trufflehog` и просматривайте собранный пакет перед отправкой.

`dot-watch` выполняет ограниченную проверку наблюдаемых снимков во время слежения: `O_NOFOLLOW` на POSIX, максимально возможные проверки до и после открытия на Windows и `nlink === 1`, а в режиме публикации дополнительно выдерживает 3 секунды неизменности SHA-256. Чтобы получить проверенную копию, независимую от дальнейших правок в папке приёма, передайте `--verified-dir`, дождитесь успеха финальной проверки пакета и читайте файлы уже из `--verified-dir` (при отложенном чтении сверяйте сохранённый хэш). С `--once` проверка разовая: без ожидания стабильности и без публикации. С `--receipt-dir` без `--verified-dir` наблюдатель ждёт не менее 3 секунд стабильности SHA-256 и записывает JSON-квитанции, но не копирует отчёты. После выхода `dot-watch` последующие правки в папке приёма не меняют его прежний код возврата. Ни `dot-watch`, ни `dot-triage` не способны криптографически доказать, какая удалённая модель или учётная запись записала эти байты.

Контракты проверки различаются по замыслу (`design-md` сверяет оформление и имеющиеся якоря манифеста; `heal-v2` валидирует структуру, но не правильность патча; корректный пустой аудит `{"findings": []}` проходит `--strict`): `dot-harness` проверяет рамку и якоря, а не логику ревьюера или правоту замечания. Все команды выполняются от имени запускающего пользователя ОС. Другой процесс того же пользователя, root или администратор может изменить и доверенный каталог состояния, и папку приёма. Спецификация протокола, схем контрактов и конечного автомата лежит в [docs/protocol.md](docs/protocol.md), а порядок сообщения об уязвимостях — в [SECURITY.md](SECURITY.md).

## Платформы, упаковка и документация

В CI для PR и ветки `main` (`ci.yml`) на Linux, Windows и macOS под Node.js >= 24.15.0 прогоняются `node --test` по исходникам без установки зависимостей, офлайн-демо и проверка ссылок на код через `examples/catch.mjs`, офлайн-установка свежесобранного npm-архива и пробный запуск `install-skill --dry-run`. Релизная сборка по тегу (`release.yml`) дополнительно собирает, сверяет по контрольным суммам и тестирует на всех трёх ОС оба архива — npm-пакет `.tgz` и автономный ZIP-архив навыка — а затем публикует аттестации происхождения сборки.

В npm-архив через поле `"files"` в `package.json` входят ровно 14 позиций: `LICENSE`, `README.md`, `README.ru.md`, `CHANGELOG.md`, `ROADMAP.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `bin/`, `lib/`, `scripts/`, `skills/`, `examples/` и `docs/` (точный состав проверяется через `npm pack` в CI). Отдельный ZIP-архив навыка включает `SKILL.md`, `bin/`, `lib/`, `scripts/`, `LICENSE`, `docs/protocol.md` и облегчённый `package.json`. Нативные манифесты плагинов (`.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, `gemini-extension.json`) поставляются только в репозитории.

- [Протокол ревью и схемы контрактов](docs/protocol.md)
- [Переносной навык агента](skills/dot-harness/SKILL.md)
- [План развития](ROADMAP.md)
- [История изменений](CHANGELOG.md)
- [Руководство для контрибьюторов](CONTRIBUTING.md)
- [Политика безопасности](SECURITY.md)
- [Лицензия MIT](LICENSE)

## Как собирался проект

Черновую реализацию, тесты и документацию помогали готовить ИИ-модели. Границы доверия, правила отказа и состав релиза проектировал и проверял мейнтейнер. CI на PR и в `main` прогоняет тесты по исходникам, негативные проверки символических ссылок, подмены файлов и расхождений между снимком и рабочим деревом, офлайн-демо с тестом цитат и установку собранного npm-архива на Linux, Windows и macOS; релизы по тегам дополнительно проверяют оба архива и выпускают аттестации сборки.

## Юридическое уведомление

> *`dot-harness` — независимый неофициальный проект с открытым исходным кодом. Он не связан с OpenAI или Graphviz, не одобрен и не спонсируется ими. OpenAI, ChatGPT и Codex — товарные знаки OpenAI, L.L.C. Инструмент работает офлайн с локальными файлами и ручным копированием или загрузкой — он не читает cookie браузера и `auth.json`, не вызывает недокументированные приватные API и не обходит CAPTCHA.*
