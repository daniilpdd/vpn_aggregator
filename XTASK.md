# Справочник cargo xtask

`cargo xtask [-h/--help] <COMMAND>`

Запускайте команды в PowerShell из корня VPN Aggregator. Псевдоним `xtask` задан в [конфигурации Cargo](.cargo/config.toml). Для разработки под Windows x64 нужны Rust stable с целью `x86_64-pc-windows-msvc`, MSVC и Windows SDK.

В строках синтаксиса квадратные скобки обозначают необязательную часть, угловые — место для значения, фигурные — допустимые варианты. Через `/` перечислены равнозначные имена параметра. Для запуска копируйте примеры из блоков PowerShell.

| Задача | Команда |
| --- | --- |
| Проверить окружение | [doctor](#doctor) |
| Проверить изменения перед слиянием | [check](#check) |
| Запустить дополнительные тесты | [test](#test) |
| Подготовить, проверить или обновить зависимости Windows | [deps](#deps) |
| Собрать переносную версию | [package](#package) |
| Собрать установщик | [installer](#installer) |
| Посмотреть или повысить версию | [version](#version) |
| Подготовить, проверить или опубликовать выпуск | [release](#release) |
| Удалить результаты сборки | [clean](#clean) |
| Открыть встроенную справку | [help](#help) |

## doctor

`cargo xtask doctor [--iscc <ISCC>]`

Команда показывает версии и пути инструментов. Проверяет Rust, Cargo, rustfmt, Clippy, целевую платформу x64, MSVC, Windows SDK, SignTool, Inno Setup 7, OpenSpec и Git. Отсутствие GitHub CLI даёт предупреждение. Он нужен только для записи в GitHub.

```powershell
cargo xtask doctor
cargo xtask doctor --iscc 'C:\Инструменты\Inno Setup 7\ISCC.exe'
```

По умолчанию компилятор Inno Setup ищется в `target\innosetup\ISCC.exe`. Параметр `--iscc <путь>` также доступен у `installer`, `release preflight` и `release prepare`.

## check

`cargo xtask check`

Перед слиянием выполните одну команду. Для неё нужны OpenSpec CLI в `PATH`, rustfmt и Clippy.

```powershell
cargo xtask check
```

Сначала команда сверяет этот справочник с публичными командами и параметрами `clap`. При расхождении она выводит лишние и недостающие записи и завершается с ошибкой. Для исправления обновите строки синтаксиса и пояснения рядом с ними.

Строку синтаксиса оформляйте в обратных кавычках на отдельной строке или в первой ячейке таблицы. Для каждой команды нужна одна запись с полным путём и параметрами. Примеры в блоках кода и обычный текст в сверку не входят.

После сверки выполняются следующие шаги до первой ошибки. Каждый из них можно повторить отдельно.

```powershell
openspec validate --all --strict
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release --package vpn_aggregator
```

Упаковка и [дополнительные тесты](#test) запускаются отдельно.

## test

`cargo xtask test <COMMAND>`

| Команда | Что проверяет |
| --- | --- |
| `cargo xtask test native` | Готовит проверенные зависимости в `target/release` и `target/release/deps`. Проверяет комплект и импорт вымышленного профиля (`check_binary`), затем отмену подключения в обоих режимах (`cancel_profile_review`). |
| `cargo xtask test desktop` | Проверяет один экземпляр, возврат окна, переключение профилей, выход из трея и окна, восстановление свёрнутого окна без значка. Использует временные каталоги и вымышленные профили. |
| `cargo xtask test performance` | Измеряет время обработки миллиона IP-адресов в режиме Release. |
| `cargo xtask test deps` | Загружает зависимости в пустой временный кеш, проверяет SHA-256 и подписи через SignTool, сверяет ZIP с исходниками драйвера. |
| `cargo xtask test network` | Читает локальный шлюз, запрашивает RIPEstat, Re:filter и метаданные GitHub. Для прямого BGP нужен TCP-порт 179. Ошибка прямого подключения считается сбоем даже при успешной загрузке по HTTPS. |
| `cargo xtask test all` | Последовательно запускает пять групп в порядке таблицы. Останавливается при первой ошибке. |

Для `native` и `deps` нужен SignTool. Группа `native` загружает недостающие зависимости. Для `desktop` нужен рабочий стол Windows, для `deps` и `network` — доступ в интернет.

Эти группы не создают VPN-адаптер, не устанавливают драйверы и не меняют сетевые настройки. Ручные проверки с разными правами и реальным VPN описаны в разделе «Сборка из исходников и проверки» в [README.md](README.md).

Для проверки комплекта и окна после изменений в интерфейсе можно выбрать две группы.

```powershell
cargo xtask test native
cargo xtask test desktop
```

## deps

`cargo xtask deps [COMMAND]`

`cargo xtask deps` загружает недостающие файлы WireGuardNT и ProtonVPN Callout в `target/native`. Команда проверяет SHA-256, в том числе у кешированных файлов, сверяет INF и SYS с подписанным каталогом через SignTool и готовит комплект в `target/native/bundle`.

```powershell
cargo xtask deps
cargo xtask deps verify
```

### Проверка локального комплекта

`cargo xtask deps verify`

Команда проверяет уже загруженные файлы в `target/native` и комплект в `target/native/bundle`. Она сверяет SHA-256, лицензии, состав ZIP с исходниками драйвера, подписи DLL, SYS и CAT, а также соответствие INF и SYS каталогу. Отсутствующий или изменённый файл приводит к ошибке. Проверка не скачивает и не заменяет зависимости.

### Обновление зависимостей

`cargo xtask deps update [--wireguard <WIREGUARD>] [--wireguard-sha256 <WIREGUARD_SHA256>] [--proton/--proton-commit <PROTON>] [--dry-run] [--apply]`

`cargo xtask deps update` заново загружает файлы по HTTPS во временный каталог, проверяет их и показывает изменения. Без параметров команда сверяет закреплённые версии. Для перехода на другую версию укажите один или оба компонента.

| Компонент | Что задать в PowerShell перед запуском |
| --- | --- |
| WireGuardNT | `$version` в формате `X.Y` или `X.Y.Z` и `$zipSha256` из доверенного источника для этого архива. Оба параметра обязательны при смене версии. |
| ProtonVPN Callout | `$commit` с полным 40-значным идентификатором коммита ProtonVPN/win-app. Параметр `--proton-commit` равнозначен `--proton`. |

```powershell
cargo xtask deps update --wireguard $version --wireguard-sha256 $zipSha256 --dry-run
cargo xtask deps update --proton $commit --dry-run
```

Перед обновлением ProtonVPN сверьте список файлов в `src/ProtonVPN.CalloutDriver` выбранного коммита с [перечнем исходников](installer/driver-source.sha256). Команда пересчитывает суммы перечисленных исходников. Изменения состава файлов требуют отдельной правки списка.

Предпросмотр включён по умолчанию. Чтобы записать изменения, замените `--dry-run` на `--apply`. Проверьте `git diff` для `xtask/src/native.rs`, `src/engine/pins.rs` и `installer/driver-source.sha256`. Для подготовки нового комплекта выполните по порядку `cargo xtask clean --native`, `cargo xtask deps`, `cargo xtask deps verify` и `cargo xtask test native`.

## package

`cargo xtask package [--output-dir <OUTPUT_DIR>]`

`cargo xtask package` создаёт переносную сборку в `dist`. В неё входят приложение, WireGuardNT, драйвер ProtonVPN Callout, лицензии, README и `ProtonVPN.CalloutDriver-source.zip`. Для другого каталога укажите `--output-dir путь`.

```powershell
cargo xtask package
cargo xtask package --output-dir target\portable
```

Команды `package` и `installer` сами готовят зависимости. Для обеих нужен компонент Windows SDK Signing Tools.

## installer

`cargo xtask installer [--smoke-test] [--output-dir <OUTPUT_DIR>] [--iscc <ISCC>]`

`cargo xtask installer` собирает переносную версию, проверяет подписи DLL, SYS и CAT, затем запускает [Inno Setup 7](https://jrsoftware.org/inno-setup/downloads). По умолчанию в `dist` появятся каталог `VPN-Aggregator-X.Y.Z-x64`, установщик `VPN-Aggregator-X.Y.Z-x64-Setup.exe` и файл контрольной суммы `VPN-Aggregator-X.Y.Z-x64-Setup.exe.sha256`.

Флаг `--smoke-test` добавляет тестовую установку в отдельный каталог внутри `target` до сборки итогового установщика. Проверяются состав, контрольные суммы и удаление файлов без регистрации в Windows, запуска приложения и установки драйвера.

Для пробной сборки задайте отдельный каталог через `--output-dir`. Вторая команда показывает, как указать путь к компилятору и оставить стандартный каталог `dist` для последующей подписи через `release sign`.

```powershell
cargo xtask installer --smoke-test --output-dir target\setup-check
cargo xtask installer --iscc 'C:\Инструменты\Inno Setup 7\ISCC.exe' --smoke-test
```

## version

`cargo xtask version [--dry-run] [COMMAND]`

Без подкоманды `cargo xtask version` показывает текущую версию приложения и предыдущий выпуск.

| Команда | Действие |
| --- | --- |
| `cargo xtask version bump <PART> {major, minor, patch} [--dry-run]` | Повышает выбранную часть версии и обнуляет младшие части. Для `0.6.0` вариант `patch` даст `0.6.1`, `minor` — `0.7.0`, `major` — `1.0.0`. |
| `cargo xtask version set <VERSION> [--dry-run]` | Задаёт более высокую версию `X.Y.Z` без ведущих нулей. |

Сначала посмотрите план. Для записи выберите **одну** команду и уберите `--dry-run`.

```powershell
cargo xtask version
cargo xtask version bump patch --dry-run
cargo xtask version bump minor --dry-run
cargo xtask version bump major --dry-run
cargo xtask version set 0.8.0 --dry-run
```

`bump` и `set` обновляют версию `vpn_aggregator` в `Cargo.toml` и `Cargo.lock`, записывают прежнюю версию в `PREVIOUS_RELEASE` в `src/updates.rs` и добавляют раздел в начало [CHANGELOG.md](CHANGELOG.md). Повышайте версию один раз от последнего стабильного выпуска. Заполните новый раздел перед подготовкой выпуска.

## release

`cargo xtask release <COMMAND>`

### Ключ издателя

| Команда | Действие |
| --- | --- |
| `cargo xtask release init` | Однократно создаёт ключ Ed25519 в `%LOCALAPPDATA%\VpnAggregatorRelease\signing.key`. Отказывается перезаписывать существующий файл. |
| `cargo xtask release fingerprint` | Выводит SHA-256 открытого ключа для сверки с `KEY_FINGERPRINT` в [manifest.rs](src/updates/manifest.rs). |

Для действующего проекта используйте существующий [ключ издателя](RELEASING.md#ключ-выпусков). Храните резервную копию отдельно от репозитория.

### Подготовка и проверка

| Команда | Действие |
| --- | --- |
| `cargo xtask release notes` | Выводит текст первого раздела CHANGELOG.md. Заголовок должен соответствовать текущей версии, описание должно быть заполнено. |
| `cargo xtask release preflight [--iscc <ISCC>]` | Запускает `doctor`, проверяет порядок версий, описание, отсутствие локального тега `vX.Y.Z` и отпечаток ключа. Предупреждает о незакоммиченных изменениях. |
| `cargo xtask release prepare [--iscc <ISCC>]` | Последовательно выполняет `check`, `installer --smoke-test`, `release sign` и `release verify`. Останавливается при первой ошибке. Готовые файлы остаются в `dist`. |
| `cargo xtask release sign` | Сверяет установщик с `.exe.sha256` и записывает подписанные метаданные в `dist/update.json`. Требует ключ издателя. |
| `cargo xtask release verify` | Через код клиента проверяет подпись метаданных, версию, размер и SHA-256 установщика в `dist`. |

После повышения версии и заполнения CHANGELOG.md выполните эти команды по очереди. Если `preflight` завершился с ошибкой, устраните её до запуска `prepare`.

```powershell
cargo xtask release notes
cargo xtask release preflight
cargo xtask release prepare
```

### Публикация на GitHub

| Команда | Действие |
| --- | --- |
| `cargo xtask release status` | Сравнивает локальную версию с тегом Latest через публичный API GitHub. Установщик не скачивает. |
| `cargo xtask release draft [--dry-run]` | Проверяет локальный выпуск, создаёт черновик для существующего тега и загружает установщик, `update.json` и при наличии `.exe.sha256`. Берёт описание из CHANGELOG.md. |
| `cargo xtask release publish [--dry-run]` | Сверяет локальный выпуск и вложения единственного черновика по именам, состоянию загрузки, размерам и SHA-256. Проверяет наличие тега и публикует выпуск как Latest, если он новее текущего Latest. |
| `cargo xtask release verify-published` | Скачивает метаданные Latest и установщик соответствующего тега. Через код клиента проверяет подпись, совпадение версии с локальной, размер и SHA-256. |

Обе проверки `verify` и `verify-published` обходятся без закрытого ключа и не запускают установщик.

Для предварительного просмотра достаточно готового локального выпуска. Оба примера пропускают обращения к GitHub, включая проверку удалённого тега и черновика.

```powershell
cargo xtask release draft --dry-run
cargo xtask release publish --dry-run
```

**Без `--dry-run` команды `draft` и `publish` изменяют GitHub.** Нужен авторизованный GitHub CLI с доступом к `daniilpdd/vpn_aggregator`. Добавьте `gh.exe` в `PATH` или задайте `$env:XTASK_GH = 'C:\путь\к\gh.exe'`.

1. Подготовьте релизный коммит и отправьте тег `vX.Y.Z` по [инструкции для издателя](RELEASING.md). Команды xtask не создают теги и не отправляют ветки.
2. Выполните `cargo xtask release draft` и проверьте описание и вложения на GitHub.
3. Когда черновик готов, выполните `cargo xtask release publish`.
4. После появления новой версии в Latest запустите `cargo xtask release verify-published` из исходников этой версии.

## clean

`cargo xtask clean [--dry-run] [--native/--cache] [--dist] [--all]`

Сначала посмотрите план командой `cargo xtask clean --dry-run`. Команда `cargo xtask clean` без флага предпросмотра удаляет файлы комплекта из `target/native/bundle`, копии нативных компонентов в `target/release` и `target/release/deps`, а также оставшиеся тестовые установщики `target/setup-test-*/test.exe`.

| Дополнительный флаг | Что ещё удаляется |
| --- | --- |
| `--native` или `--cache` | Загрузки WireGuardNT и ProtonVPN из кеша xtask |
| `--dist` | Переносная сборка в корне `dist`, комплект текущей версии, её установщик, SHA-256 и соответствующий `update.json` |
| `--all` | Обе области вместе |

Флаг `--dry-run` работает со всеми вариантами. Перед `--dist` и `--all` сохраните нужные файлы текущего выпуска. Другие версии, сторонние инструменты и неизвестные файлы сохраняются. Очистка не переходит по ссылкам и не удаляет каталоги целиком.

```powershell
cargo xtask clean --dry-run
cargo xtask clean --native --dry-run
cargo xtask clean --dist --dry-run
cargo xtask clean --all --dry-run
```

## help

`cargo xtask help`

Команда показывает список команд. Для справки по конкретной команде укажите её после `help` или добавьте в конец `--help` либо `-h`.

```powershell
cargo xtask --help
cargo xtask help release
cargo xtask deps update --help
cargo xtask version bump -h
```
