# Proposal

## Why

Установщик собирается через xtask, а подготовка метаданных осталась в примере Cargo. Для проверки этого примера издателю приходится запускать отдельный тест.

## What Changes

- **BREAKING** Перенести команды init, fingerprint и sign в `cargo xtask release` и удалить старый пример.
- Включить тесты подготовки выпуска в `cargo xtask check`.

## Capabilities

### New Capabilities

Нет. Меняются инструменты выпуска.

### Modified Capabilities

Нет. Формат update.json и проверка обновлений клиентом сохраняются.

## Impact

Утилита сборки, общий код метаданных и инструкции издателя.
