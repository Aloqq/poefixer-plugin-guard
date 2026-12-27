# Proposal: Automated Security Checks + Per-Plugin Permissions for POEFixer

*[Русская версия](#русская-версия) | [English Version](#english-version)*

---

## Русская версия

### Проблема
Сейчас для сторонних плагинов показывается общее предупреждение (*«Be careful, the plugin has not undergone verification…»*), но пользователю непонятно:
- ходит ли плагин вообще в сеть или работает офлайн;
- отправляет ли он `POST`-запросы / вызывает ли системные API;
- изменилось ли поведение плагина после нового обновления;
- проверялся ли бинарник через VirusTotal.

### Решение (3 простых слоя, без ломки SDK v6)

1. **Автоматический чекер обновлений на стороне POEFixer (`scanner/scan_plugins.py` + `.github/workflows/check-plugins.yml`)**
   - Вы добавляете свой `VIRUSTOTAL_API_KEY` в GitHub Actions Secrets (ключ никогда не попадает в клиент `POEFixer.exe`).
   - Action по расписанию (или при обновлении каталога) проверяет свежие релизы сторонних плагинов:
     - **статический PE-анализ** (импорты WinHTTP/WinSock/`CreateProcess`/`ShellExecute`/`CryptUnprotectData`/`WriteProcessMemory`, энтропия/пакеры, ASCII + UTF-16LE строки `POST`/`PUT`, Discord/Telegram webhooks, URL);
     - **VirusTotal v3 API** по SHA-256 (с автозагрузкой новых релизов);
     - **diff разрешений с прошлой версией** — если в новой версии плагин внезапно начал отправлять `POST` или запускать процессы, это выделяется отдельным флагом `new_capabilities`.
   - Результат публикуется в один статический `plugins_security.json`.

2. **Проверка до `LoadLibraryW` в POEFixer (`cpp/PluginSecurityGuard.h`)**
   - Header-only C++20 файл (`bcrypt.lib`, без сторонних зависимостей).
   - Считает SHA-256 DLL, сверяет с `plugins_security.json` и дополнительно прогоняет локальный офлайн PE-скан (работает даже для DLL, закинутых вручную).
   - Если VT нашёл детекты, есть опасные API/пакер или появились новые сетевые/системные разрешения — **автозапуск блокируется**, показываются конкретные причины + ссылка на отчёт VT + галочка **«Запустить на свой страх и риск»**.
   - Согласие привязывается к **конкретному SHA-256** (`ConsentStore`): при любом обновлении DLL согласие сбрасывается.

3. **Система разрешений «как у Apple» (`cpp/PluginPermissions.h`)**
   - Так как `HostAbi` уже разбит на 16 сервисов (`InventoryService`, `MemoryService`, `EntitiesService`, `FlasksService` и т.д.), хост может выдавать каждому плагину свою копию `HostAbi` с занулёнными (`nullptr`) неразрешёнными сервисами.
   - Добавив append-only `HttpServiceAbi` в хвост `HostAbi` (SDK остаётся v6), можно управлять сетевыми правами (`HTTP GET` / `HTTP POST` + белый список доменов вроде `poe.ninja`).
   - В связке с `PluginSecurityGuard.h` любой плагин, который пытается обойти `HttpServiceAbi` и импортирует `winhttp.dll`/`ws2_32.dll` напрямую, сразу помечается предупреждением.

### Что уже готово в этом прототипе
- `scanner/scan_plugins.py` — рабочий PE + VirusTotal сканер (0 внешних зависимостей).
- `.github/workflows/check-plugins.yml` — готовый workflow под ваш `VIRUSTOTAL_API_KEY`.
- `cpp/PluginSecurityGuard.h` + `cpp/PluginPermissions.h` + `cpp/demo.cpp` — проверено на реальном `ExpeditionPlanner.dll`.

---

## English Version

### Problem
Right now, third-party plugins show a generic unverified warning, but users have no visibility into:
- whether a plugin is offline or makes external HTTP requests (`GET` vs `POST`);
- whether an update suddenly introduced new risky behavior (e.g. `POST` uploads, shell execution, packing);
- whether the DLL passed VirusTotal.

### Proposed Solution (3 lightweight layers, no SDK v6 breaking changes)

1. **Automated Server/CI Scanner (`scanner/scan_plugins.py` + `.github/workflows/check-plugins.yml`)**
   - You drop your `VIRUSTOTAL_API_KEY` into GitHub Actions Secrets (never shipped in `POEFixer.exe`).
   - Scheduled GitHub Action scans every new community plugin release:
     - **Static PE32+ analysis** (imports for WinHTTP/WinSock/`CreateProcess`/`ShellExecute`/`CryptUnprotectData`/`WriteProcessMemory`, section entropy/packers, ASCII + UTF-16LE `POST`/`PUT` verbs, webhooks, URLs);
     - **VirusTotal v3 lookup/upload** by SHA-256;
     - **Capability diffing** against the previous version (`new_capabilities`, e.g., *"NEW: plugin now sends HTTP POST requests"*).
   - Publishes a single lightweight `plugins_security.json`.

2. **Pre-`LoadLibraryW` Guard in POEFixer (`cpp/PluginSecurityGuard.h`)**
   - Single header-only C++20 file (`bcrypt.lib`, zero external dependencies).
   - Computes DLL SHA-256, merges `plugins_security.json` with an offline local PE fallback (covers manually dropped DLLs too).
   - Blocks auto-load by default (`BlockRequireConsent`) on VirusTotal hits, `POST`/webhooks, high-risk APIs, packing, or newly added capabilities — showing exact warnings, a direct VirusTotal link, and a **"Run at my own risk"** checkbox.
   - Consent is bound to the exact **SHA-256** (`ConsentStore`), so any plugin update automatically re-triggers review.

3. **Apple-Style Per-Plugin Permissions (`cpp/PluginPermissions.h`)**
   - Since `HostAbi` is already cleanly split into 16 services (`InventoryService`, `MemoryService`, `EntitiesService`, `FlasksService`, etc.), the host can pass each plugin a filtered `HostAbi` copy with ungranted services zeroed out (`nullptr`).
   - Appending an optional `HttpServiceAbi` to the tail of `HostAbi` (stays SDK v6) enables user-controlled `HTTP GET` / `HTTP POST` permissions with domain allowlists (e.g. `poe.ninja`).
   - Combined with `PluginSecurityGuard.h`, any DLL importing `winhttp.dll`/`ws2_32.dll` directly to bypass the host's `HttpServiceAbi` is immediately flagged before `LoadLibraryW`.
