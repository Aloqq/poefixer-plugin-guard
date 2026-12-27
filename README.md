# POEFixer Plugin Security Guard (Prototype)

Автоматическая проверка сторонних плагинов POEFixer на вредоносное поведение и новые сетевые/системные разрешения **до вызова `LoadLibraryW`**.

## Архитектура

1. **Серверная часть у автора POEFixer (`scanner/scan_plugins.py` + `.github/workflows/check-plugins.yml`)**
   - Автор добавляет **свой** `VIRUSTOTAL_API_KEY` в GitHub Actions Secrets (ключ никогда не попадает в `POEFixer.exe`).
   - По расписанию (или при обновлении каталога) скрипт скачивает свежие релизы кастомных плагинов, разбирает PE-файл без запуска (`IAT`, энтропия секций / пакеры, ASCII + UTF-16LE строки `POST`/`PUT`, URL, Discord/Telegram webhooks, `CreateProcess`/`ShellExecute`/`CryptUnprotectData`/`WriteProcessMemory`), проверяет SHA-256 через VirusTotal v3 API и сравнивает разрешения с прошлой версией.
   - На выходе обновляется один лёгкий файл **`plugins_security.json`**.

2. **Клиентская часть в POEFixer (`cpp/PluginSecurityGuard.h`)**
   - Подключается одним заголовочным файлом (C++20, только стандартная библиотека + `bcrypt.lib`).
   - Перед `LoadLibraryW` считает SHA-256 файла, проверяет его по `plugins_security.json` и дополнительно прогоняет локальный офлайн PE-анализ (работает даже для DLL, закинутых вручную).
   - Если VirusTotal нашёл детекты, обнаружены опасные API, пакер/обфускация или в новой версии появилось новое разрешение (например, *«теперь плагин отправляет внешние POST-запросы»*) — возвращает `LoadDecision::BlockRequireConsent`.
   - Пользователь видит понятный список предупреждений, ссылку на отчёт VirusTotal и галочку **«Запустить на свой страх и риск»**.
   - Согласие (`ConsentStore`) сохраняется строго для конкретного **SHA-256**: при любом обновлении DLL согласие автоматически сбрасывается и файл проверяется заново.

## Быстрый запуск локально

### 1. Python-сканер (без сторонних библиотек)
```powershell
python scanner/scan_plugins.py --dll "path\to\ExpeditionPlanner.dll" --plugin-id ExpeditionPlanner --version v1.3.5
```
С проверкой через VirusTotal:
```powershell
$env:VIRUSTOTAL_API_KEY = "<your-vt-key>"
python scanner/scan_plugins.py --dll "path\to\ExpeditionPlanner.dll" --plugin-id ExpeditionPlanner --version v1.3.5 --vt-upload
```

### 2. C++ клиентский гард (`PluginSecurityGuard.h`)
```powershell
cl /std:c++20 /EHsc /O2 cpp\demo.cpp /Fe:guard_demo.exe bcrypt.lib
.\guard_demo.exe "path\to\ExpeditionPlanner.dll" ExpeditionPlanner
```
