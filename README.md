# DNS Lookup (TXT-записи)

Многоязычная утилита для получения и анализа TXT-записей DNS.  
Поддерживает проверку SPF, DMARC, DKIM, множественные домены, выбор DNS-сервера, экспорт в JSON и CSV.

## Особенности
- Получение всех TXT-записей для указанного домена.
- Проверка наличия и парсинг SPF, DMARC, DKIM записей.
- Поддержка пользовательского DNS-сервера (по умолчанию системный).
- Настраиваемый таймаут.
- Вывод в удобочитаемом виде, цветное форматирование (где возможно).
- Экспорт в JSON и CSV для автоматизации.
- Возможность указать несколько доменов через пробел или запятую.
- Интерактивный режим (опционально).

## Установка и запуск
Для каждого языка требуются соответствующие инструменты.

### Запуск на разных языках

1. **Python**  
   Установка: `pip install dnspython colorama`  
   Запуск: `python dns_lookup.py example.com --server 8.8.8.8 --json`

2. **JavaScript (Node.js)**  
   Установка: `npm install dns-packet commander chalk`  
   Запуск: `node dns_lookup.js example.com --server 1.1.1.1`

3. **Go**  
   Установка: модулей не требуется (стандартная библиотека).  
   Запуск: `go run dns_lookup.go example.com`

4. **Rust**  
   Добавьте `trust-dns-resolver`, `serde`, `serde_json` в `Cargo.toml`.  
   Запуск: `cargo run -- example.com`

5. **Java**  
   Используйте `dnsjava` (скачайте JAR).  
   Сборка: `javac -cp dnsjava.jar DNSLookup.java`  
   Запуск: `java -cp .;dnsjava.jar DNSLookup example.com`

6. **C# (.NET Core)**  
   Установка: `dotnet add package Newtonsoft.Json`  
   Запуск: `dotnet run -- example.com`

7. **C++ (Linux)**  
   Требуется установить `libresolv` (обычно уже есть) и, для удобства, `nlohmann/json`.  
   Сборка: `g++ -std=c++11 -o dns_lookup dns_lookup.cpp -lresolv`  
   Запуск: `./dns_lookup example.com`

8. **Kotlin (JVM)**  
   Используйте `dnsjava` как в Java.  
   Сборка: `kotlinc -cp dnsjava.jar DNSLookup.kt`  
   Запуск: `kotlin -cp .;dnsjava.jar DNSLookupKt example.com`

## Использование

Общие аргументы командной строки (везде, где поддерживается):

- `domain` (позиционный) – домен для запроса (можно несколько через пробел).
- `--server <IP>` – DNS-сервер (по умолчанию системный).
- `--timeout <сек>` – таймаут в секундах (по умолчанию 5).
- `--json <файл>` – экспорт результатов в JSON.
- `--csv <файл>` – экспорт результатов в CSV.
- `--check` – выполнить проверку SPF, DMARC, DKIM (если присутствуют).
- `--color` – принудительно включить цветной вывод.

Пример (Python):
```bash
python dns_lookup.py example.com google.com --server 1.1.1.1 --check --json result.json
Пример вывода:

text
Domain: example.com
TXT records:
  "v=spf1 -all"
  "google-site-verification=..."
SPF: found (v=spf1 -all)
DMARC: not found
DKIM: not found
Структура репозитория
text
/
├── README.md
├── dns_lookup.py
├── dns_lookup.js
├── dns_lookup.go
├── dns_lookup.rs
├── DNSLookup.java
├── DNSLookup.cs
├── dns_lookup.cpp
└── DNSLookup.kt
Лицензия
MIT
