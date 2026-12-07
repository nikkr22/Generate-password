# Secure Password Manager (System Programming Coursework)

CLI-менеджер паролей с криптографически стойкой генерацией и шифрованием хранилища.

## Соответствие критериям приёмки

| Критерий | Как выполнено |
|----------|---------------|
| **Тема системного программирования** | Работа с CSPRNG (`/dev/urandom` через OpenSSL), `mlock`/`munlock` для защиты от свопинга секретов, явная очистка памяти (`OPENSSL_cleanse`), отсутствие небезопасных fixed-size буферов для паролей, обработка ошибок OpenSSL, файловый I/O |
| **Выложено на git** | Репозиторий готов к `git init && git add . && git commit` (см. ниже) |
| **Работает, подаёт признаки жизни** | Интерактивный CLI: `gen`, `init`, `add`, `get`, `list`, `save`, `lock` |
| **Имеются тесты** | `ctest` / `./test_generator` + `./test_crypto` |
| **Базовая проверка на уязвимости** | Нет `gets`/`strcpy`/`sprintf` с неконтролируемым размером; строки через `std::string`; секреты в `LockedBuffer` + zeroing; AddressSanitizer опционально (`-DENABLE_ASAN=ON`); аутентифицированное шифрование (GCM) защищает от подмены |
| **Есть описание того, как работает** | Этот README + `docs/architecture.md` + `docs/generation_rationale.md` |
| **Стек** | **C++17** (основной код), **OpenSSL**, **CMake**, **Python** (вспомогательные скрипты), **Bash** (сборка/тесты) |
| **Может объяснить** | Архитектура модульная, каждый компонент документирован |

## Быстрый старт

```bash
# Сборка
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build .

# Тесты
ctest --output-on-failure
# или напрямую
./test_generator
./test_crypto

# Запуск
./pwm
```

### Пример сессии

```
> gen 24
Password: xK9#mP2$vL... (и энтропия)
> init vault.dat
Master password: ********
> add github
Username: myuser
Generate password? [Y/n]: Y
> list
> get github
> save
> lock
```

## Архитектура (из чего состоит)

```
src/
├── main.cpp              — CLI-цикл, команды
├── password_generator.*  — CSPRNG-генерация паролей
├── crypto.*              — PBKDF2 + AES-256-GCM
├── vault.*               — логика хранилища (serialize/encrypt/save)
└── secure_memory.*       — mlock + secure zeroing (системный уровень)
```

### Поток данных

1. **Генерация**: `RAND_bytes` (системный CSPRNG) → rejection sampling → строка из выбранного алфавита.
2. **Хранение**: plaintext entries → serialize → PBKDF2(master) → AES-256-GCM → файл (`salt || nonce || tag || ciphertext`).
3. **Память**: чувствительные данные обнуляются через `OPENSSL_cleanse` при выходе из области видимости / `lock()`. По возможности страницы блокируются `mlock`.

## Почему именно такой алгоритм генерации

См. подробное обоснование в [`docs/generation_rationale.md`](docs/generation_rationale.md).

Кратко:
- Используется **CSPRNG** (не `rand()` / Mersenne Twister).
- Длина по умолчанию 20 символов + полный алфавит → ~130 бит энтропии.
- Rejection sampling против modulo bias.
- Опциональная гарантия всех классов символов (для совместимости со старыми политиками сайтов).
- Полностью соответствует рекомендациям NIST (длина важнее принудительной «сложности») и практике реальных password manager’ов.

## Проверка на уязвимости (что сделано)

- Нет классических buffer overflow: все строки динамические (`std::string` / `std::vector`).
- Нет format-string / command-injection в CLI.
- Секреты не остаются в swap (попытка `mlock`).
- Аутентификация данных (GCM tag) — подмена файла обнаруживается.
- Можно собрать с ASan: `cmake .. -DENABLE_ASAN=ON`.

## Для сдачи / git

```bash
cd secure-password-manager
git init
git add .
git commit -m "Initial: secure password manager (C++/OpenSSL) for system programming coursework"
# затем remote + push
```

## Зависимости

- C++17 compiler (g++ 9+)
- CMake ≥ 3.16
- OpenSSL development headers (`libssl-dev`)

Проверено на Ubuntu 24.04.