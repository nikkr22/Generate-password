# Архитектура приложения

## Компоненты

### 1. `password_generator`
- Отвечает только за создание случайных строк.
- Не знает о хранилище и шифровании.
- Единственная зависимость — OpenSSL RAND.

### 2. `crypto`
- KDF: PBKDF2-HMAC-SHA-256 (600 000 итераций по умолчанию).
- Шифрование: AES-256-GCM (конфиденциальность + целостность).
- Формат blob: `salt (16) || nonce (12) || tag (16) || ciphertext`.

> В production-системах предпочтительнее Argon2id. PBKDF2 выбран для ясности обучения и широкой доступности в OpenSSL.

### 3. `vault`
- Хранит список `Entry {service, username, password}` в памяти только после успешного `unlock`.
- Сериализация — простой текстовый формат (для учебных целей).
- При `save()` всё шифруется целиком.
- При `lock()` все секреты обнуляются.

### 4. `secure_memory`
- Обёртка над `mlock` / `munlock` (Linux).
- `OPENSSL_cleanse` для гарантированного затирания.
- `LockedBuffer` — RAII-класс для чувствительных буферов.

### 5. `main` (CLI)
- Простой REPL.
- Не содержит криптологики — только вызывает API модулей.

## Модель угроз (базовая)

| Угроза                        | Мера защиты                                      |
|-------------------------------|--------------------------------------------------|
| Кража файла vault             | AES-256-GCM + сильный master + PBKDF2            |
| Подмена / порча файла         | GCM authentication tag                           |
| Перебор master-пароля offline | Высокое число итераций PBKDF2                    |
| Утечка через swap             | `mlock` + zeroing                                |
| Buffer overflow               | Только динамические контейнеры STL               |
| Предсказуемые пароли          | CSPRNG + достаточная длина                       |

## Сборка и тестирование

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cd build && ctest --output-on-failure
```

Опционально с санитайзером:

```bash
cmake -S . -B build-asan -DENABLE_ASAN=ON
cmake --build build-asan
```