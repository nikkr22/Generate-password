# Базовая проверка на уязвимости

## Что проверялось

1. **Buffer Overflow / Stack Smash**
   - Нет использования `gets`, `strcpy`, `strcat`, `sprintf` с неконтролируемым вводом.
   - Все строки — `std::string`, буферы — `std::vector`.
   - Фиксированные буферы только для nonce/tag/salt фиксированного размера (16/12 байт).

2. **Format String**
   - Нет `printf(user_input)`.

3. **Command Injection**
   - CLI не вызывает shell с пользовательским вводом.

4. **Insecure Random**
   - Только `RAND_bytes` (CSPRNG). Нет `rand()` / `random()`.

5. **Sensitive Data in Memory**
   - `OPENSSL_cleanse` при уничтожении.
   - Попытка `mlock` (защита от свопинга).
   - `lock()` обнуляет master password и entries.

6. **Integrity of Stored Data**
   - AES-GCM даёт authentication tag → подмена файла обнаруживается.

## Как дополнительно проверить

```bash
# AddressSanitizer
cmake -S . -B build-asan -DENABLE_ASAN=ON
cmake --build build-asan
# затем прогнать тесты и интерактивный сценарий

# Static analysis (если доступен)
# clang-tidy, cppcheck и т.д.
```

## Известные ограничения (учебный проект)

- Master password вводится с echo (для простоты). В реальном продукте — отключение echo через termios.
- Сериализация текстовая (удобно для отладки). В продакшене — бинарный формат / protobuf.
- PBKDF2 вместо Argon2id (Argon2 лучше против GPU, но требует дополнительной библиотеки).