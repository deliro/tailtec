# Tailtec

Tailtec — прошивка для ESP32-S3, которая предоставляет SOCKS5-прокси в
tailnet через Wi-Fi сети установки. После регистрации и настройки плата
работает от USB-питания самостоятельно. Прокси используют приложения,
настроенные на SOCKS5 с адресом ноды и портом `1080`.

Поддерживаются XIAO ESP32-S3 с 8 МиБ Octal PSRAM и Heltec WiFi LoRa 32 V3.2 с
8 МиБ flash, OLED и кнопками PRG и RST. На Heltec портал настройки позволяет
добавить Wi-Fi-профиль с телефона. OLED показывает состояние Wi-Fi, Tailscale
и прокси.

На XIAO с официальным клиентом Tailscale v1.106.5 проверены SOCKS5 по прямому
пути и запрос внешнего HTTPS через DERP с последующим возвратом на прямой путь.
На штатной сборке проверены одинаковые административные команды
`tailtec-admin.py` по USB и через tailnet. Диагностическая сборка прошла три
раунда по 60 секунд с 64 одновременными соединениями от одного пира.
[Административные команды XIAO](docs/development.md#административные-команды).

- [Сборка, установка по USB и настройка](docs/development.md)
- [Сборка и проверка XIAO ESP32-S3 без дисплея](docs/development.md#xiao-esp32-s3-без-дисплея)
- [Проверка SOCKS5 под непрерывной нагрузкой](docs/socks-saturation.md)
- [Локальный предпросмотр OLED и портала](scripts/ui-preview/README.md)
- [Обновление, восстановление и физическая защита XIAO](docs/adr/0002-xiao-boot-and-recovery.md)
- [Глоссарий](GLOSSARY.md)
- [Задачи, спецификации и отчёты об ошибках](https://github.com/deliro/tailtec/issues)

## Прошивка по USB

Команды ниже рассчитаны на macOS с Apple Silicon и запускаются из корня проекта.
Понадобятся Rust с Cargo и rustup, Python 3 и USB-кабель с передачей данных.

Установите инструменты и соберите образ для Heltec WiFi LoRa 32 V3.2 (8 МиБ).

```sh
cargo install --locked --version 0.19.0 espup --root .tools
.tools/bin/espup install --targets esp32s3 --toolchain-version 1.97.0.0 --export-file .tools/export-esp.sh
. .tools/export-esp.sh
(cd firmware && cargo +esp build --release --locked)
TAILTEC_ELF=target/xtensa-esp32s3-none-elf/release/tailtec-firmware
python3 scripts/check-xtensa-stack.py --require-standby --require-control-map "$TAILTEC_ELF"
python3 scripts/direct-boot.py pack "$TAILTEC_ELF" target/tailtec-direct.bin
python3 -m venv .tools/esptool
.tools/esptool/bin/python -m pip install 'esptool==4.14.0'
```

Подключите плату и закройте монитор UART. Найдите порт командой
`ls /dev/cu.*` и подставьте его путь в первую строку. Перед записью
установщик сохранит полную копию flash. Храните её в закрытом месте:
на настроенной плате она содержит ключи ноды и пароли Wi-Fi.

```sh
UART=/dev/cu.usbserial-XXXX
TAILTEC_BACKUP="$(mktemp -d target/tailtec-install.XXXXXXXX)/backup"
.tools/esptool/bin/python scripts/direct-boot.py install \
  --port "$UART" --backup "$TAILTEC_BACKUP" target/tailtec-direct.bin
```

После успешной сверки нажмите RST. При первой установке подключитесь
с телефона к сети и введите PIN с OLED, откройте `http://192.168.4.1`
и добавьте сеть Wi-Fi 2,4 ГГц. При обновлении установщик сохраняет
профили и ключи. Ручной вход в загрузчик и восстановление после сбоя
описаны в [руководстве по установке](docs/development.md).

## Тесты

Тесты переносимой библиотеки и стендовых утилит запускаются из корня проекта.

```sh
cargo +stable test --locked -p tailtec-core
python3 -B -m unittest discover -s scripts
node --test scripts/test_browser_*.mjs
```
