# tg-ws-proxy (Rust)

Headless-переписывание Python-прокси без GUI/трея. Потребление в простое — около
2 МБ RSS вместо ~128 МБ у Python-версии.

## Сборка

Обычная сборка:

```bash
cargo build --release
# бинарник: target/release/tg-ws-proxy
```

Статический бинарник под musl (работает на любом x86_64 Linux, без glibc):

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
# бинарник: target/x86_64-unknown-linux-musl/release/tg-ws-proxy
```

Если musl-линкера нет в системе, поставьте `musl-gcc` (Gentoo:
`cross-x86_64-linux-musl/gcc`) и укажите его:

```bash
export CC_x86_64_unknown_linux_musl=x86_64-linux-musl-gcc
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-gcc
cargo build --release --target x86_64-unknown-linux-musl
```

## Запуск

```bash
./target/release/tg-ws-proxy
```

По умолчанию слушает `127.0.0.1:1443`, генерирует секрет и выводит готовую
`tg://`-ссылку. Аргументы повторяют основные опции Python-версии:

```
--port, --host, --secret
--config PATH            (по умолчанию ~/.config/tg-ws-proxy/config.toml)
--dc-ip DC:IP            (можно несколько; без значения — отключить direct WS)
--no-auto-dc             (не определять IP для DC без --dc-ip)
--pool-size N            (0 — отключить пул direct WS)
--cfproxy-domain D       (свой Cloudflare-домен; можно несколько)
--cfproxy-worker-domain D
--no-h2 / --no-cfproxy / --no-secure
--fake-tls-domain D      (маскировка под TLS, ee-секрет)
--force-test-dc / --proxy-protocol
-v                       debug-логи
--log-file PATH          лог в файл с ротацией
```

Полный список: `./target/release/tg-ws-proxy --help`.

## Секрет

Секрет генерируется один раз и сохраняется в
`$XDG_CONFIG_HOME/tg-ws-proxy/config.toml` (или
`~/.config/tg-ws-proxy/config.toml`). При следующих запусках используется он же,
так что ссылка в Telegram не меняется.

- `--secret HEX` — задать свой секрет и сохранить его в конфиг;
- `--config PATH` — использовать другой файл;
- файл создаётся с правами `0600`.

## DC и auto-IP

Для DC без явного `--dc-ip` прокси сам резолвит `kws{DC}.web.telegram.org`
(IPv4) и включает для них direct WebSocket. Результат кэшируется на 30 минут и
обновляется каждые 10 минут. Отключить: `--no-auto-dc`.

Явный `--dc-ip` всегда важнее DNS. `--dc-ip` без значения (или `--pool-size 0`)
полностью отключает direct WS — все DC пойдут через fallback.

```bash
# только DC2/DC4, как в Python по умолчанию
./target/release/tg-ws-proxy --no-auto-dc

# свой IP для DC2, остальные — автоматически
./target/release/tg-ws-proxy --dc-ip 2:149.154.167.220
```

CF-домены из публичного списка иногда не принимают WebSocket по TLS. Прокси
запоминает неудачный транспорт на 30 секунд и сразу пробует обычный HTTP,
поэтому 10-секундных зависаний на каждый запрос больше нет. Принудительно
отключить TLS для CF можно флагом `--no-secure` (но тогда H2-медиа недоступен).

## Что перенесено

- MTProto obfuscated2 handshake и AES-CTR перешифровка;
- direct WebSocket (с fronting через SNI) и пул соединений;
- CF WebSocket fallback, CF Worker fallback, TCP fallback;
- HTTP/2 media-канал через CF;
- Fake TLS (ee-секрет) с проверкой ClientHello и replay-кэшем;
- PROXY protocol v1, статистика, ротация логов, graceful shutdown.

Не переносились GUI, огромные per-socket буферы (256 КБ) и тяжёлая эвристика
переигрывания пакетов из Python-версии.

## Проверка

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
# 24 теста, 1 сетевой тест игнорируется по умолчанию:
cargo test public_echo_roundtrip -- --ignored
```
