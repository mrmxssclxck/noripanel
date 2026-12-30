# NoriPanel

**NoriPanel** — веб-панель и CLI-утилита `nori` для управления частным прокси-сервером на Linux VPS (`amd64` / `arm64`, `systemd`).

Проект объединяет управление сетевыми ядрами, выдачу подписок и ссылок клиентам, TLS-сертификаты, мониторинг, диагностику, Telegram-бота и зашифрованные резервные копии в одном бинарнике с веб-интерфейсом.

## Возможности

### Протоколы и ядра

- **Xray-core**: VLESS + REALITY, VLESS + XHTTP + REALITY, VLESS + XHTTP + TLS (CDN), VLESS + WS + TLS, Trojan + gRPC + TLS, VMess + WS + TLS, Shadowsocks 2022.
- **sing-box**: TUIC v5, Hysteria 2, NaiveProxy, MASQUE (CONNECT-IP).
- **mita**: Mieru (TCP + UDP, простые ссылки `mierus://`).
- **mtg**: MTProto-прокси для Telegram (FakeTLS, ссылки `tg://proxy`).
- **Встроенный AmneziaWG и AmneziaWG 3.1**: userspace-реализация без внешних бинарников, TUN-интерфейсы, NAT, обфускация заголовков, `.conf`/QR для AmneziaVPN и Keenetic, сниппеты для Mihomo.
- Автоматическая загрузка и обновление ядер с проверкой SHA-256, валидация конфигов (`xray run -test`, `sing-box check`) перед применением.

### Пользователи и подписки

- Пользователи с лимитом трафика, сроком действия, месячным сбросом и лимитом устройств/IP.
- Единая подписка `/sub/<token>` с автоопределением формата по `User-Agent`:
  - `sing-box` JSON;
  - Clash / Mihomo YAML;
  - Base64-список URI (v2rayNG, Streisand, Shadowrocket и др.);
  - `?format=xray` — Xray-конфиг для роутеров (Keenetic/XKeen, OpenWrt/Nikki).
- Раздел «Ссылки» пользователя: URI, QR-коды, `.conf` AmneziaWG, Mihomo-сниппеты, клиентский JSON MASQUE.
- Группы пользователей, заголовки `Subscription-Userinfo` и `Profile-Update-Interval`.
- Учёт трафика Xray (Stats API), sing-box (Clash API), AmneziaWG (UAPI), mita/mtg по мере поддержки ядер.

### Сеть и безопасность

- TLS: Let's Encrypt ACME (домен и IP, HTTP-01), самоподписанные сертификаты, автопродление, hot-reload, HTTPS панели с редиректом.
- SSH-каскад Entry → Exit на `golang.org/x/crypto/ssh` с ключом ed25519, `known_hosts` и локальным SOCKS5 только на loopback.
- Anti-SSRF: блокировка приватных подсетей в Xray, sing-box и AmneziaWG; GeoIP/GeoSite-маршрутизация (блокировка рекламы, direct по стране).
- Аутентификация: bcrypt, JWT в HttpOnly cookie, TOTP 2FA с резервными кодами, обязательная смена стартового пароля, лимит попыток входа.
- Диагностика: TCP-порты, TLS-цепочка, REALITY SNI, DNS для UDP-протоколов, история проверок.
- Шифрованные резервные копии AES-256-GCM + scrypt: `nori backup` / `nori restore`.
- Telegram-бот: уведомления о входе, падении ядра и дневная сводка, команды `/status`, `/users`, `/new`, `/sub`, `/restart`.
- Самообновление `nori update` и обновление из панели с проверкой SHA-256.

### Интерфейс

- React + TypeScript + Vite + Tailwind CSS + shadcn/ui, встраивается в Go-бинарник через `go:embed`.
- Карточки: ядра, инбаунды, пользователи, TLS-сертификаты, SSH, Telegram, ресурсы сервера, проверки, HTTPS панели.

## Установка

### Быстрая установка на VPS

```bash
# на сервере (root)
bash scripts/install.sh
# или с параметрами:
bash scripts/install.sh --listen 127.0.0.1:8080 --no-bbr
```

Скрипт устанавливает `/usr/local/bin/nori`, создаёт службу `nori.service`, каталоги `/etc/nori` и `/var/lib/nori/{bin,logs}`, автоматически устанавливает ядро Xray (кроме `--no-xray`), включает BBR и открывает `80/tcp`, `443/tcp` в активном файрволе.

Для приватного репозитория передайте токен с правом чтения:

```bash
GITHUB_TOKEN=github_pat_... bash scripts/install.sh
```

Подробная инструкция со всеми шагами, настройкой сертификатов, протоколов, подписок и устранением неполадок — в [`docs/INSTALL.md`](docs/INSTALL.md).

### Первый вход

После установки панель по умолчанию слушает `127.0.0.1:8080`. Подключитесь через SSH-туннель:

```bash
ssh -L 8080:127.0.0.1:8080 -N root@<IP-сервера>
```

Откройте `http://127.0.0.1:8080`, войдите как `admin` со стартовым паролем и смените его. Если пароль не был выведен установщиком:

```bash
nori reset-password admin
```

Рекомендуется сразу включить 2FA в карточке «Двухфакторная аутентификация».

## Основные команды CLI

```bash
nori serve [--listen 127.0.0.1:8080]   # запустить панель
nori status                            # состояние БД, службы, ядер, BBR
nori core list                         # установленные ядра
nori core install xray                 # установить/обновить ядро (xray, sing-box, mita, mtg)
nori inbound add --name Reality --protocol vless-reality --port 443
nori cert issue vpn.example.com --email admin@example.com
nori user add --name alice --limit-gb 100 --expire-days 30
nori backup /root/noripanel-backup.nori
nori restore /root/noripanel-backup.nori
nori https enable vpn.example.com
nori ssh status
nori bbr enable
nori update
```

Справка по командам: `nori help`.

## Сборка из исходников

Требования: Go 1.26+, Node.js 24+.

```bash
cd web
npm ci && npm run build
cd ..
gofmt -s -w .
go vet ./...
go test ./...
CGO_ENABLED=0 go build -o bin/nori ./cmd/nori
```

Кросс-компиляция для Linux:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o bin/nori-linux-amd64 ./cmd/nori
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o bin/nori-linux-arm64 ./cmd/nori
```

Релиз публикуется тегом `v*`: workflow собирает бинарники `linux/amd64`, `linux/arm64` и `SHA256SUMS`.

## Расположение файлов на сервере

| Путь | Назначение |
|---|---|
| `/usr/local/bin/nori` | бинарник панели и CLI |
| `/etc/nori/` | база данных `nori.db`, сертификаты, конфиги ядер, ключи (права `0700`, файлы `0600`) |
| `/var/lib/nori/bin/` | установленные ядра (`xray`, `sing-box`, `mita`, `mtg`) и GeoIP/GeoSite |
| `/var/lib/nori/logs/` | логи процессов ядер |
| `/etc/default/nori` | аргументы `nori serve` (`SERVE_ARGS`) |
| `/etc/systemd/system/nori.service` | systemd-юнит |

## Безопасность

- Секреты, приватные ключи и конфиги хранятся в `/etc/nori/` с ограниченными правами и не выводятся в логи.
- Панель по умолчанию слушает только loopback; для внешнего доступа используйте HTTPS или SSH-туннель.
- Токены GitHub и пароли резервных копий не следует коммитить в репозиторий; для токена используйте `/etc/nori/github-token` (`0600`) или переменную `GITHUB_TOKEN`.
- Перед применением конфигурации ядер проверяются их собственными валидаторами.

## Лицензия

Проект распространяется под лицензией **GNU General Public License v3.0** — см. [`LICENSE`](LICENSE).
