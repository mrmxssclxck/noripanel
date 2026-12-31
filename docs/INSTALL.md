# Установка NoriPanel на VPS

Инструкция для чистого Linux-сервера (Debian 12, Ubuntu 22.04+/24.04, AlmaLinux/Rocky 9) с `systemd`, архитектура `amd64` или `arm64`. Все команды выполняются от `root`.

## 1. Что нужно

- VPS с публичным IPv4 (для REALITY и Shadowsocks домен не обязателен).
- Для TLS-протоколов (VLESS + WS + TLS, VLESS + XHTTP + TLS за CDN) и HTTPS панели — домен, A-запись которого указывает на IP сервера.
- Открытые порты: `22/tcp` (SSH), `80/tcp` (ACME HTTP-01 и редирект), `443/tcp` (и `443/udp` при желании). В облачных панелях (AWS, GCP, Hetzner, Oracle и т.п.) порты открываются также в firewall провайдера.
- Собранный бинарник `nori-linux-amd64` или `nori-linux-arm64` (см. раздел «Сборка бинарника» ниже или GitHub Releases).

## 2. Сборка бинарника (на своей машине)

```bash
cd web && npm ci && npm run build && cd ..
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o nori-linux-amd64 ./cmd/nori
# для ARM-сервера:
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o nori-linux-arm64 ./cmd/nori
```

Альтернатива: тег `v0.1.0` в GitHub запускает workflow `.github/workflows/release.yml`, который собирает оба бинарника и публикует Release.

## 3. Копирование на сервер и установка

```bash
# Репозиторий проекта: https://github.com/mrmxssclxck/noripanel (сейчас приватный).
# Для скачивания релиза приватного репозитория задайте токен с правом чтения репозитория:
#   export GITHUB_TOKEN=github_pat_...   # или classic token с правом repo
# На сервере токен для self-update/проверки обновлений можно сохранить в /etc/nori/github-token (chmod 0600).
# Альтернатива — скопировать бинарник вручную:

# на локальной машине
scp nori-linux-amd64 scripts/install.sh root@<IP-сервера>:/root/nori/

# на сервере
ssh root@<IP-сервера>
cd /root/nori
bash install.sh
# или: bash install.sh --no-bbr --listen 0.0.0.0:8443
```

Скрипт `scripts/install.sh`:

1. определяет архитектуру и берёт бинарник из `--binary`, текущей папки (`nori-linux-<arch>` / `nori`) или скачивает из GitHub Releases (`--repo owner/repo`, `--version X.Y.Z`);
2. устанавливает `/usr/local/bin/nori`, создаёт `/etc/nori` (`0700`) и `/var/lib/nori/{bin,logs}`;
3. автоматически устанавливает ядро Xray (последний релиз с GitHub, проверка SHA-256, вместе с `geoip.dat`/`geosite.dat`) командой `nori core install xray --no-apply` — без запуска процессов до старта службы; при ошибке сети/GitHub API установка панели продолжается с предупреждением (`--no-xray` пропускает этот шаг);
4. создаёт `/etc/systemd/system/nori.service` и `/etc/default/nori` (аргументы `nori serve`, по умолчанию `--listen 127.0.0.1:8080`), запускает и включает службу (служба сама проверяет и запускает Xray с установленным ядром);
5. генерирует и печатает стартовый пароль администратора `admin` (при первом входе его нужно сменить);
6. включает TCP BBR (`--no-bbr` отключает) и открывает `80/tcp`, `443/tcp` в активных `ufw`/`firewalld` (`--no-firewall` отключает).

Параметры скрипта: `--binary PATH`, `--repo OWNER/REPO`, `--version X.Y.Z`, `--listen ADDR`, `--no-bbr`, `--no-firewall`, `--no-xray`.

Сохраните выведенный пароль. Если пароль не вывелся: `nori reset-password admin`.

## 4. Первый вход в панель (через SSH-туннель)

По умолчанию панель слушает только `127.0.0.1:8080`, поэтому с локальной машины:

```bash
ssh -L 8080:127.0.0.1:8080 -N root@<IP-сервера>
```

Панель доступна не с корня домена, а по секретному пути `/panel/<код>/`; на корне отдаётся сайт-заглушка. Код генерируется автоматически при первом запуске и хранится в БД:

```bash
nori panel url        # покажет /panel/<код>/
nori panel reset      # сгенерировать новый код (затем systemctl restart nori)
nori panel set <код>  # задать свой код (8–64 символа: латиница, цифры, - и _)
```

Откройте в браузере `http://127.0.0.1:8080/panel/<код>/`, войдите как `admin` со стартовым паролем и задайте новый пароль (минимум 8 символов). Рекомендуется сразу включить 2FA в карточке «Двухфакторная аутентификация».

## 5. Установка ядра Xray

`scripts/install.sh` устанавливает Xray автоматически (если не указан `--no-xray`). Проверить статус:

```bash
nori core list        # версия и статус процесса
nori status           # БД, BBR, служба, ядра
```

Переустановить/обновить ядро можно в панели: карточка «Ядро Xray» → «Установить Xray» (загрузка с GitHub, проверка SHA-256), или по SSH:

```bash
nori core install xray
```

Для офлайн-подготовки без запуска процессов используйте `nori core install xray --no-apply`.

Если GitHub API ограничивает запросы или репозиторий `mrmxssclxck/noripanel` приватный, положите токен с правом чтения репозитория в `/etc/nori/github-token` (`chmod 0600`, владелец root) или задайте переменную `GITHUB_TOKEN`. Тот же токен нужен для скачивания релиза `nori` установщиком (`GITHUB_TOKEN=... bash install.sh`) и для кнопки обновления в панели.

## 6. TLS-сертификаты

- **REALITY и Shadowsocks 2022** — сертификат не нужен.
- **VLESS + WS + TLS / VLESS + XHTTP + TLS (CDN) / HTTPS панели** — нужен сертификат на домен или публичный IP.

Перед выпуском убедитесь, что домен (A/AAAA) указывает на сервер, а порт 80 свободен и доступен из интернета (на время проверки HTTP-01 занимает порт 80):

```bash
# домен (Let's Encrypt, HTTP-01)
nori cert issue vpn.example.com --email you@example.com

# публичный IP (Let's Encrypt shortlived, ~6 дней, продлевается автоматически)
nori cert issue <IP-сервера> --email you@example.com

# самоподписанный (для закрытых сетей) или ACME с fallback
nori cert issue vpn.example.com --self-signed
nori cert issue vpn.example.com --email you@example.com --fallback

nori cert list
nori cert renew       # продлить всё, что попало в окно продления (домены — 30 дней, IP — 48 часов)
```

То же самое доступно в панели: карточка «TLS-сертификаты».

## 7. Адрес сервера для подписок

В карточке «Пользователи» → «Адрес сервера для подписок» укажите публичный домен или IP VPS (без схемы и порта) и нажмите «Сохранить адрес». Он подставляется в ссылки REALITY и Shadowsocks 2022; для инбаундов с доменом (WS/XHTTP+TLS) используется их домен.

## 8. Инбаунды

В панели, карточка «Инбаунды» → «Новый инбаунд»:

| Название | Протокол | Порт | Параметры |
|---|---|---|---|
| Reality | VLESS + REALITY | 443 | SNI/Dest по умолчанию `www.microsoft.com` (можно указать свой сайт) |
| XHTTP Reality | VLESS + XHTTP + REALITY | 8443 | путь `/xhttp`, SNI как у Reality |
| CDN XHTTP | VLESS + XHTTP + TLS (CDN) | 443 (или 8443) | домен с выпущенным сертификатом, путь `/cdn` |
| Shadowsocks | Shadowsocks 2022 | 8388 | `2022-blake3-aes-128-gcm` или `-aes-256-gcm` |

Или из CLI:

```bash
nori inbound add --name Reality --protocol vless-reality --port 443
nori inbound add --name XHTTP --protocol vless-xhttp-reality --port 8443
nori inbound add --name CDN --protocol vless-xhttp-tls --port 443 --domain vpn.example.com --path /cdn
nori inbound add --name SS --protocol shadowsocks-2022 --port 8388
nori inbound list
```

Каждое изменение проверяется `xray run -test` до перезапуска ядра — некорректный конфиг не применится.

### CDN (Cloudflare, Selectel, Yandex Cloud, Timeweb, Mail Cloud и аналоги)

Вкладка «CDN» создаёт инбаунд `VLESS + XHTTP + TLS` или `VLESS + WS + TLS` с **отдельными origin- и CDN-адресами**:

- **Origin-домен** (`domain`) — домен с сертификатом на этом VPS; Xray слушает origin-порт (например, 8443). Сертификат выпускается на origin-домен (DNS origin-домена указывает на VPS).
- **CDN-домен** (`cdn_host`) и **CDN-порт** (обычно 443) — адрес, который видят клиенты в ссылках и подписках. SNI и HTTP Host в клиентских профилях (Clash/Mihomo, sing-box, Xray) выставляются в CDN-домен; origin-домен в ссылки не попадает.
- В CDN-провайдере (Cloudflare, Selectel CDN, Yandex Cloud CDN, Timeweb CDN, Mail Cloud CDN и др.) укажите origin `https://origin-домен:origin-порт` и публичный домен CDN; включите HTTPS на edge, передачу WebSocket/HTTP2 на origin и отключите кэш/буферизацию для пути инбаунда.
- Для российских CDN обычно стабильнее `VLESS + WS + TLS`; `VLESS + XHTTP + TLS` используйте, если CDN поддерживает HTTP/2 streaming POST.
- Если CDN не поддерживает нестандартный origin-порт (только 443), придётся перенести HTTPS панели с 443 на другой порт или использовать отдельный VPS/origin: по умолчанию панель занимает 443/tcp.
- Ограничьте прямой доступ к origin-порту по IP файрволом (только CDN), если нужно, чтобы трафик шёл исключительно через CDN.

### MTProto для Telegram (`mtg`)

1. Установите ядро: `nori core install mtg` (или кнопка в карточке «Ядра»).
2. Создайте инбаунд с протоколом `MTProto (mtg, Telegram)`, например `nori inbound add --name TG --protocol mtproto --port 8443 --domain www.cloudflare.com`. Домен — это FakeTLS-маскировка; секрет `ee...` генерируется автоматически.
3. Для каждого включённого mtproto-инбаунда запускается отдельный процесс `mtg run <config>` (конфиг `/etc/nori/mtg/<id>.toml`, права `0600`), порт должен быть свободен.
4. В «Ссылках» пользователя появится `tg://proxy?server=...&port=...&secret=...` и QR-код (подстановка адреса из «Адрес сервера для подписок»). MTProto-ссылка не входит в Clash/sing-box/Xray профили; учёт трафика и лимиты по пользователям для неё не ведётся — секрет общий для всех пользователей инбаунда.

### Mieru (`mita`)

1. Установите ядро: `nori core install mita` (или кнопка в карточке «Ядра»).
2. Создайте инбаунд с протоколом `Mieru (mita)` и транспортом `TCP + UDP` (по умолчанию; можно `tcp` или `udp`), например `nori inbound add --name Mieru --protocol mieru --port 8964 --transport both`. Для UDP откройте порт в файрволе по UDP.
3. Все включённые mieru-инбаунды и активные пользователи панели собираются в один JSON `/etc/nori/mita/config.json` (`0600`); один процесс `mita run` запускается с `MITA_CONFIG_JSON_FILE`, сокет управления — `/etc/nori/mita/mita.sock`. Пользователи с истёкшим сроком или превышенным лимитом в конфиг не попадают; при изменении списка пользователей mita перезапускается.
4. В «Ссылках» появится простая ссылка `mierus://u<id>:<пароль>@<адрес>:<порт>?...` (импортируется в клиент Mieru командой `mieru import config <URL>`). В Clash/sing-box/Xray профили Mieru не входит. Учёт трафика и устройств для Mieru не ведётся.

### NaiveProxy (`naive`)

1. Установите ядро sing-box (`nori core install sing-box`) и выпустите сертификат для домена (шаг 6).
2. Создайте инбаунд с протоколом `NaiveProxy (HTTP/2 + TLS)`, укажите порт (обычно 443) и домен с сертификатом.
3. В подписке (`sing-box` JSON) появится outbound `type: naive` с логином `u<id>` и паролем пользователя; в списке ссылок — `naive+https://u<id>:<пароль>@<домен>:<порт>#...`. Учёт трафика работает через Clash API sing-box (как у TUIC/Hysteria 2).
4. Клиенту нужен libcronet (официальные сборки sing-box для Linux включают `libcronet.so`; в Windows-сборке библиотеки нет) либо нативный клиент NaiveProxy.

### AmneziaWG и AmneziaWG 3.1 (встроенный движок)

1. Отдельное ядро устанавливать не нужно: userspace-реализация `amneziawg-go` встроена в бинарник `nori` (только Linux, `nori.service` работает от root). Нужны `/dev/net/tun`, команды `ip` и `iptables`.
2. Создайте инбаунд с протоколом `AmneziaWG` или `AmneziaWG 3.1`, порт по умолчанию `51820` (UDP — откройте его в файрволе). Подсеть назначается автоматически: `10.66.<N>.1/24`, сервер получает `.1`, пользователи — `.2…254`; при желании можно задать CIDR вручную (`--address` в CLI).
3. Для каждого включённого инбаунда создаётся TUN-интерфейс `nori<id>` с адресом из конфига, включается IPv4 forwarding, добавляются правила `iptables` (MASQUERADE в default-интерфейс и FORWARD); при удалении/выключении интерфейса правила и интерфейс удаляются.
4. Обфускация генерируется автоматически: `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1–H4`; для `AmneziaWG 3.1` дополнительно `S3`, `S4`, `I1–I5`, `HeaderProtectionKey`, `ContentPaddingAddition`, `RandomTrailers`.
5. Ключи сервера хранятся в конфиге инбаунда, ключи и `PresharedKey` пользователя детерминированно выводятся из его секрета (`ss_key`) — перенос БД сохраняет доступы. В «Ссылках» пользователя для каждого AWG-инбаунда показываются `.conf` (AmneziaVPN / Keenetic OS / awg-quick) с QR-кодом и кнопка «Копировать Mihomo» (YAML-прокси `wireguard` с `amnezia-wg-option`; Mihomo поддерживает классические параметры AWG, без расширений 3.1). В стандартные URI-подписки AWG-узлы не входят.
6. Трафик считается по пирам через UAPI userspace-устройства (rx — загрузка клиента, tx — скачивание); лимиты и сроки применяются: пользователь с превышением или истёкшим сроком исключается из пиров при следующем сборе статистики/применении настроек.

### MASQUE (CONNECT-IP)

1. Установите/обновите sing-box: `nori core install sing-box` — для MASQUE нужен **sing-box 1.15+**; установщик ядер теперь берёт самый свежий релиз, включая prerelease (сейчас `v1.15.0-beta.7`). В стабильном 1.14 серверного `masque-server` нет, панель вернёт ошибку с подсказкой обновить ядро.
2. Создайте инбаунд с протоколом `MASQUE (CONNECT-IP)`, порт (например `443`), домен с выпущенным сертификатом. Подсеть туннеля назначается автоматически (`10.77.<N>.1/24`), при желании задаётся через `--address`.
3. В конфиге sing-box создаётся endpoint `masque-server`: TCP (HTTP/1.1 + HTTP/2) и UDP (HTTP/3, QUIC) на одном порту, TLS с сертификатом домена, пользователи `u<id>`/пароль, пул адресов и правила маршрутизации по пользователям. Откройте и TCP, и UDP на порту инбаунда.
4. В «Ссылках» пользователя появится готовый клиентский JSON (`type: masque-client`, mixed-proxy `127.0.0.1:2080`, TLS `server_name` = домен) с QR-кодом; его можно сохранить как `config.json` и запустить `sing-box run -c config.json`. Клиент по умолчанию использует HTTP/3 (UDP) с автоматическим откатом на HTTP/2 (TCP).
5. Трафик учитывается через Clash API sing-box (per-user outbound `user-u<id>`), как у TUIC/Hysteria 2/NaiveProxy. MASQUE-узлы не входят в стандартные URI-подписки — только в «Ссылки» пользователя.

## 9. Пользователи, ссылки и подписка

- Карточка «Пользователи» → «Новый пользователь»: имя, лимит трафика в ГиБ (0 — без лимита), срок в днях (0 — бессрочно).
- Кнопка «Ссылки» у пользователя: QR-коды и URI по каждому включённому инбаунду, ссылка подписки, копирование в один клик.
- Кнопка «Сбросить трафик» обнуляет счётчик и возвращает пользователя в работу.
- Единая подписка: `http://127.0.0.1:8080/sub/<token>` (или `https://<ваш-домен>/sub/<token>` после настройки HTTPS). Формат определяется по `User-Agent`:
  - `sing-box` / Hiddify / NekoBox → JSON (`outbounds`; XHTTP-инбаунды в него не попадают, т.к. в sing-box 1.14 нет XHTTP-транспорта);
  - `Clash` / `Mihomo` → YAML (включая XHTTP через `xhttp-opts`);
  - остальные (v2rayNG, Streisand, Shadowrocket, v2rayN) → Base64-список URI.
  - Явно: `?format=sing-box`, `?format=clash`, `?format=v2ray`.
- Заголовки: `Subscription-Userinfo` (трафик и срок), `Profile-Update-Interval: 12`.

Проверка подписки на сервере:

```bash
curl -s -D - -A "v2rayNG/1.8" http://127.0.0.1:8080/sub/<token> | head
```

## 10. HTTPS для самой панели

После выпуска сертификата для домена или IP:

```bash
nori https enable vpn.example.com
# отредактируйте аргументы службы:
nano /etc/default/nori
#   SERVE_ARGS=--listen 0.0.0.0:443 --http-redirect :80
systemctl restart nori
```

На `https://vpn.example.com/` отдаётся сайт-заглушка, а панель — на `https://vpn.example.com/panel/<код>/` (код: `nori panel url`); API панели также скрыт под `/panel/<код>/api/`, старый `/api/` отвечает `404`. HTML-код заглушки можно менять прямо в панели в разделе «Заглушка сайта» (хранится в БД, по умолчанию — встроенная страница). HTTP на порту 80 будет отвечать `301` на HTTPS (и при этом обслуживать ACME HTTP-01 для продления сертификатов). Сертификат перечитывается с диска после продления без перезапуска. `nori https disable` выключает HTTPS (после перезапуска панель снова слушает HTTP на `--listen`).

Для доступа к панели можно не открывать её наружу, а по-прежнему использовать SSH-туннель (`ssh -L 8443:127.0.0.1:443 ...` или `--listen 127.0.0.1:8443`).

## 11. Проверка после установки

```bash
systemctl status nori
nori core list
nori status
nori log 200
nori core log xray 100
```

Снаружи (с локальной машины):

```bash
curl -s https://vpn.example.com/panel/<код>/api/health   # {"ok":true,...}
nc -vz <IP> 443                                          # порт инбаунда доступен
```

Далее импортируйте ссылку подписки или QR-код в клиент (v2rayNG, Hiddify, Streisand, Mihomo и т.д.), проверьте доступ в интернет и статистику в панели (счётчики обновляются каждые 30 секунд; при превышении лимита или истечении срока пользователь отключается без перезапуска Xray).

## 11.1. Каскад через входной узел (RU → VPS с панелью по SSH)

Схема: `Пользователь → RU-VPS (входной узел, без панели) → SSH-туннель → Finland VPS с NoriPanel → интернет`.

RU-сервер сам подключается по SSH к VPS с панелью. Входной узел не терминирует TLS/REALITY: TCP-порты ретранслируются через SSH `direct-tcpip`, UDP-датаграммы — через SSH-канал к локальному UDP-over-SSH агенту панели (`127.0.0.1:19090`, запускается автоматически на exit-VPS). Все пользователи, лимиты и учёт трафика остаются на VPS с панелью.

1. На VPS с панелью откройте вкладку «Каскад» и заполните:
   - «IP или домен входного узла (RU)» — публичный IP/домен RU-сервера;
   - SSH-пользователь (обычно `root`), SSH-порт (`22`), путь к ключу на RU-сервере (по умолчанию `/root/.ssh/id_ed25519_relay`);
   - «Адрес сервера для подписок» (вкладка «Пользователи и Группы») должен быть доменом/IP этого VPS — он используется как цель SSH-подключения.
2. Панель покажет команду создания ключа:
   ```bash
   ssh-keygen -t ed25519 -f /root/.ssh/id_ed25519_relay -N "" && ssh-copy-id -i /root/.ssh/id_ed25519_relay.pub root@<VPS-домен>
   ```
   и команду запуска ретранслятора:
   ```bash
   nori relay --ssh root@mrmxssclxck.mooo.com --ssh-key /root/.ssh/id_ed25519_relay --ports 8443,2053,9443
   ```
3. На RU-VPS (без панели) скопируйте бинарник `nori-linux-amd64` и `install-relay.sh`, создайте ключ и добавьте его на VPS с панелью, затем установите службу:
   ```bash
   # локально
   scp bin/nori-linux-amd64 scripts/install-relay.sh root@<RU-IP>:/root/
   # на RU-VPS
   ssh-keygen -t ed25519 -f /root/.ssh/id_ed25519_relay -N ""
   ssh-copy-id -i /root/.ssh/id_ed25519_relay.pub root@mrmxssclxck.mooo.com
   bash /root/install-relay.sh --binary /root/nori-linux-amd64 --ssh root@mrmxssclxck.mooo.com --ssh-key /root/.ssh/id_ed25519_relay --ports 8443,2053,9443
   ```
   Скрипт создаёт `/usr/local/bin/nori` и `nori-relay.service`; ретранслятор сам переподключает SSH при обрыве.
4. Откройте на RU-VPS порты из списка (TCP и UDP) в файрволе/панели провайдера.
5. Ссылки подписки после сохранения входного узла используют адрес RU-VPS; порты и SNI/домены сертификатов остаются прежними. Очистка поля отключает каскад и возвращает ссылки на VPS с панелью. Сама панель остаётся доступна по домену VPS с панелью.

Для протоколов с доменом (WS/XHTTP+TLS, Trojan gRPC, NaiveProxy, MASQUE) клиент подключается по IP RU-узла, но TLS-проверка идёт по домену с сертификатом VPS; REALITY проксируется по SSH до Finland-VPS без терминации.

## 12. Обновление

Релизы публикуются в GitHub Releases с ассетами `nori-linux-amd64`, `nori-linux-arm64`, `SHA256SUMS` (workflow `.github/workflows/release.yml`).

```bash
nori update --check --repo <owner>/<repo>
nori update --repo <owner>/<repo>
```

Для приватного репозитория сохраните токен в `/etc/nori/github-token` (или переменную `GITHUB_TOKEN`). После обновления бинарник заменяется атомарно и служба `nori` перезапускается.

## 14. Управление службой

```bash
systemctl start|stop|restart|status nori
journalctl -u nori -f
nori log 200
```

Удаление:

```bash
systemctl disable --now nori
rm -f /etc/systemd/system/nori.service /etc/default/nori /usr/local/bin/nori
rm -rf /etc/nori /var/lib/nori
systemctl daemon-reload
```

## 15. Частые проблемы

- **Порт 80 занят (nginx/apache)** — ACME HTTP-01 не сможет пройти. Остановите веб-сервер на время выпуска/продления или используйте `--self-signed`/`--fallback` и редирект на другом порту.
- **Сертификат не выпускается** — проверьте, что A-запись домена указывает на IP, провайдерский firewall открывает 80/tcp, а порт 80 не занят (`ss -ltnp | grep :80`).
- **`nori core install xray` падает с ошибкой GitHub API** — лимит запросов или недоступность GitHub; положите токен в `/etc/nori/github-token`.
- **Xray не запущен** — `nori core log xray 100`, затем `nori core apply`; конфиг всегда проверяется `xray run -test`.
- **Панель недоступна после `systemctl restart nori`** — `journalctl -u nori -n 100`; если включён HTTPS, убедитесь, что сертификат для домена/`IP` существует и `/etc/default/nori` содержит корректный `SERVE_ARGS`.
- **Подписка отдаёт неверный адрес** — проверьте «Адрес сервера для подписок» (шаг 7) и что инбаунды включены.
- **CDN: 403/522** — неверный `Host`/`path`, SSL mode не `Full (strict)`, origin недоступен или порт закрыт файрволом.

## 16. Telegram-бот

Карточка «Telegram-бот» в панели (или API `GET/PUT /api/settings/telegram`, `POST /api/settings/telegram/test`):
- токен от @BotFather и список `chat_id` администраторов (числа через запятую; свой chat_id можно узнать у @userinfobot);
- уведомления: вход в панель, перезапуск Xray после падения, ежедневная сводка трафика;
- команды в чате: `/status`, `/users`, `/new <имя> [лимит ГиБ]`, `/sub <id|имя>`, `/restart`.

## 17. Резервные копии

Вся конфигурация (`/etc/nori`: база, сертификаты, ключи SSH, конфиги) шифруется `AES-256-GCM` (ключ из пароля через scrypt):

```bash
# создать копию (пароль — из NORI_BACKUP_PASSWORD или запрос в терминале)
nori backup /root/nori-backup-$(date +%F).nori
# или через API: POST /api/backup {"password":"..."} → файл nori-backup.nori

# восстановление (сначала остановите службу)
systemctl stop nori
nori restore /root/nori-backup-2026-12-30.nori
systemctl start nori
```

## Безопасность

- Смените стартовый пароль и включите 2FA сразу после установки.
- Не публикуйте панель по HTTP в интернет: используйте SSH-туннель или HTTPS с валидным сертификатом (в HTTPS cookie получают флаг `Secure`).
- `/etc/nori` доступен только root (`0700`); приватные ключи REALITY/SSH и сертификаты хранятся с правами `0600`.
- Держите сервер и ядро обновлёнными (`nori update`, `nori core install xray`).
