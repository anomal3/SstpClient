# SstpClient — нативный SSTP VPN‑клиент для macOS

<p align="center"><img src="docs/screenshot.png" width="320" alt="SSTP VPN в строке меню"></p>

Удобный клиент SSTP («как в Windows»): иконка в меню‑баре для вкл/выкл, профиль
виден в **System Settings → VPN**, корректное управление маршрутами и DNS.
Реализован на **Swift** поверх `NetworkExtension` (`NEPacketTunnelProvider`).
Протокол SSTP (TLS → HTTP → SSTP control → PPP/MS‑CHAPv2/IPCP → crypto binding)
реализован вручную в пакете `SstpCore`.

Рассчитан в первую очередь на **SSTP‑сервер MikroTik** (самоподписанный
сертификат + MS‑CHAPv2), но совместим с RRAS и другими SSTP‑серверами.

## Структура

| Каталог | Назначение |
|---|---|
| `SstpCore/` | SPM‑пакет: протокол + крипто, **без UI/NE‑зависимостей**, покрыт тестами |
| `App/` | Меню‑бар приложение (SwiftUI `MenuBarExtra`), управление профилем и VPN |
| `Tunnel/` | Network Extension — `NEPacketTunnelProvider`, мост пакетов |
| `project.yml` | Спецификация проекта для XcodeGen |

### `SstpCore` (самое важное и проверяемое)
- `Crypto/` — MD4, DES, **MS‑CHAPv2** (RFC 2759), **MPPE keys** (RFC 3079).
- `Sstp/` — фрейминг пакетов, control‑сообщения, **стейт‑машина**, **crypto binding**
  (HLAK → CMK через PRF+ из IKEv2, Compound MAC по [MS‑SSTP]).
- `PPP/` — HDLC‑кадры, LCP, MS‑CHAPv2‑over‑CHAP, IPCP (получение IP/DNS), движок.
- `Transport/` — HTTP‑handshake, сборка потока в пакеты, `SstpSession` (оркестратор),
  `TLSConnection` (`NWConnection` + кастомное доверие к CA + захват сертификата).

Всё крипто проверено **официальными RFC‑векторами**; есть **end‑to‑end тест** всей
сессии в процессе (mock‑транспорт проигрывает сценарий сервера до получения IP).

## Сборка

Требуется Xcode 26+, [XcodeGen](https://github.com/yonsei/XcodeGen) (`brew install xcodegen`)
и **аккаунт Apple Developer** (для entitlement Network Extension).

```bash
# 1. Тесты протокольного ядра (без подписи, работают сразу):
cd SstpCore && swift test

# 2. Сгенерировать Xcode‑проект (подставьте свой Team ID):
cd ..
DEVELOPMENT_TEAM=XXXXXXXXXX xcodegen generate
open SstpClient.xcodeproj
```

В Xcode выберите свою команду подписи для таргетов **SstpClient** и **SstpTunnel**,
затем Run. Приложение появится в меню‑баре.

> Bundle ID: app `com.sstpclient.app`, расширение `com.sstpclient.app.tunnel`.
> Их можно сменить в `project.yml` (и синхронно `VPNController.providerBundleID`
> и `subsystem` логгера). Capability **Network Extensions** должна быть включена
> в профиле обеспечения; entitlement — `packet-tunnel-provider`.

## Установка из DMG (для пользователей)

1. Скачайте `SstpClient.dmg` из [Releases](../../releases).
2. Откройте DMG, перетащите **SSTP VPN** в `Applications` (важно: запускать из `/Applications`).
3. Первый запуск: приложение появится в строке меню (иконка-щит).
4. Нажмите **«Установить расширение»** — macOS попросит разрешить **системное расширение**
   в *Системные настройки → Основные → Элементы входа и расширения* (или *Конфиденциальность*).
5. При первом подключении macOS попросит разрешить добавление конфигурации VPN — подтвердите.

> DMG подписан Developer ID и нотаризован Apple, поэтому Gatekeeper не блокирует запуск.

## Сборка релиза (DMG + нотаризация)

Расширение поставляется как **System Extension** (обязательно для распространения вне App Store).
Сборка полностью автоматизирована — `make release` собирает нотаризованный DMG одной командой:

```bash
make test      # тесты ядра (без подписи)
make build     # Developer ID .app → dist/SstpClient.app
make dmg       # упаковать → dist/SstpClient.dmg (подписан)
make release   # полный цикл: build → нотаризация app → DMG → нотаризация DMG
```

Как это работает (важная деталь для System Extension): Apple CLI не умеет подставлять суффикс
`-systemextension` при экспорте, поэтому `build.sh` архивирует с обычным `packet-tunnel-provider`
(совпадает с dev-профилем), затем **вручную пере-подписывает** app и расширение сертификатом
Developer ID с entitlement `packet-tunnel-provider-systemextension` и встроенным Developer ID-профилем
(подход из Apple TN3134). Developer ID-профили создаются автоматически через аккаунт, залогиненный в
Xcode (`-allowProvisioningUpdates`).

Требуется один раз настроить профиль нотаризации (см. ниже). Для headless-сборки на чистой машине
без Xcode-аккаунта понадобится App Store Connect API key.

Разовая настройка нотаризации (создаёт keychain-профиль `SSTP_NOTARY`):

```bash
xcrun notarytool store-credentials "SSTP_NOTARY" \
  --apple-id <ваш-apple-id> --team-id W9Z673792L \
  --password <app-specific-password>   # https://appleid.apple.com → App-Specific Passwords
```

Переменные окружения: `DEVELOPMENT_TEAM` (по умолчанию `W9Z673792L`),
`SIGN_IDENTITY` (по умолчанию `Developer ID Application`), `NOTARY_PROFILE` (по умолчанию `SSTP_NOTARY`).

## CI/CD (GitHub Actions)

- **`.github/workflows/ci.yml`** — на каждый push/PR: тесты `SstpCore` + сборка без подписи.
- **`.github/workflows/release.yml`** — на тег `v*`: подписанный + нотаризованный DMG
  автоматически прикрепляется к GitHub Release. Нужны секреты репозитория
  (Developer ID .p12, App Store Connect API key, Team ID) — список в шапке workflow.

Выпуск версии:
```bash
git tag v1.0.0 && git push origin v1.0.0   # Actions соберёт и опубликует DMG
```

## Сборка самостоятельно (без релиза)

Если нужен просто запуск из исходников под своим аккаунтом:
```bash
DEVELOPMENT_TEAM=<ВАШ_TEAM_ID> make open
```
В Xcode выберите свою команду подписи для таргетов **SstpClient** и **SstpTunnel** и нажмите Run.
NE‑entitlement требует платного аккаунта Apple Developer; бесплатный профиль его не выдаёт.

## Настройка под MikroTik

1. На роутере: `/interface sstp-server server` включён, у пользователя задан
   логин/пароль (профиль PPP с `mschap2`).
2. Экспортируйте CA‑сертификат роутера (тот, что вы ставили в доверенные в Windows):
   `/certificate export-certificate <ca> type=pem`. Скопируйте `.crt`/`.pem` на Mac.
3. В приложении → «Настройки профиля…»: адрес сервера, логин, пароль, режим
   проверки **«Импортированный CA (MikroTik)»**, импортируйте `.crt`. Сохранить.
4. «Подключиться».

Режимы доверия: системный CA, импортированный CA, пиннинг конкретного сертификата,
«любой» (небезопасно, только для первого подключения).

## Проверка (end‑to‑end)

После подключения:
```bash
ifconfig | grep -A3 utun         # выданный IPCP‑адрес на utun
netstat -rn | grep utun          # маршруты через туннель
dig @<выданный_DNS> example.com  # DNS из туннеля
curl ifconfig.me                 # внешний IP = адрес сервера (full‑tunnel)
```
Логи расширения:
```bash
log stream --predicate 'subsystem == "com.sstpclient.app.tunnel"' --level debug
```

## Что реализовано / границы

- ✅ Полный протокол SSTP + PPP + MS‑CHAPv2 + crypto binding (ядро, с тестами).
- ✅ Системная интеграция VPN (меню‑бар + System Settings), Keychain для пароля.
- ⚠️ Аутентификация: **MS‑CHAPv2** (логин/пароль). EAP‑TLS/клиентский сертификат —
  задел в `TrustMode`/HLAK есть, но PPP‑EAP не реализован.
- ⚠️ MPPE‑шифрование данных не используется (TLS уже шифрует; SSTP так и работает),
  но MPPE‑ключи выводятся — они нужны для HLAK crypto binding.
- ⚠️ IPv6 в туннеле не настраивается (только IPv4); при необходимости добавить
  IPv6CP + `NEIPv6Settings`.
- 🔜 Авто‑reconnect при смене сети/сна — точка расширения в `PacketTunnelProvider`.

Подпись/нотаризация для распространения вне App Store: Developer ID + `notarytool`.
