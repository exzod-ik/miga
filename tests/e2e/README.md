# Сквозные тесты MIGA

Запускайте проверки на одноразовом стенде с Linux x86-64, чистой Windows-ВМ и тестовым Android-устройством или эмулятором. Для установки и тестов с TUN нужны права администратора. Используйте синтетические приглашения и SSH-учётные данные только этого стенда.

| Платформа | Сквозная проверка | Вход |
| --- | --- | --- |
| Android и Linux | Первое доверие SSH-ключу, отказ при другом ключе и пароле, повторная проверка службы через экран VPS без окна входа, загрузка Linux-комплекта, запуск MIGA, выдача приглашения, применение и удаление профиля | `android.ps1 -Suite provision` |
| Android и Linux | Отказ при установке с IPv4, который отсутствует на интерфейсах сервера | `android.ps1 -Suite reject-unreachable-bind` |
| Linux | Установка из Android APK или проверка уже установленного Android-комплекта, права файлов, автозапуск, стабильный PID, TUN, UDP, интерфейс администрирования, повторная выдача приглашений, отзыв доступа и сохранение настроек после перезапуска | `linux.py` |
| Linux | Обновление установленной службы штатным скриптом, повторная проверка готовности и сохранности клиентов | `linux.py --update` |
| Windows и Linux | Установка MSI, регистрация службы и наличие Agent, импорт и экспорт DPAPI-профиля, TCP/UDP через WinDivert, раздельный и полный режимы, горячая смена режима, повторный запуск, остановка и удаление MSI | `windows.ps1` |
| Android и Linux | Реальные VpnService, TUN и TCP/UDP в маршрутизации по приложениям, статическим правилам IPv4 и в полном режиме, остановка между режимами | `android.ps1 -Suite transport` |

Тест с неназначенным IPv4 проверяет, что установка завершается ошибкой и служба остаётся неактивной. Запускайте его на чистой Linux-ВМ.

## Топология для VPN-трафика

У Linux-сервера должен быть тестовый IPv4, который клиент принимает как публичный и который действительно назначен интерфейсу сервера. Узел echo должен быть доступен Linux-серверу, а Windows и Android должны достигать его только по туннелю. Используйте изолированные сети и тестовые адреса стенда. Адрес echo должен проходить фильтр публичного IPv4 клиента и отличаться от адреса MIGA-сервера. Тест отправляет одноразовые сообщения и сравнивает все байты ответа. До запуска VPN и после остановки ответ от echo считается ошибкой стенда.

```sh
python3 -B tests/e2e/echo.py "$ECHO_ADDRESS" "$ECHO_PORT"
```

При проверке DNS настройте на стенде имя из зоны `.test`, которое разрешается в адрес echo. Передайте его в `-DnsName` для Windows и `dnsName` в Android JSON. Успех требует обмена через туннель по имени.

## Android и установка Linux

Соберите два APK с отдельным идентификатором `org.miga.android.e2e`. В обоих сценариях управления используйте чистую одноразовую Linux-ВМ с SSH и учётной записью, у которой есть `sudo -n`. SHA‑256 SSH-ключа задаётся по данным консоли тестовой машины. На Android выберите русский язык для проверки экранов и оставьте устройство разблокированным.

```powershell
./tests/e2e/build-android.ps1 -ServerBinary 'Build/miga_server/bin/x64/Release/miga_server'
adb -s $serial install --user $testUser "$apkDir/app-debug.apk"
adb -s $serial install --user $testUser -t "$apkDir/app-debug-androidTest.apk"
./tests/e2e/android.ps1 -Adb adb -Serial $serial -AndroidUser $testUser -Config $provisionJson -Suite provision
```

`$apkDir` содержит выведенный командой сборки каталог. JSON для установки хранится вне Git и содержит `sshHost`, `sshPort`, `sshUser`, `sshPassword`, `sshFingerprint` и `serverAddress`. Для теста отказа поле `serverAddress` указывает на неназначенный IP в изолированной сети.

На Linux запустите следующую команду с тем же тестовым APK. Каталог приглашений должен ещё не существовать. Если установку выполняет сам Linux-тест, опустите флаг `--installed-by-android`.

```sh
sudo python3 -B tests/e2e/linux.py "$APK" "$SERVER_ADDRESS" "$INVITATION_DIR" --installed-by-android --update
```

В каталоге приглашений появятся `windows.miga` и `android.miga`. Передайте их по каналу стенда и удалите вместе с одноразовыми ВМ после прогона. Сценарий обновления использует тот же комплект и проверяет обновление текущей версии. Миграции старых версий и откат покрывает существующий Linux-набор.

Для Android-транспорта разрешите системное VPN-согласие тестовому пакету. На выделенном устройстве это можно сделать командой ADB. JSON транспорта содержит `echoAddress`, `echoPort` и, если настроен DNS, `dnsName`.

Для стенда с UDP-переадресацией добавьте `transportAddress` с IPv4 доступного телефону входа. Тестовый пакет использует этот адрес для UDP-сокетов, сохраняя ключ и диапазон портов из приглашения. Windows-ВМ может обращаться к адресу из приглашения по отдельному внутреннему сегменту.

```powershell
adb -s $serial shell cmd appops set --user $testUser org.miga.android.e2e ACTIVATE_VPN allow
./tests/e2e/android.ps1 -Adb adb -Serial $serial -AndroidUser $testUser -Config $transportJson -Suite transport -Invitation "$inviteDir/android.miga"
```

## Windows

На чистой Windows-ВМ запустите Windows PowerShell 5.1 или PowerShell 7 от администратора. Укажите итоговый MSI и приглашение, выданное Linux-тестом. Каталог `$work` должен ещё не существовать. Установка MSI и запуск WinDivert выполняются внутри этой ВМ.

```powershell
./tests/e2e/windows.ps1 -Msi $msi -Invitation "$inviteDir/windows.miga" -EchoAddress $echoIp -EchoPort $echoPort -Workspace $work
```

## Поддерживающие регрессии

Запускайте соответствующую группу на её платформе. Windows C++ требует x64 Developer Command Prompt, а WPF-проверка открытия файла требует интерактивного сеанса. Windows-тест с имитацией NTP требует свободного UDP-порта 123 в тестовой ВМ. Для Linux C++ нужны зависимости из [описания тестов сервера](../../miga_server/tests/README.md) и права на настройку сетевых буферов. Запускайте протокольные тесты в отдельном сетевом пространстве имён с включённым loopback, если в Debian-ВМ уже работает MIGA. Android-группе нужен локальный кэш Gradle.

```text
python -B tests/e2e/regression.py windows android
python3 -B tests/e2e/regression.py linux android
```

Проверки административного CLI принимают путь к собранному Linux-серверу. Проверку автономного изменения настроек запускайте от root в одноразовой Linux-ВМ. Скрипт создаёт отдельное пространство имён монтирования.

```sh
python3 -B miga_server/tests/DeviceIssuanceTests.py "$SERVER_BINARY"
sudo env MIGA_TEST_SERVER_BINARY="$SERVER_BINARY" python3 -B miga_server/tests/ControlPortsOfflineSettingsTests.py
```

Эти группы добавляют проверки импорта и миграции конфигурации, интерфейсов Agent, пакетов настроек, очередей, DNS и маршрутизации, совместимости протокола, отката, диагностики и нагрузки. Камера и QR, мобильная сеть, смена физического интерфейса на телефоне, внешние диагностические сервисы и обновление через Google Play требуют отдельных стендов.
