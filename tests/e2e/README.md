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
| Android и Linux | IPv4 и IPv6 в одной VPN-сессии, TCP, UDP, DNS A и AAAA, NAT44 и NAT66 на изолированной ВМ | `dualstack.py` |
| Windows и Linux | IPv4 и IPv6 через WinDivert, прямой UDP между ВМ, режимы split и full, перезапуск службы, NAT44 и NAT66 | `windows_dualstack.py` |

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

## IPv4 и IPv6 через Android VPN по USB

Для этого сценария достаточно телефона с ADB и одноразовой Linux-ВМ. На ПК нужны Python 3.9+, OpenSSH и обычное окружение сборки Android. На ВМ нужны Python 3.9+, iproute2, iptables и ip6tables с NAT, /dev/net/tun, поддержка сетевых пространств имён и SSH с пробросом портов. Используйте root только на изолированном стенде. Заранее проверьте и сохраните ключ SSH-хоста. Освободите TCP 42618 на телефоне и в ВМ.

Укажите путь к совместимому с ВМ бинарнику сервера из текущей ветки в `$server`, серийный номер устройства в `$serial`, SSH-адрес стенда в `$target`. Сборка при доступном устройстве обновляет Device Checks и запускает проверки SOCKS. Для нового стенда установите три тестовых пакета. Во время прогона тестовое приложение заменит активный VPN пользователя Android.

```powershell
$env:ANDROID_SERIAL = $serial
$apkDir = ./tests/e2e/build-android.ps1 -ServerBinary $server | Select-Object -Last 1
adb -s $serial install -r -t "$apkDir/app-debug.apk"
adb -s $serial install -r -t "$apkDir/app-debug-androidTest.apk"
adb -s $serial install -r -t "$apkDir/devicechecks-debug.apk"
adb -s $serial shell cmd appops set --user 0 org.miga.android.e2e ACTIVATE_VPN allow
python -B tests/e2e/dualstack.py --server $server --host $target --serial $serial
```

Для нестандартного SSH-порта, отдельного ключа и файла доверенных хостов используйте `--ssh-port`, `--identity` и `--known-hosts`. Для повторного прогона достаточно последней команды.

Сценарий создаёт временные пространства имён для MIGA и узла с эхо-сервисами и DNS. Одноразовое приглашение поступает по защищённому каналу. Внешние датаграммы MIGA передаются по USB через ADB и SSH. Внутри работают Android VpnService, Linux TUN, маршрутизация и NAT обеих версий IP. Проверка не требует публичного IPv6 и не измеряет потери во внешней UDP-сети.

Device Checks проверяет адреса и маршруты VPN, затем отправляет по IPv4 и IPv6 UDP на 48 и 1200 байт без повторов и TCP на 4096 байт. DNS-запросы A и AAAA для одноразовых имён в зоне `.test` идут по IPv4. Телефон сверяет ответы побайтно, включая исходный DNS ID. Linux проверяет адрес отправителя после NAT. Сценарий сверяет SHA-256 запросов с обеих сторон, исключая только заменяемый в туннеле DNS ID. Для успеха нужны все восемь совпадений без дубликатов, остановка VPN и завершение стенда.

После тестов на выделенном устройстве удалите временные пакеты и восстановите прежнее подключение в обычной MIGA. Device Checks остаётся для штатных проверок.

```powershell
adb -s $serial uninstall org.miga.android.e2e.test
adb -s $serial uninstall org.miga.android.e2e
```

## Windows

На чистой Windows-ВМ запустите Windows PowerShell 5.1 или PowerShell 7 от администратора. Укажите итоговый MSI и приглашение, выданное Linux-тестом. Каталог `$work` должен ещё не существовать. Установка MSI и запуск WinDivert выполняются внутри этой ВМ.

```powershell
./tests/e2e/windows.ps1 -Msi $msi -Invitation "$inviteDir/windows.miga" -EchoAddress $echoIp -EchoPort $echoPort -Workspace $work
```

## IPv4 и IPv6 через WinDivert в VirtualBox

Запускайте `windows_dualstack.py` с хоста. Нужны PowerShell 7, Python 3.9+, OpenSSH, запущенные Windows- и Linux-ВМ с общей внутренней сетью VirtualBox. Весь трафик между ними идёт по этой сети. В Linux нужны те же зависимости, что для Android, и поддержка ipvlan. Укажите в `--interface` поднятый внутренний интерфейс Linux. Внешний адаптер Linux нужен только для SSH с хоста.

В тестовой Windows-ВМ установите MSI текущей ветки в стандартный каталог. Оставьте службу MigaClient запущенной, туннель остановленным, а Agent закрытым. Отключите кабель внешнего адаптера ВМ. Должен остаться один активный адаптер с отключённым DHCP IPv4 и включённым IPv6. Получите его номер через `Get-NetAdapter` в гостевой ОС. Нужны Guest Additions и локальный помощник `Invoke-MigaGuest.ps1`, который вызывает `VBoxManage guestcontrol` от администратора гостевой ОС. Интерфейс помощника включает параметры `-Vm`, `-Operation run|copyto`, `-GuestArguments string[]`. Храните учётные данные гостя вне репозитория.

```powershell
python -B tests/e2e/windows_dualstack.py --server $server --host $target --ssh-port $port --identity $key --known-hosts $knownHosts --interface $linuxInterface --guest-control $helper --vm $vm --index $ifIndex
```

В `$server` передайте Linux-бинарник из той же ветки, в `$target` — SSH-адрес одноразового стенда с правами root. Сценарий создаёт новую сессию с одноразовым приглашением и временные адреса в сетях `192.0.2.128/30` и `2001:db8:18:3::/64`. В Linux прямой транзит с внутреннего интерфейса запрещён. До подключения и после отключения TCP и UDP обеих версий IP должны быть недоступны напрямую.

В раздельном режиме проверяются статические правила IPv4 и IPv6 и доменное правило `*.issue18.test` при выключенном синтетическом DNS. Затем сценарий переключает службу в полный режим без перезапуска и повторяет проверку после перезапуска службы. В каждом из трёх этапов сверяются хэш применённой конфигурации и PID службы. По каждому семейству выполняются однократные UDP-запросы на 48 и 1200 байт и обмен TCP на 4096 байт, затем DNS A и AAAA через IPv4. Успех требует всех 24 ответов, точного совпадения SHA-256 запросов на Windows и за NAT44/NAT66, отсутствия дубликатов и завершения очистки.

Сценарий сохраняет прежний файл конфигурации, возвращает его после прогона, удаляет тестовый профиль, адреса и маршруты. MSI остаётся установленным. Публичная доступность IPv6 этим стендом не проверяется.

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
