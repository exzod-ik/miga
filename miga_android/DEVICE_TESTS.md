# Проверки на Android-устройстве

USB-подключение проверено 2026-11-14: TECNO CM7, Android 16 / API 36, arm64-v8a, страницы 4096 байт. ADB показывает состояние device. Уже установлена org.miga.android версии 1.0.1 (versionCode 2); установленные данные и приложение не изменялись.

## При сборке APK

Перед упаковкой Debug и Release для `:app` Gradle запускает `:devicechecks:directTest` один раз за сборку. Задача собирает MIGA Device Checks из текущего кода, устанавливает или обновляет только `org.miga.android.devicechecks` и запускает набор `direct`. Установка основной MIGA и перезапуск VPN не требуются. Для отдельного прогона с обновлением тестового пакета выполните `gradlew.bat :devicechecks:directTest --offline`.

Разрешите отладку по USB на телефоне. Если подключено несколько устройств, перед сборкой задайте в PowerShell `$env:ANDROID_SERIAL = '<серийный номер из adb devices>'`. Без доступного телефона или при неоднозначном выборе сборка продолжится с предупреждением `14 LocalDirectSocks tests NOT RUN`. Ошибка установки, тайм-аут, неполный прогон или падение теста останавливают сборку.

На Windows задача `:core:test` выполняет остальные тесты ядра. Для диагностики Windows можно явно вернуть эти три класса в локальный прогон командой `gradlew.bat :core:test -PmigaDirectJvm=true --tests "org.miga.core.LocalDirectSocks*"`.

## Подготовленные проверки

Тестовый APK собирается на компьютере командой `gradlew.bat :devicechecks:assembleDebug --offline`. Артефакт: ../Build/android/devicechecks/outputs/apk/debug/devicechecks-debug.apk. Пакет org.miga.android.devicechecks содержит собственный код, JNI и instrumentation, нацеленный только на себя; разрешение INTERNET нужно для локальных сокетов. Основная org.miga.android не запускается и не обновляется.

На TECNO длительный тестовый процесс без Activity попадал в do_freezer_trap; флаг Android isFrozen при этом оставался false. Во время теста CheckActivity будит экран и показывает только окно проверки поверх экрана блокировки. Телефон остаётся заблокированным, окно не попадает в недавние приложения. Глобальные настройки питания не меняются.

Режим `direct` использует три класса LocalDirectSocks из core/src/test/kotlin, всего 14 тестов. Gradle копирует выбранные исходники в ../Build/.work/<run>/devicechecks/generated/checks; править копии не следует. Режим не открывает VPS, не поднимает VPN и использует только loopback телефона:

- TCP: двусторонняя передача, активная загрузка/отдача дольше idle-тайм-аута, продолжение загрузки после shutdownOutput, завершение полностью неактивного соединения.
- Зависшая запись: истечение idle-тайм-аута при половинном закрытии и при двух заблокированных направлениях, освобождение единственного слота, завершение потоков при Stop.
- IPv6 через SOCKS5 проверяется для TCP и UDP на `::1` с полным 16-байтным адресом в запросе и ответе UDP.
- UDP: SOCKS5 UDP ASSOCIATE, запрос и ответ через несоединённый сокет, закрытие ассоциации.
- Ограничения: лимит сессий, завершение активных и ожидающих соединений, отказ новых подключений после Stop.

Режим `native` отдельно проверяет загрузку HEV и miga-v2 JNI. Он не доказывает работу VPN или настоящего туннеля.

## Запуск отдельного пакета

Для ручного запуска через `am instrument` достаточно уже установленного пакета `org.miga.android.devicechecks`. Этот способ не обновляет тестовый APK.

Команды для самостоятельного прогона установленного тестового пакета:

```powershell
adb -d shell am instrument -w -r -e suite direct org.miga.android.devicechecks/org.miga.android.NativeLoadInstrumentation
adb -d shell am instrument -w -r -e suite native org.miga.android.devicechecks/org.miga.android.NativeLoadInstrumentation
```

Для direct ожидаются tests=14, failures=0, ignored=0 и INSTRUMENTATION_CODE=-1. Для native ожидаются nativeLoad=ok и INSTRUMENTATION_CODE=-1. Ошибки JUnit возвращаются в details со стеком. Сохранить весь вывод, а не только код процесса adb. Если выполнение прервано, итог отсутствует или тестов меньше 14, прогон не считать успешным. Windows-службы и AdGuard для этих проверок останавливать не требуется.

## Следующий этап

После отдельных разрешений на установку и запуск VPN: проверить DIRECT через настоящие TUN/HEV и защищённые сокеты, затем TCP/UDP через совместимый сервер v2, смену Wi-Fi/мобильной сети, Stop/повторный старт и работу при выключенном экране. Для каждого сценария зафиксировать направление, счётчики и фактический ответ. Сейчас эти проверки только запланированы; VPS и настройки телефона не менялись.

## Результат 2026-11-14

На TECNO CM7 / Android 16 общий прогон direct завершился: tests=13, failures=0, ignored=0, elapsedMillis=13071, INSTRUMENTATION_CODE=-1. Отдельные запуски каждого из 13 тестов также прошли. JNI: nativeLoad=ok, INSTRUMENTATION_CODE=-1. Отчёты: Artifacts/previous-builds/android-v2/phone-direct-foreground.txt, phone-jni-results.txt и phone-individual/results.json.

Установлен только org.miga.android.devicechecks. Метаданные кода, UID, версии и времени установки org.miga.android до и после совпадают; её настройки не читались и не изменялись. Обработка DIRECT/SOCKS и ожидания тестов не менялись. Это подтверждает проверенные сценарии на устройстве, но не объясняет точную причину сбоев loopback на Windows и не проверяет полный путь TUN/HEV или соединение с VPS.
