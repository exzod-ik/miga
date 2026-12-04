package org.miga.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

internal data class PortUpdate(
    val host: String, val key: String, val oldFirst: Int, val oldLast: Int,
    val first: Int, val last: Int,
) {
    fun matches(invitation: ServerQr): Boolean =
        invitation.address == host && invitation.publicKey == key &&
            invitation.firstPort == oldFirst && invitation.lastPort == oldLast

    fun apply(invitation: ServerQr): InvitationSecret {
        require(matches(invitation)) { "Пакет относится к другому профилю или диапазону" }
        val old = JSONObject(Base64.getUrlDecoder().decode(invitation.invitation.substring(6)).decodeToString())
        old.put("ports", JSONArray(listOf(first, last)))
        val replacement = "miga2:" + Base64.getUrlEncoder().withoutPadding().encodeToString(old.toString().encodeToByteArray())
        val validated = parseServerQr(replacement)
        require(validated.clientId == invitation.clientId && validated.publicKey == invitation.publicKey)
        return InvitationSecret(replacement)
    }

    companion object {
        fun parse(text: String): PortUpdate {
            require(text.length in 2..4096)
            val root = JSONObject(text)
            require(root.keys().asSequence().toSet() == setOf("version", "host", "server_key", "old_ports", "new_ports", "proof"))
            require(root.get("version") == 2)
            val old = root.getJSONArray("old_ports")
            val new = root.getJSONArray("new_ports")
            require(old.length() == 2 && new.length() == 2 && (0..1).all { old.get(it) is Int && new.get(it) is Int })
            val host = root.getString("host")
            val first = new.getInt(0)
            val last = new.getInt(1)
            val oldFirst = old.getInt(0)
            val oldLast = old.getInt(1)
            require(first in 1024..65535 && last in first..65535 && oldFirst in 1024..65535 && oldLast in oldFirst..65535)
            SessionValidator.endpoint(host, first.toString(), last.toString())
            val key = root.getString("server_key")
            val proof = root.getString("proof")
            val keyBytes = decodeCanonical(key, 32)
            val proofBytes = decodeCanonical(proof, 96)
            val message = listOf("MIGA-CONTROL-PORTS-UPDATE-2", host, key, "$oldFirst:$oldLast", "$first:$last")
                .joinToString("\n").encodeToByteArray()
            require(ProtocolV2Native.verifyControlPorts(keyBytes, message, proofBytes)) { "Подпись обновления портов не совпала" }
            return PortUpdate(host, key, oldFirst, oldLast, first, last)
        }

        private fun decodeCanonical(value: String, size: Int): ByteArray =
            Base64.getUrlDecoder().decode(value).also { bytes ->
                require(bytes.size == size && Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) == value)
            }
    }
}

internal enum class PortOperation { CHECK, APPLY, RECOVER }

internal sealed interface PortSnapshot {
    data class Loaded(
        val start: Int, val end: Int, val active: Boolean, val canchange: Boolean,
        val digest: String, val update: JSONObject?,
    ) : PortSnapshot

    data class Pending(val active: Boolean?, val hasBackup: Boolean) : PortSnapshot

    data class Failed(val message: String) : PortSnapshot
}

private val controlPortDigest = Regex("[a-fA-F0-9]{64}")

internal fun portSnapshot(reply: JSONObject?): PortSnapshot {
    if (reply == null) return PortSnapshot.Failed("VPS не вернул данные портов.")
    return when (reply.optString("status")) {
        "loaded" -> {
            val start = strictInt(reply, "start")
            val end = strictInt(reply, "end")
            val active = portActive(reply)
            val digest = reply.optString("digest")
            if (active == null || start == null || end == null ||
                start !in 1024..65535 || end !in start..65535 ||
                !controlPortDigest.matches(digest)) {
                PortSnapshot.Failed(
                    "Ответ VPS неполный: нет диапазона, состояния службы или отпечатка конфигурации. " +
                        "Прочитайте порты заново.")
            } else {
                PortSnapshot.Loaded(start, end, active, reply.optBoolean("canchange"),
                    digest, reply.optJSONObject("update"))
            }
        }
        "pending" -> PortSnapshot.Pending(
            portActive(reply),
            reply.optString("backup").isNotEmpty())
        "error" -> PortSnapshot.Failed(portFailureMessage(reply))
        else -> PortSnapshot.Failed("Неизвестный ответ VPS. Прочитайте порты заново.")
    }
}

internal sealed interface PortCheck {
    data class Accepted(val free: Int, val required: Int) : PortCheck
    data class Running(val free: Int, val required: Int) : PortCheck
    data class Rejected(val message: String) : PortCheck
}

private fun strictInt(reply: JSONObject, name: String): Int? {
    val value = reply.opt(name) ?: return null
    if (value !is Number) return null
    val number = value.toDouble()
    if (!number.isFinite() || number % 1.0 != 0.0 || number < 0 || number > Int.MAX_VALUE) return null
    return number.toInt()
}

internal fun portActive(reply: JSONObject): Boolean? = reply.opt("active") as? Boolean

internal fun portCheckResult(answer: JSONObject): PortCheck {
    val reply = answer.optJSONObject("reply")
    if (reply != null && reply.optString("status") == "error") {
        return PortCheck.Rejected(portFailureMessage(reply))
    }
    if (answer.optString("state") != "succeeded") {
        return PortCheck.Rejected("Проверка не пройдена: VPS не подтвердил успех.")
    }
    if (reply == null) return PortCheck.Rejected("Проверка не пройдена: VPS не вернул ответ.")
    if (reply.optString("status") != "checked") {
        return PortCheck.Rejected("Проверка не пройдена: неожиданный ответ VPS.")
    }
    val active = portActive(reply)
        ?: return PortCheck.Rejected("Проверка не пройдена: VPS не сообщил состояние службы.")
    val free = strictInt(reply, "free")
    val required = strictInt(reply, "required")
    if (free == null || required == null || required <= 0) {
        return PortCheck.Rejected("Проверка не пройдена: VPS не сообщил свободный резерв и требуемое число портов.")
    }
    if (free < required) return PortCheck.Rejected("Проверка не пройдена: свободно $free, требуется $required.")
    return if (active) PortCheck.Running(free, required) else PortCheck.Accepted(free, required)
}

internal fun portCheckMessage(result: PortCheck): String = when (result) {
    is PortCheck.Accepted -> "Свободно вне диапазона: ${result.free} · Требуется: ${result.required}"
    is PortCheck.Running -> "Свободно вне диапазона: ${result.free} · Требуется: ${result.required}. " +
        "Служба MIGA работает: сначала остановите её в «Действиях службы»."
    is PortCheck.Rejected -> result.message
}

internal fun portCheckAccepted(answer: JSONObject): Boolean =
    portCheckResult(answer) is PortCheck.Accepted

internal fun portOperationMessage(operation: PortOperation, answer: JSONObject): String? {
    if (operation == PortOperation.CHECK) return portCheckMessage(portCheckResult(answer))
    val reply = answer.optJSONObject("reply") ?: return null
    if (reply.optString("status") == "error") return portFailureMessage(reply)
    return when (operation) {
        PortOperation.APPLY -> when (reply.optString("status")) {
            "applied" -> "Диапазон UDP применён. Сохраните обновление портов и обновите доступы VPN."
            "rolled_back" -> "Новый диапазон не применён: прежний восстановлен."
            "rollback_failed" -> "Не удалось вернуть прежний диапазон. Не запускайте службу и проверьте VPS."
            "unchanged" -> "Диапазон не изменился."
            else -> null
        }
        PortOperation.RECOVER -> when (reply.optString("status")) {
            "rolled_back" -> "Порты восстановлены: возвращён прежний диапазон."
            "nothing_to_recover" -> "Незавершённого обновления портов нет."
            else -> null
        }
        PortOperation.CHECK -> null
    }
}

internal fun portFailureMessage(reply: JSONObject): String = when (reply.optString("reason")) {
    "conflict" -> {
        val ports = reply.optJSONArray("ports").portValues()
        val count = reply.optInt("count", ports.size)
        if (ports.isEmpty()) "Конфликтов портов: $count. Выберите другой диапазон."
        else {
            val extra = count - ports.size
            val more = if (extra > 0) " и ещё $extra" else ""
            "Заняты порты: ${ports.joinToString(", ")}$more. Всего конфликтов: $count. Выберите другой диапазон."
        }
    }
    "reserve" -> {
        val free = reply.optInt("free", -1)
        val required = reply.optInt("required", -1)
        if (free >= 0 && required >= 0)
            "Свободно вне диапазона: $free · Требуется: $required. Уменьшите диапазон."
        else "Недостаточно свободных портов для резерва. Уменьшите диапазон."
    }
    "stop_required" -> "Сначала остановите службу MIGA: «Действия службы» → «Остановить…». " +
        "Это отдельное действие, автоматически служба не останавливается."
    "stale" -> "Настройки портов на VPS изменились. Прочитайте порты заново."
    "range" -> "Недопустимый диапазон: порты 1024–65535, первый не больше последнего."
    "journal" -> "На VPS есть незавершённое обновление портов. Сначала восстановите порты."
    "service" -> "Служба MIGA не в ожидаемом состоянии. Проверьте её в «Действиях службы»."
    "protocol" -> "Сервер работает по другому протоколу. Обновите MIGA."
    "changed" -> "Настройки на VPS изменились во время операции. Прочитайте порты заново."
    "recovery_changed" -> "Конфигурация менялась после резервной копии. Проверьте журнал на VPS."
    "write" -> "Не удалось записать настройки портов. Проверьте права и журнал VPS."
    "preflight" -> "Не удалось выполнить операцию. Проверьте состояние VPS."
    "upgrade_required" -> "Сервер не поддерживает смену портов. Обновите MIGA."
    "retired_binary" -> "На VPS осталась прежняя версия службы. Завершите обновление."
    "lock" -> "Другое действие с портами уже выполняется. Повторите позже."
    "udp" -> "UDP-проверка не прошла."
    "interrupted" -> "Операция прервана. Прочитайте порты заново."
    "config" -> "Конфигурация портов на VPS некорректна."
    "identity" -> "Не удалось подтвердить идентичность сервера."
    else -> "Проверка не пройдена. Выберите другой диапазон."
}

private fun JSONArray?.portValues(): List<Int> {
    if (this == null) return emptyList()
    return (0 until length()).mapNotNull { index -> (opt(index) as? Number)?.toInt() }
}

internal fun probeDeviceUdp(context: Context, host: String, port: Int): Boolean {
    require(port in 1024..65535)
    val manager = context.getSystemService(ConnectivityManager::class.java)
    val network = manager.allNetworks.firstOrNull {
        val caps = manager.getNetworkCapabilities(it)
        caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    } ?: error("Нет доступной физической сети")
    val address = network.getAllByName(host).filterIsInstance<Inet4Address>().distinct().single()
    val original = ByteArray(24).also { SecureRandom().nextBytes(it) }
    "MIGAPNG1".encodeToByteArray().copyInto(original)
    DatagramSocket(null).use { udp ->
        network.bindSocket(udp)
        udp.connect(InetSocketAddress(address, port))
        udp.soTimeout = 6000
        udp.send(DatagramPacket(original, original.size))
        val reply = DatagramPacket(ByteArray(32), 32)
        udp.receive(reply)
        val expected = original.copyOf()
        "MIGAPNG2".encodeToByteArray().copyInto(expected)
        return reply.length == expected.size && reply.data.copyOf(reply.length).contentEquals(expected)
    }
}
