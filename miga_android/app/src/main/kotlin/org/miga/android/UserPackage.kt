package org.miga.android

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonPrimitive
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import org.miga.core.DomainNames
import org.miga.core.Ipv4Interval
import java.io.InputStream
import java.util.UUID

internal data class SharedServer(
    val id: String, val name: String, val host: String, val first: Int, val last: Int,
    val apps: List<String>, val ipv4: List<String>, val domains: List<String>, val invitation: String?,
    val routesOnly: Boolean = false,
)
internal data class SharedRouting(val primary: String, val split: Boolean)
internal data class SharedAndroidSettings(val theme: ThemeChoice, val strictFullMode: Boolean? = null)
internal data class UserPackage(val servers: List<SharedServer>, val platform: String,
    val routing: SharedRouting?, val legacy: Boolean = false, val settings: SharedAndroidSettings? = null,
    val firstDomainWins: Boolean = false)

internal object UserPackageCodec {
    const val MAX_BYTES = 1_048_576

    fun read(input: InputStream): UserPackage = parse(readText(input))

    fun readText(input: InputStream): String {
        val buffer = ByteArray(MAX_BYTES + 1)
        var size = 0
        while (size < buffer.size) {
            val count = input.read(buffer, size, buffer.size - size)
            if (count < 0) break
            size += count
        }
        require(size <= MAX_BYTES) { "Файл больше 1 МиБ" }
        return buffer.decodeToString(endIndex = size, throwOnInvalidSequence = true).removePrefix("\uFEFF").trim()
    }

    fun parse(raw: String): UserPackage {
        if (protocols.recognizes(raw)) {
            val qr = checkedInvitation(raw)
            val id = UUID.nameUUIDFromBytes("${protocols.provider(raw).prefix.dropLast(1)}/${qr.address}/${qr.firstPort}/${qr.lastPort}".toByteArray()).toString()
            return UserPackage(listOf(SharedServer(id, qr.address, qr.address, qr.firstPort, qr.lastPort,
                emptyList(), emptyList(), emptyList(), raw)), "android", null, legacy = true)
        }
        try {
            val root = strictObject(raw)
            val version = root.getAsJsonPrimitive("version").also { require(it.isNumber) }.asInt
            require(root.string("format") == "miga-user" && version in 1..3)
            val fields = setOf("format", "version", "platform", "servers")
            if (version == 3) {
                root.fields(fields + "domain_priority", setOf("routing", "settings"))
                require(root.string("domain_priority") == "specific")
            } else root.fields(fields, if (version == 2) setOf("routing", "settings") else setOf("routing"))
            val platform = root.string("platform")
            require(platform in setOf("android", "windows"))
            val settings = root.getAsJsonObject("settings")?.let { values ->
                val theme = ThemeChoice.entries.single { it.name.equals(values.string("theme"), true) }
                if (platform == "windows") {
                    values.fields(setOf("theme", "mss", "log", "dns"))
                    require(values.getAsJsonPrimitive("mss").isNumber && values["mss"].asInt in 1..65535)
                    values.boolean("dns")
                    require(values.string("log") in setOf("none", "error", "warning", "info", "debug"))
                    SharedAndroidSettings(theme)
                } else {
                    values.fields(setOf("theme", "strict_full_mode"))
                    SharedAndroidSettings(theme, values.boolean("strict_full_mode"))
                }
            }
            val rows = root.getAsJsonArray("servers")
            require(rows.size() <= 100 && (rows.size() > 0 || settings != null))
            val servers = rows.map { item ->
                val row = item.asJsonObject
                row.fields(setOf("id","name","host","ports","apps","ipv4","domains"),
                    (if (version >= 2) setOf("invitation", "routes_only") else setOf("invitation")) +
                        (if (platform == "windows") setOf("child_apps") else emptySet()))
                val id = row.string("id")
                require(UUID.fromString(id).toString() == id)
                val name = row.string("name")
                require(name.isNotBlank() && name.length <= 80 && name.none(Char::isISOControl))
                val ports = row.getAsJsonArray("ports")
                require(ports.size() == 2 && ports.all { it.isJsonPrimitive && it.asJsonPrimitive.isNumber })
                val (host, first, last) = SessionValidator.endpoint(row.string("host"), ports[0].toString(), ports[1].toString())
                require((version >= 2 || first >= 1024) && host == row.string("host"))
                val invitation = if (row.has("invitation")) row.string("invitation") else null
                invitation?.let { val qr = checkedInvitation(it)
                    require(qr.address == host && qr.firstPort == first && qr.lastPort == last) }
                val apps = row.strings("apps")
                require(apps.all { it.isNotBlank() && it.length <= 255 && it.none(Char::isISOControl) })
                val routesOnly = row.has("routes_only") && row.boolean("routes_only")
                require(!routesOnly || invitation == null)
                SharedServer(id, name, host, first, last, apps, row.strings("ipv4").map(Ipv4Interval::normalize),
                    row.strings("domains").map(DomainNames::pattern), invitation, routesOnly)
            }
            require(servers.sumOf { it.apps.size } <= 1000 && servers.sumOf { it.ipv4.size } <= 1000 &&
                servers.sumOf { it.domains.size } <= 1000)
            val profiles = servers.map { ServerProfile(it.id, it.name, it.host, it.first, it.last, it.id) }
            SettingsCodec.validate(SavedSettings(profiles = profiles))
            for ((index, server) in servers.withIndex()) {
                require(server.apps.distinct().size == server.apps.size)
                require(server.ipv4.distinctBy(Ipv4Interval::parse).size == server.ipv4.size)
                SettingsCodec.validate(SavedSettings(profiles = listOf(profiles[index]),
                    assignments = if (platform == "android") server.apps.associateWith { server.id } else emptyMap(),
                    ipv4Rules = server.ipv4.map { SavedIpv4Rule(newId(), server.id, it) },
                    domainRules = server.domains.map { SavedDomainRule(newId(), server.id, it) }))
            }
            val routing = root.get("routing")?.asJsonObject?.let {
                it.fields(setOf("primary","split"))
                require(it.getAsJsonPrimitive("split").isBoolean)
                SharedRouting(it.string("primary"), it["split"].asBoolean).also { r -> require(servers.any { it.id == r.primary }) }
            }
            return UserPackage(servers, platform, routing, settings = settings, firstDomainWins = version < 3 && hasDomainExceptions(servers))
        } catch (_: Exception) {
            throw IllegalArgumentException("Некорректный или неподдерживаемый пользовательский пакет MIGA")
        }
    }

    private fun hasDomainExceptions(servers: List<SharedServer>): Boolean {
        val owners = servers.flatMap { server -> server.domains.map { it to server.id } }.toMap()
        for ((domain, owner) in owners) {
            forEachParentWildcard(domain) { parent ->
                if (parent in owners && owners[parent] != owner) return true
            }
        }
        return false
    }

    fun encode(pack: UserPackage): ByteArray {
        val root = JsonObject().apply {
            addProperty("format", "miga-user")
            if (!pack.firstDomainWins && hasDomainExceptions(pack.servers)) {
                addProperty("version", 3)
                addProperty("domain_priority", "specific")
            } else addProperty("version", if (pack.settings != null || pack.servers.any { it.routesOnly || it.first < 1024 }) 2 else 1)
            addProperty("platform", pack.platform)
            add("servers", JsonArray().apply { pack.servers.forEach { s -> add(JsonObject().apply {
                addProperty("id", s.id); addProperty("name", s.name); addProperty("host", s.host)
                add("ports", JsonArray().apply { add(s.first); add(s.last) })
                add("apps", array(s.apps)); add("ipv4", array(s.ipv4)); add("domains", array(s.domains))
                s.invitation?.let { addProperty("invitation", it) }
                if (s.routesOnly) addProperty("routes_only", true)
            }) } })
            pack.routing?.let { add("routing", JsonObject().apply { addProperty("primary", it.primary); addProperty("split", it.split) }) }
            pack.settings?.let { settings -> add("settings", JsonObject().apply {
                addProperty("theme", settings.theme.name.lowercase().replaceFirstChar { it.uppercase() })
                addProperty("strict_full_mode", requireNotNull(settings.strictFullMode))
            }) }
        }
        return root.toString().toByteArray().also { require(it.size <= MAX_BYTES) { "Пакет превышает 1 МиБ" } }
    }

    internal fun strictObject(text: String): JsonObject = JsonReader(text.reader()).use { reader ->
        reader.strictness = Strictness.STRICT
        val obj = readValue(reader, 0).asJsonObject
        require(reader.peek() == JsonToken.END_DOCUMENT)
        obj
    }

    private fun checkedInvitation(text: String): ServerQr {
        val qr = parseServerQr(text)
        protocols.provider(text).validatePackage(text)
        return qr
    }

    private fun array(values: List<String>) = JsonArray().apply { values.forEach { add(it) } }
    private fun JsonObject.fields(required: Set<String>, optional: Set<String> = emptySet()) {
        require(keySet().containsAll(required) && keySet().all { it in required || it in optional })
    }
    private fun JsonObject.string(key: String) = getAsJsonPrimitive(key).also { require(it.isString) }.asString
    private fun JsonObject.boolean(key: String) = getAsJsonPrimitive(key).also { require(it.isBoolean) }.asBoolean
    private fun JsonObject.strings(key: String) = getAsJsonArray(key).also { require(it.size() <= 1000) }.map {
        require(it.isJsonPrimitive && it.asJsonPrimitive.isString); it.asString
    }

    private fun readValue(reader: JsonReader, depth: Int): JsonElement {
        require(depth <= 5)
        return when (reader.peek()) {
            JsonToken.BEGIN_OBJECT -> JsonObject().apply {
                reader.beginObject()
                while (reader.hasNext()) {
                    val key = reader.nextName()
                    require(size() < 12 && !has(key))
                    add(key, readValue(reader, depth + 1))
                }
                reader.endObject()
            }
            JsonToken.BEGIN_ARRAY -> JsonArray().apply {
                reader.beginArray()
                while (reader.hasNext()) { require(size() < 1000); add(readValue(reader, depth + 1)) }
                reader.endArray()
            }
            JsonToken.STRING -> JsonPrimitive(reader.nextString())
            JsonToken.NUMBER -> JsonPrimitive(reader.nextString().toInt())
            JsonToken.BOOLEAN -> JsonPrimitive(reader.nextBoolean())
            else -> throw IllegalArgumentException()
        }
    }
}

internal fun newId(): String = UUID.randomUUID().toString()
