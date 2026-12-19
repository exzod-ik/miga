package org.miga.android

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.util.Base64
import java.util.UUID
import org.miga.core.Ipv4Interval
import org.miga.core.StaticIpv4Rule
import org.miga.core.StaticIpv4RuleSet
import org.miga.core.DomainNames
import org.miga.core.DomainRule
import org.miga.core.DomainRuleSet

data class ServerProfile(
    val id: String,
    val name: String,
    val address: String,
    val firstPort: Int,
    val lastPort: Int,
    val secretRef: String,
    val requiresInvitation: Boolean = false,
    val enabled: Boolean = true,
    val hiddenFromRoutes: Boolean = false,
)

enum class ProtocolLimit(val value: String, val transport: String) {
    Automatic("auto", "auto"), V30("3.0", "auto"), V21("2.1", "v2"), V20("2.0", "2.0")
}

enum class CaptureMode { ASSIGNED_APPS, PUBLIC_IPV4_RULES, FULL_PUBLIC_IPV4 }

data class SavedIpv4Rule(val id: String, val profileId: String, val expression: String)
data class SavedDomainRule(val id: String, val profileId: String, val pattern: String)

data class SavedSettings(
    val schemaVersion: Int = 13,
    val profiles: List<ServerProfile> = emptyList(),
    val activeProfileId: String? = null,
    val assignments: Map<String, String> = emptyMap(),
    val dnsProfileId: String? = null,
    val captureMode: CaptureMode = CaptureMode.ASSIGNED_APPS,
    val ipv4Rules: List<SavedIpv4Rule> = emptyList(),
    val domainRules: List<SavedDomainRule> = emptyList(),
    val full: FullPreferences = FullPreferences(),
    val library: RuleLibrary = RuleLibrary(),
    val protocolLimit: ProtocolLimit = ProtocolLimit.Automatic,
) {
    val vpnProfiles get() = profiles.filterNot { it.requiresInvitation }
    val routeProfiles get() = profiles.filterNot { it.hiddenFromRoutes }
    val enabledVpnProfiles get() = routeProfiles.filter { !it.requiresInvitation && it.enabled }
    val primaryVpnProfile get() = enabledVpnProfiles.let { available ->
        available.find { it.id == full.profileId } ?: available.find { it.id == activeProfileId } ?: available.firstOrNull()
    }
    val selectedPackages: Set<String> get() = assignments.keys + library.lists.flatMap { it.apps }
}

internal fun SavedSettings.sameRoutes(other: SavedSettings): Boolean =
    library == other.library && assignments == other.assignments &&
        ipv4Rules.map { it.profileId to Ipv4Interval.parse(it.expression) }.toSet() ==
        other.ipv4Rules.map { it.profileId to Ipv4Interval.parse(it.expression) }.toSet() &&
        domainRules.map { it.profileId to it.pattern }.toSet() == other.domainRules.map { it.profileId to it.pattern }.toSet()

internal fun SavedSettings.hasRoutingRules(directAvailable: Boolean): Boolean {
    return routeProfiles.any { profile -> activeLists(profile).any {
        it.apps.isNotEmpty() || directAvailable && (it.ips.isNotEmpty() || it.domains.isNotEmpty())
    } }
}

internal enum class FirstRuleAction { NONE, ASK, ENABLE }

internal fun SavedSettings.firstRuleAction(previous: SavedSettings, directAvailable: Boolean,
    offerSplit: Boolean, requestedProfile: String?): FirstRuleAction {
    if (!offerSplit || !full.enabled || !hasRoutingRules(directAvailable) || previous.hasRoutingRules(directAvailable))
        return FirstRuleAction.NONE
    return if (requestedProfile != null && requestedProfile == primaryVpnProfile?.id) FirstRuleAction.ENABLE
    else FirstRuleAction.ASK
}

internal fun ServerProfile.isHiddenInvitation() = hiddenFromRoutes && !enabled && !requiresInvitation

internal fun SavedSettings.removeConnections(ids: Set<String>): SavedSettings {
    if (ids.isEmpty()) return this
    val rules = libraryWithManualRules(profiles.filter { it.id in ids })
    return ids.fold(copy(library = rules)) { settings, id -> settings.withoutProfile(id) }
}

internal fun SavedSettings.withRoutesFrom(other: SavedSettings) = copy(library = other.library, assignments = other.assignments,
    ipv4Rules = other.ipv4Rules, domainRules = other.domainRules, dnsProfileId = other.dnsProfileId)

internal fun SavedSettings.withoutProfile(id: String): SavedSettings {
    val remaining = profiles.filterNot { it.id == id }
    val apps = assignments.filterValues { it != id }
    val ips = ipv4Rules.filterNot { it.profileId == id }
    val domains = domainRules.filterNot { it.profileId == id }
    val used = apps.values.toSet() + ips.map { it.profileId } + domains.map { it.profileId }
    val fallback = remaining.firstOrNull { !it.requiresInvitation }?.id ?: remaining.firstOrNull()?.id
    return copy(library = library.without(id), profiles = remaining, assignments = apps, ipv4Rules = ips, domainRules = domains,
        full = full.copy(profileId = if (full.profileId == id) null else full.profileId),
        activeProfileId = if (activeProfileId == id) fallback else activeProfileId,
        dnsProfileId = dnsProfileId?.takeIf { it in used } ?: used.sorted().firstOrNull())
}

data class InvitationSecret(val invitation: String)

data class FullPreferences(val enabled: Boolean = false, val profileId: String? = null, val strict: Boolean = false)

data class StoredSettings(val document: String?, val full: FullPreferences = FullPreferences(),
                          val theme: ThemeChoice = ThemeChoice.SYSTEM) {
    fun decode(): SavedSettings {
        val settings = SettingsCodec.decode(document)
        return settings.copy(full = full.copy(profileId = full.profileId?.takeIf { id -> settings.profiles.any { it.id == id } }))
    }
}

interface SettingsStore {
    suspend fun read(): StoredSettings
    suspend fun write(document: String, full: FullPreferences)
    suspend fun write(document: String, full: FullPreferences, theme: ThemeChoice?) = write(document, full)
}

interface SecretStore {
    suspend fun put(ref: String, keys: InvitationSecret)
    suspend fun get(ref: String): InvitationSecret
    suspend fun delete(ref: String)
}

class SettingsCorrupt(message: String) : Exception(message)
class SecretUnavailable : Exception("Saved keys are unavailable; enter them again")

/** A single versioned binary document in DataStore. Secret bytes never enter this codec. */
object SettingsCodec {
    fun encode(settings: SavedSettings): String {
        validate(settings)
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.writeInt(settings.schemaVersion)
            out.writeInt(settings.profiles.size)
            settings.profiles.forEach { profile ->
                out.writeUTF(profile.id)
                out.writeUTF(profile.name)
                out.writeUTF(profile.address)
                out.writeInt(profile.firstPort)
                out.writeInt(profile.lastPort)
                out.writeUTF(profile.secretRef)
                out.writeBoolean(profile.requiresInvitation)
                out.writeBoolean(profile.enabled)
                out.writeBoolean(profile.hiddenFromRoutes)
            }
            out.writeBoolean(settings.activeProfileId != null)
            settings.activeProfileId?.let(out::writeUTF)
            out.writeInt(settings.assignments.size)
            settings.assignments.toSortedMap().forEach { (name, id) -> out.writeUTF(name); out.writeUTF(id) }
            out.writeBoolean(settings.dnsProfileId != null)
            settings.dnsProfileId?.let(out::writeUTF)
            out.writeUTF(settings.captureMode.name)
            out.writeInt(settings.ipv4Rules.size)
            settings.ipv4Rules.forEach { rule ->
                out.writeUTF(rule.id)
                out.writeUTF(rule.profileId)
                out.writeUTF(rule.expression)
            }
            out.writeInt(settings.domainRules.size)
            settings.domainRules.forEach { rule ->
                out.writeUTF(rule.id); out.writeUTF(rule.profileId); out.writeUTF(rule.pattern)
            }
            settings.library.write(out)
            out.writeUTF(settings.protocolLimit.value)
        }
        require(bytes.size() <= 1_000_000) { "Настройки превышают допустимый размер" }
        return Base64.getEncoder().encodeToString(bytes.toByteArray())
    }

    fun decode(raw: String?): SavedSettings {
        if (raw == null) return SavedSettings()
        try {
            val bytes = Base64.getDecoder().decode(raw)
            if (bytes.size > 1_000_000) throw SettingsCorrupt("Settings are too large")
            val input = DataInputStream(ByteArrayInputStream(bytes))
            val version = input.readInt()
            if (version !in 1..13) throw SettingsCorrupt("Unsupported settings version $version; settings were kept")
            val count = input.readInt()
            if (count !in 0..100) throw SettingsCorrupt("Invalid profile count")
            var limit = ProtocolLimit.Automatic
            val profiles = List(count) {
                ServerProfile(input.readUTF(), input.readUTF(), input.readUTF(), input.readInt(), input.readInt(), input.readUTF(),
                    if (version >= 6) input.readBoolean() else version < 5, if (version >= 7) input.readBoolean() else true,
                    if (version >= 8) input.readBoolean() else false).also {
                    if (version == 10) when (input.readUTF()) {
                        "v2" -> limit = ProtocolLimit.V21
                        "auto", "3.0" -> Unit
                        else -> throw SettingsCorrupt("Invalid transport")
                    }
                }
            }
            val active = if (input.readBoolean()) input.readUTF() else null
            val selectedCount = input.readInt()
            if (selectedCount !in 0..1000) throw SettingsCorrupt("Invalid application count")
            val assignments = if (version == 1) {
                val packages = List(selectedCount) { input.readUTF() }
                if (packages.size != packages.toSet().size || (packages.isNotEmpty() && active == null))
                    throw SettingsCorrupt("Ambiguous legacy application selection")
                packages.associateWith { active!! }
            } else List(selectedCount) { input.readUTF() to input.readUTF() }.also { rows ->
                if (rows.map { it.first }.toSet().size != rows.size) throw SettingsCorrupt("Duplicate application assignment")
            }.toMap()
            val dns = if (version == 1) active?.takeIf { it in assignments.values }
                else if (input.readBoolean()) input.readUTF() else null
            val mode = if (version >= 3) CaptureMode.valueOf(input.readUTF()) else CaptureMode.ASSIGNED_APPS
            val rules = if (version >= 3) {
                val size = input.readInt()
                if (size !in 0..1000) throw SettingsCorrupt("Invalid IPv4 rule count")
                List(size) { SavedIpv4Rule(input.readUTF(), input.readUTF(), input.readUTF()) }
            } else emptyList()
            val domains = if (version >= 4) {
                val size = input.readInt()
                if (size !in 0..1000) throw SettingsCorrupt("Invalid domain rule count")
                List(size) { SavedDomainRule(input.readUTF(), input.readUTF(), input.readUTF()) }
            } else emptyList()
            val library = if (version >= 9) RuleLibrary.read(input, version) else RuleLibrary()
            if (version >= 11) {
                val value = input.readUTF()
                limit = ProtocolLimit.entries.singleOrNull { it.value == value } ?: throw SettingsCorrupt("Invalid protocol limit")
            }
            if (input.available() != 0) throw SettingsCorrupt("Invalid settings document")
            val profileIds = profiles.map { it.id }.toSet()
            require(rules.all { it.profileId in profileIds && UUID.fromString(it.id).toString() == it.id })
            require(domains.all { it.profileId in profileIds && UUID.fromString(it.id).toString() == it.id })
            require(rules.map { it.id }.distinct().size == rules.size && domains.map { it.id }.distinct().size == domains.size)
            val normalizedRules = rules.map { it.copy(expression = Ipv4Interval.normalize(it.expression)) }
                .distinctBy { Ipv4Interval.parse(it.expression) }
            val normalizedDomains = domains.map { it.copy(pattern = DomainNames.pattern(it.pattern)) }
                .distinctBy { it.pattern }
            val restored = SavedSettings(13, profiles, active, assignments, dns, mode, normalizedRules, normalizedDomains, library = library, protocolLimit = limit).also(::validate)
            return if (version < 12) restored.unified().also(::validate) else restored
        } catch (ex: SettingsCorrupt) {
            throw ex
        } catch (_: Exception) {
            throw SettingsCorrupt("Settings are damaged; existing data was kept")
        }
    }

    fun validate(settings: SavedSettings) {
        if (settings.schemaVersion != 13 || settings.captureMode == CaptureMode.FULL_PUBLIC_IPV4) throw SettingsCorrupt("Unsupported settings version; settings were kept")
        settings.library.validate(settings)
        if (settings.profiles.size > 100 || settings.profiles.map { it.id }.toSet().size != settings.profiles.size ||
            settings.profiles.map { it.secretRef }.toSet().size != settings.profiles.size) throw SettingsCorrupt("Invalid profiles")
        settings.profiles.forEach {
            if (it.hiddenFromRoutes && it.enabled) throw SettingsCorrupt("Invalid hidden profile")
            if (runCatching { UUID.fromString(it.id) }.getOrNull()?.toString() != it.id ||
                runCatching { UUID.fromString(it.secretRef) }.getOrNull()?.toString() != it.secretRef ||
                it.name.isBlank() || it.name.length > 80) throw SettingsCorrupt("Invalid profile identity or name")
            try { SessionValidator.endpoint(it.address, it.firstPort.toString(), it.lastPort.toString()) }
            catch (_: IllegalArgumentException) { throw SettingsCorrupt("Invalid server endpoint") }
        }
        if (settings.activeProfileId != null && settings.profiles.none { it.id == settings.activeProfileId })
            throw SettingsCorrupt("Active profile is missing")
        if (settings.assignments.size > 1000 || settings.assignments.keys.any { !it.matches(Regex("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+")) } ||
            settings.assignments.values.any { id -> settings.profiles.none { it.id == id } })
            throw SettingsCorrupt("Invalid application assignment")
        val used = settings.assignments.values.toSet() + settings.ipv4Rules.map { it.profileId } +
            settings.domainRules.map { it.profileId }
        // Legacy DNS selection is retained in the document format, but never selects a route.
        if (settings.ipv4Rules.size > 1000) throw SettingsCorrupt("Invalid IPv4 rule count")
        val parsed = try {
            settings.ipv4Rules.map { rule ->
                if (runCatching { UUID.fromString(rule.id) }.getOrNull()?.toString() != rule.id ||
                    settings.profiles.none { it.id == rule.profileId }) throw IllegalArgumentException()
                val interval = Ipv4Interval.parse(rule.expression)
                if (Ipv4Interval.normalize(rule.expression) != rule.expression) throw IllegalArgumentException()
                StaticIpv4Rule(rule.id, rule.profileId, interval)
            }
        } catch (_: IllegalArgumentException) { throw SettingsCorrupt("Invalid IPv4 rule") }
        if (parsed.map { it.interval }.distinct().size != parsed.size) throw SettingsCorrupt("Duplicate IPv4 assignment")
        try { StaticIpv4RuleSet(parsed) }
        catch (_: IllegalArgumentException) { throw SettingsCorrupt("IPv4 rules for different profiles overlap") }
        if (settings.domainRules.size > 1000) throw SettingsCorrupt("Invalid domain rule count")
        val domains = try { settings.domainRules.map { rule ->
            if (runCatching { UUID.fromString(rule.id) }.getOrNull()?.toString() != rule.id ||
                settings.profiles.none { it.id == rule.profileId }) throw IllegalArgumentException()
            DomainRule(rule.id, rule.profileId, rule.pattern)
        } } catch (_: IllegalArgumentException) { throw SettingsCorrupt("Invalid domain rule") }
        try { DomainRuleSet(domains) }
        catch (_: IllegalArgumentException) { throw SettingsCorrupt("Domain rules overlap or are duplicated") }
    }
}

class SettingsRepository(
    private val settingsStore: SettingsStore,
    private val secretStore: SecretStore,
    private val isSessionActive: () -> Boolean,
) {
    private val mutex = Mutex()
    suspend fun load(): SavedSettings = mutex.withLock {
        val raw = settingsStore.read()
        val saved = raw.decode()
        val encoded = SettingsCodec.encode(saved)
        if (raw.document != null && raw.document != encoded) {
            requireDisconnected()
            currentCoroutineContext().ensureActive()
            withContext(NonCancellable) { settingsStore.write(encoded, saved.full) }
        }
        saved
    }

    private fun requireDisconnected() {
        check(!isSessionActive()) { "Disconnect the tunnel before changing settings" }
    }

    suspend fun saveProfile(id: String?, name: String, address: String, first: String, last: String,
                            replacement: InvitationSecret?, firstInvitation: Boolean = false,
                            deviceRequest: String? = null, expectedSecretRef: String? = null,
                            allowDuringSession: Boolean = false, hiddenAdmin: Boolean = false,
                            commitFirst: Boolean = false): SavedSettings = mutex.withLock {
        require(!hiddenAdmin || deviceRequest != null)
        if (deviceRequest == null && !allowDuringSession) requireDisconnected()
        if (deviceRequest != null) require(id == null && replacement != null && UUID.fromString(deviceRequest).toString() == deviceRequest)
        val stored = settingsStore.read()
        val old = stored.decode()
        if (commitFirst) {
            require(id == null && !hiddenAdmin && old.routeProfiles.isEmpty()) { "Список серверов изменился" }
            val qr = parseServerQr(checkNotNull(replacement).invitation)
            require(old.vpnProfiles.filter { it.address == qr.address }.none {
                val saved = parseServerQr(secretStore.get(it.secretRef).invitation)
                saved.publicKey == qr.publicKey && saved.clientId == qr.clientId
            }) { "Этот доступ уже сохранён. Выберите «Подключить это устройство» в администрировании сервера." }
        }
        if (deviceRequest != null) {
            val incoming = parseServerQr(checkNotNull(replacement).invitation)
            val installed = old.profiles.filter { !it.requiresInvitation && it.address == incoming.address }
                .any {
                    val storedInvitation = parseServerQr(secretStore.get(it.secretRef).invitation)
                    storedInvitation.publicKey == incoming.publicKey &&
                        (!hiddenAdmin || storedInvitation.clientId == incoming.clientId)
                }
            if (installed) return@withLock old
            require(old.profiles.none { it.id == deviceRequest })
        }
        val existing = old.profiles.firstOrNull { it.id == id }
        require(id == null || existing != null) { "Profile no longer exists" }
        require(expectedSecretRef == null || existing?.secretRef == expectedSecretRef) { "VPN-профиль изменился" }
        require(name.isNotBlank() && name.length <= 80) { "Enter a profile name (up to 80 characters)" }
        val endpoint = SessionValidator.endpoint(address, first, last)
        require(existing != null || replacement != null) { "Import a v2 invitation" }
        require(replacement != null || (existing!!.address == endpoint.first && existing.firstPort == endpoint.second && existing.lastPort == endpoint.third)) { "Import a new invitation to change the endpoint" }
        replacement?.let {
            val invitation = parseServerQr(it.invitation)
            require(invitation.address == endpoint.first && invitation.firstPort == endpoint.second && invitation.lastPort == endpoint.third) { "Invitation endpoint mismatch" }
        }
        val newRef = if (replacement != null) UUID.randomUUID().toString() else existing!!.secretRef
        val profile = ServerProfile(existing?.id ?: deviceRequest ?: UUID.randomUUID().toString(), name.trim(), endpoint.first,
            endpoint.second, endpoint.third, newRef, existing?.requiresInvitation == true && replacement == null,
            !hiddenAdmin && existing?.enabled != false, hiddenAdmin || existing?.hiddenFromRoutes == true)
        val profiles = if (existing == null) old.profiles + profile else old.profiles.map { if (it.id == id) profile else it }
        val updated = old.copy(profiles = profiles,
            activeProfileId = if (commitFirst) profile.id else old.activeProfileId ?: profile.id.takeUnless { profile.hiddenFromRoutes },
            full = when {
                profile.hiddenFromRoutes -> old.full
                commitFirst -> old.full.copy(enabled = true, profileId = profile.id)
                firstInvitation && replacement != null && stored.document == null -> old.full.copy(enabled = true, profileId = profile.id)
                old.full.enabled && old.profiles.isEmpty() -> old.full.copy(profileId = profile.id)
                else -> old.full
            })
        val encoded = SettingsCodec.encode(updated)
        currentCoroutineContext().ensureActive()
        // Once a new key may exist, finish the write before observing caller cancellation.
        // A write exception does not prove that DataStore did not commit: keep the new key.
        withContext(NonCancellable) {
            if (replacement != null) secretStore.put(newRef, replacement)
            settingsStore.write(encoded, updated.full)
            if (existing != null && replacement != null) {
                try { secretStore.delete(existing.secretRef) }
                catch (ex: CancellationException) { throw ex }
                catch (_: Exception) { /* An unused old key is safe to retain. */ }
            }
            updated
        }
    }

    internal suspend fun portTargets(update: PortUpdate): List<ServerProfile> = mutex.withLock {
        settingsStore.read().decode().vpnProfiles.filter { profile ->
            profile.address == update.host && profile.firstPort == update.oldFirst && profile.lastPort == update.oldLast &&
                update.matches(parseServerQr(secretStore.get(profile.secretRef).invitation))
        }
    }

    internal suspend fun applyPorts(profileId: String, update: PortUpdate): SavedSettings {
        val (profile, replacement) = mutex.withLock {
            requireDisconnected()
            val profile = settingsStore.read().decode().vpnProfiles.single { it.id == profileId }
            profile to update.apply(parseServerQr(secretStore.get(profile.secretRef).invitation))
        }
        return saveProfile(profile.id, profile.name, profile.address, update.first.toString(), update.last.toString(),
            replacement, expectedSecretRef = profile.secretRef)
    }

    internal suspend fun applyOnlinePorts(profileId: String, update: PortUpdate): Pair<SavedSettings, ServerSession> {
        val (before, profile, secret) = mutex.withLock {
            val current = settingsStore.read().decode()
            val profile = current.vpnProfiles.single { it.id == profileId }
            Triple(current, profile, secretStore.get(profile.secretRef))
        }
        val invitation = parseServerQr(secret.invitation)
        if (invitation.address == update.host && invitation.publicKey == update.key &&
            invitation.firstPort == update.first && invitation.lastPort == update.last)
            return before to SessionValidator.server(profile, secret, before.protocolLimit.transport)
        val replacement = update.apply(invitation)
        val saved = saveProfile(profile.id, profile.name, profile.address, update.first.toString(), update.last.toString(),
            replacement, expectedSecretRef = profile.secretRef, allowDuringSession = true)
        val updated = saved.vpnProfiles.single { it.id == profileId }
        return saved to SessionValidator.server(updated, replacement, saved.protocolLimit.transport)
    }

    suspend fun renameProfile(id: String, name: String, address: String): SavedSettings = mutex.withLock {
        requireDisconnected()
        val old = settingsStore.read().decode()
        val existing = old.profiles.firstOrNull { it.id == id }
            ?: throw IllegalArgumentException("Profile no longer exists")
        require(name.isNotBlank() && name.length <= 80) { "Enter a profile name (up to 80 characters)" }
        require(SessionValidator.endpoint(address, "1", "1").first == existing.address) {
            "Server address changed; import a new v2 invitation"
        }
        val updated = old.copy(profiles = old.profiles.map { if (it.id == id) it.copy(name = name.trim()) else it })
        val encoded = SettingsCodec.encode(updated)
        currentCoroutineContext().ensureActive()
        withContext(NonCancellable) { settingsStore.write(encoded, updated.full); updated }
    }

    suspend fun deleteProfile(id: String): SavedSettings = deleteProfile(id, cascade = false) { false }

    internal suspend fun loginPolicyKey(id: String): String = mutex.withLock {
        val profile = settingsStore.read().decode().profiles.single { it.id == id }
        SessionValidator.loginKey(profile.id, parseServerQr(secretStore.get(profile.secretRef).invitation))
    }

    internal suspend fun invitationIdentity(id: String): VpnIdentity? =
        administrationTarget(id)?.identity

    internal suspend fun directAdministrationSession(selected: ServerProfile): ServerSession = mutex.withLock {
        val saved = settingsStore.read().decode()
        val profile = saved.profiles.singleOrNull { it.id == selected.id && it.secretRef == selected.secretRef }
            ?: error("VPN-профиль изменился")
        SessionValidator.server(profile, secretStore.get(profile.secretRef), saved.protocolLimit.transport)
    }

    internal suspend fun administrationTarget(id: String): VpnAdminTarget? = mutex.withLock {
        val profile = settingsStore.read().decode().profiles.singleOrNull { it.id == id }
            ?: error("Профиль уже удалён")
        if (profile.requiresInvitation) return@withLock null
        val qr = parseServerQr(secretStore.get(profile.secretRef).invitation)
        VpnAdminTarget(id, VpnIdentity(qr.address, qr.publicKey), qr.clientId)
    }

    internal suspend fun deleteConnection(id: String, unusedBySession: () -> Boolean) =
        deleteProfile(id, cascade = true, unusedBySession)

    internal suspend fun deleteAdministrationInvitations(targets: Map<String, String>,
                                                           unusedBySession: (String) -> Boolean): SavedSettings = mutex.withLock {
        val old = settingsStore.read().decode()
        val removed = old.profiles.filter { targets[it.id] == it.secretRef && it.isHiddenInvitation() && unusedBySession(it.id) }
        if (removed.isEmpty()) return@withLock old
        val updated = old.removeConnections(removed.mapTo(mutableSetOf()) { it.id })
        val encoded = SettingsCodec.encode(updated)
        currentCoroutineContext().ensureActive()
        withContext(NonCancellable) {
            settingsStore.write(encoded, updated.full)
            removed.forEach { profile ->
                try { secretStore.delete(profile.secretRef) }
                catch (ex: CancellationException) { throw ex }
                catch (_: Exception) { }
            }
            updated
        }
    }

    private suspend fun deleteProfile(id: String, cascade: Boolean, unusedBySession: () -> Boolean): SavedSettings = mutex.withLock {
        val old = settingsStore.read().decode()
        if (!cascade || !unusedBySession()) requireDisconnected()
        val profile = old.profiles.firstOrNull { it.id == id } ?: throw IllegalArgumentException("Профиль уже удалён")
        if (!cascade) require(id !in old.assignments.values && old.ipv4Rules.none { it.profileId == id } &&
            old.domainRules.none { it.profileId == id }) { "Remove rules before deleting this profile" }
        val updated = old.withoutProfile(id)
        val encoded = SettingsCodec.encode(updated)
        currentCoroutineContext().ensureActive()
        withContext(NonCancellable) {
            settingsStore.write(encoded, updated.full)
            // If write throws, its commit status is unknown. Retain the old key.
            try { secretStore.delete(profile.secretRef) }
            catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { /* An unused key is safe to retain. */ }
            updated
        }
    }

    internal suspend fun changeLists(update: (RuleLibrary) -> RuleLibrary) = mutate(allowDuringSession = true) {
        it.copy(library = update(it.library))
    }

    suspend fun setFullMode(enabled: Boolean) = mutate {
        it.copy(full = it.full.copy(enabled = enabled, profileId = it.full.profileId ?: it.activeProfileId))
    }

    suspend fun setFullProfile(id: String) = mutate {
        require(it.profiles.any { profile -> profile.id == id }) { "Profile no longer exists" }
        it.copy(full = it.full.copy(profileId = id))
    }

    internal suspend fun configureRouting(profileId: String?, full: Boolean) = mutate { old ->
        require(!full || profileId != null) { "Добавьте VPN-сервер" }
        require(profileId == null || old.enabledVpnProfiles.any { it.id == profileId }) { "Сервер недоступен" }
        old.copy(full = old.full.copy(enabled = full, profileId = profileId))
    }

    internal suspend fun setRouteVisibility(id: String, hidden: Boolean, commitFirst: Boolean = false) = mutate { old ->
        val profile = old.vpnProfiles.single { it.id == id }
        if (commitFirst) require(!hidden && old.routeProfiles.isEmpty() && profile.hiddenFromRoutes) { "Список серверов изменился" }
        if (profile.hiddenFromRoutes == hidden) return@mutate old
        val next = old.copy(profiles = old.profiles.map {
            if (it.id == id) it.copy(hiddenFromRoutes = hidden, enabled = !hidden) else it
        })
        if (commitFirst) return@mutate next.copy(activeProfileId = id, full = next.full.copy(enabled = true, profileId = id))
        val fallback = next.primaryVpnProfile?.id
        next.copy(activeProfileId = if (hidden && old.activeProfileId == id) fallback else old.activeProfileId,
            full = next.full.copy(
                enabled = next.full.enabled && fallback != null,
                profileId = if (hidden && old.full.profileId == id) fallback else old.full.profileId))
    }

    internal suspend fun setServerEnabled(id: String, enabled: Boolean) = mutate { old ->
        require(old.profiles.any { it.id == id }) { "Сервер удалён" }
        require(old.routeProfiles.any { it.id == id }) { "Сервер недоступен" }
        old.copy(profiles = old.profiles.map { if (it.id == id) it.copy(enabled = enabled) else it })
    }

    internal suspend fun confirmMode(installed: FullPreferences) = mutate(allowDuringSession = true) {
        it.copy(full = installed)
    }

    internal suspend fun editRules(profileId: String, type: RouteTab, values: Set<String>, add: Boolean,
        approved: Map<String, String> = emptyMap()) = mutate(allowDuringSession = true) { old ->
        require(old.profiles.any { it.id == profileId }) { "Профиль удалён" }
        if (add) old.requireRuleApproval(type, values, profileId, approved)
        val updated = when (type) {
            RouteTab.APPS -> {
                val own = old.assignments.filterValues { it == profileId }.keys
                if (add) {
                    values.forEach { name ->
                        require(!name.endsWith(".exe", ignoreCase = true)) { "Файлы EXE относятся к Windows. Введите имя пакета Android." }
                        require(name.matches(Regex("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+"))) { "Недопустимое имя пакета Android: $name" }
                    }
                    old.copy(assignments = old.assignments + values.associateWith { profileId })
                } else old.copy(assignments = old.assignments - values.intersect(own))
            }
            RouteTab.IP -> {
                val rules = if (add) {
                    val byInterval = old.ipv4Rules.associateBy { Ipv4Interval.parse(it.expression) }
                    val requested = values.map(Ipv4Interval::normalize).associateBy(Ipv4Interval::parse)
                    val fixed = old.ipv4Rules.filterNot { Ipv4Interval.parse(it.expression) in requested }
                    requested.forEach { (interval, value) ->
                        require(fixed.none { it.profileId != profileId && Ipv4Interval.parse(it.expression).overlaps(interval) }) {
                            "Диапазон пересекает другое правило другого сервера: $value"
                        }
                    }
                    fixed + requested.map { (interval, value) ->
                        byInterval[interval]?.let { it.copy(profileId = profileId) }
                            ?: SavedIpv4Rule(UUID.randomUUID().toString(), profileId, value)
                    }
                } else old.ipv4Rules.filterNot { it.profileId == profileId && it.expression in values }
                old.copy(ipv4Rules = rules)
            }
            RouteTab.DOMAINS -> {
                val rules = if (add) {
                    val requested = values.map(DomainNames::pattern).toSet()
                    val fixed = old.domainRules.filterNot { it.pattern in requested }
                    requested.forEach { value ->
                        require(fixed.none { it.profileId != profileId && DomainNames.overlap(it.pattern, value) }) {
                            "Домен пересекает другое правило другого сервера: $value"
                        }
                    }
                    val byPattern = old.domainRules.associateBy { it.pattern }
                    fixed + requested.map { value ->
                        byPattern[value]?.let { it.copy(profileId = profileId) }
                            ?: SavedDomainRule(UUID.randomUUID().toString(), profileId, value)
                    }
                } else old.domainRules.filterNot { it.profileId == profileId && it.pattern in values }
                old.copy(domainRules = rules)
            }
        }
        val used = updated.assignments.values.toSet() + updated.ipv4Rules.map { it.profileId } + updated.domainRules.map { it.profileId }
        updated.copy(dnsProfileId = updated.dnsProfileId?.takeIf { it in used } ?: used.sorted().firstOrNull())
    }

    suspend fun setStrictFullMode(strict: Boolean) = mutate { it.copy(full = it.full.copy(strict = strict)) }

    suspend fun setProtocolLimit(limit: ProtocolLimit) = mutate(allowDuringSession = true) {
        it.copy(protocolLimit = limit)
    }

    suspend fun selectProfile(id: String): SavedSettings = mutate {
        require(it.profiles.any { profile -> profile.id == id }) { "Profile no longer exists" }
        it.copy(activeProfileId = id)
    }


    suspend fun togglePackage(name: String): SavedSettings = mutate {
        require(name.matches(Regex("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+"))) { "Invalid package name" }
        val id = it.activeProfileId ?: throw IllegalArgumentException("Choose a profile")
        val assignments = if (name in it.assignments) it.assignments - name else it.assignments + (name to id)
        val used = assignments.values.toSet() + it.ipv4Rules.map { rule -> rule.profileId } +
            it.domainRules.map { rule -> rule.profileId }
        it.copy(assignments = assignments, dnsProfileId = it.dnsProfileId?.takeIf { dns -> dns in used }
            ?: id.takeIf { it in used } ?: used.sorted().firstOrNull())
    }

    suspend fun assignPackage(name: String, profileId: String?, approved: Map<String, String> = emptyMap()): SavedSettings = mutate(allowDuringSession = true) {
        require(name.matches(Regex("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+"))) { "Invalid package name" }
        require(profileId == null || it.profiles.any { profile -> profile.id == profileId }) { "Profile no longer exists" }
        if (profileId != null) it.requireRuleApproval(RouteTab.APPS, setOf(name), profileId, approved)
        val assignments = if (profileId == null) it.assignments - name else it.assignments + (name to profileId)
        val used = assignments.values.toSet() + it.ipv4Rules.map { rule -> rule.profileId } +
            it.domainRules.map { rule -> rule.profileId }
        it.copy(assignments = assignments, dnsProfileId = it.dnsProfileId?.takeIf { dns -> dns in used }
            ?: it.activeProfileId?.takeIf { active -> active in used } ?: used.sorted().firstOrNull())
    }

    suspend fun selectDnsProfile(id: String): SavedSettings = mutate {
        require(id in it.assignments.values || it.ipv4Rules.any { rule -> rule.profileId == id } ||
            it.domainRules.any { rule -> rule.profileId == id }) {
            "Assign an application, IPv4, or domain rule to this DNS profile first"
        }
        it.copy(dnsProfileId = id)
    }

    suspend fun saveIpv4Rule(id: String?, profileId: String, expression: String, approved: Map<String, String> = emptyMap()): SavedSettings = mutate(allowDuringSession = true) { old ->
        require(old.profiles.any { it.id == profileId }) { "Profile no longer exists" }
        val canonical = Ipv4Interval.normalize(expression)
        val existing = old.ipv4Rules.firstOrNull { it.id == id }
        require(id == null || existing != null) { "Rule no longer exists" }
        old.requireRuleApproval(RouteTab.IP, setOf(expression), profileId, approved)
        val interval = Ipv4Interval.parse(canonical)
        val exact = old.ipv4Rules.firstOrNull { Ipv4Interval.parse(it.expression) == interval }
        val rule = SavedIpv4Rule(exact?.id ?: existing?.id ?: UUID.randomUUID().toString(), profileId, canonical)
        val remaining = old.ipv4Rules.filterNot { it.id == id || it.id == exact?.id }
        if (remaining.any { it.profileId != profileId && Ipv4Interval.parse(it.expression).overlaps(interval) }) {
            throw SettingsCorrupt("Диапазон пересекает другое правило другого сервера: $canonical")
        }
        val rules = remaining + rule
        val used = old.assignments.values.toSet() + rules.map { it.profileId } + old.domainRules.map { it.profileId }
        old.copy(ipv4Rules = rules, dnsProfileId = old.dnsProfileId?.takeIf { it in used } ?: profileId)
    }

    suspend fun deleteIpv4Rule(id: String): SavedSettings = mutate(allowDuringSession = true) { old ->
        require(old.ipv4Rules.any { it.id == id }) { "Rule no longer exists" }
        val rules = old.ipv4Rules.filterNot { it.id == id }
        val used = old.assignments.values.toSet() + rules.map { it.profileId } + old.domainRules.map { it.profileId }
        old.copy(ipv4Rules = rules, dnsProfileId = old.dnsProfileId?.takeIf { it in used }
            ?: old.activeProfileId?.takeIf { it in used } ?: used.sorted().firstOrNull())
    }

    suspend fun saveDomainRule(id: String?, profileId: String, pattern: String, approved: Map<String, String> = emptyMap()): SavedSettings = mutate(allowDuringSession = true) { old ->
        require(old.profiles.any { it.id == profileId }) { "Profile no longer exists" }
        val existing = old.domainRules.firstOrNull { it.id == id }
        require(id == null || existing != null) { "Rule no longer exists" }
        old.requireRuleApproval(RouteTab.DOMAINS, setOf(pattern), profileId, approved)
        val canonical = DomainNames.pattern(pattern)
        val exact = old.domainRules.firstOrNull { it.pattern == canonical }
        val rule = SavedDomainRule(exact?.id ?: existing?.id ?: UUID.randomUUID().toString(), profileId, canonical)
        val remaining = old.domainRules.filterNot { it.id == id || it.id == exact?.id }
        if (remaining.any { it.profileId != profileId && DomainNames.overlap(it.pattern, canonical) }) {
            throw SettingsCorrupt("Домен пересекает другое правило другого сервера: $canonical")
        }
        val rules = remaining + rule
        val used = old.assignments.values.toSet() + old.ipv4Rules.map { it.profileId } + rules.map { it.profileId }
        old.copy(domainRules = rules, dnsProfileId = old.dnsProfileId?.takeIf { it in used } ?: profileId)
    }

    suspend fun deleteDomainRule(id: String): SavedSettings = mutate(allowDuringSession = true) { old ->
        require(old.domainRules.any { it.id == id }) { "Rule no longer exists" }
        val rules = old.domainRules.filterNot { it.id == id }
        val used = old.assignments.values.toSet() + old.ipv4Rules.map { it.profileId } + rules.map { it.profileId }
        old.copy(domainRules = rules, dnsProfileId = old.dnsProfileId?.takeIf { it in used }
            ?: old.activeProfileId?.takeIf { it in used } ?: used.sorted().firstOrNull())
    }

    internal suspend fun exportInvitation(id: String, expectedHiddenSecretRef: String? = null): String = mutex.withLock {
        val profile = settingsStore.read().decode().profiles.singleOrNull { it.id == id }
            ?: error("Выбранный профиль больше недоступен")
        require(expectedHiddenSecretRef == null || profile.hiddenFromRoutes && profile.secretRef == expectedHiddenSecretRef) {
            "Скрытое приглашение изменилось"
        }
        invitationForShare(profile)
    }

    private suspend fun invitationForShare(profile: ServerProfile): String {
        require(!profile.requiresInvitation) { "У профиля нет действующего приглашения" }
        return SessionValidator.server(profile, secretStore.get(profile.secretRef)).invitation
    }

    internal suspend fun exportSelection(expected: SavedSettings, selected: UserPackage): ByteArray = mutex.withLock {
        val saved = settingsStore.read().decode()
        check(saved.profiles == expected.profiles) { "Список серверов изменился" }
        encodeExport(saved, selected, selected.servers.filterNot { it.routesOnly }.mapTo(hashSetOf()) { it.id })
    }

    private suspend fun encodeExport(saved: SavedSettings, selected: UserPackage, withAccess: Set<String>): ByteArray {
        val profiles = saved.profiles.associateBy { it.id }
        val pack = selected.withExportPriorities(saved)
        val rows = pack.servers.map { row ->
            val profile = profiles.getValue(row.id)
            val include = !row.routesOnly && row.id in withAccess && !profile.requiresInvitation
            row.copy(invitation = if (include) invitationForShare(profile) else null)
        }
        return UserPackageCodec.encode(pack.copy(servers = rows)).also { UserPackageCodec.read(it.inputStream()) }
    }

    internal suspend fun exportPackage(ids: Set<String>, withAccess: Set<String>): ByteArray = mutex.withLock {
        val saved = settingsStore.read().decode()
        val rows = saved.exportablePackage(ThemeChoice.SYSTEM).servers.filter { it.id in ids }
        require(rows.isNotEmpty() && rows.size == ids.size && ids.containsAll(withAccess)) { "Проверьте выбор серверов" }
        val primary = saved.full.profileId ?: saved.activeProfileId
        val routing = primary?.takeIf { it in ids }?.let { SharedRouting(it, !saved.full.enabled) }
        encodeExport(saved, UserPackage(rows, "android", routing), withAccess)
    }

    internal suspend fun suggestPackageTargets(pack: UserPackage): Map<String, ImportTarget?> = mutex.withLock {
        suggestImportTargets(settingsStore.read().decode(), pack) { secretStore.get(it) }
    }

    internal suspend fun previewPackage(pack: UserPackage, replace: Boolean, routing: Boolean,
        targets: Map<String, ImportTarget>? = null): PackagePreview = mutex.withLock {
        requireDisconnected()
        val stored = settingsStore.read()
        planImport(stored.decode(), pack, replace, routing, stored.document == null, targets) { secretStore.get(it) }
    }

    internal suspend fun applyPackage(preview: PackagePreview, allowDuringSession: Boolean = false,
                                      theme: ThemeChoice? = null): SavedSettings = mutex.withLock {
        if (!allowDuringSession) requireDisconnected()
        check(settingsStore.read().decode() == preview.before) { "Настройки изменились. Повторите предпросмотр." }
        val updated = preview.after
        val document = SettingsCodec.encode(updated)
        currentCoroutineContext().ensureActive()
        withContext(NonCancellable) {
            val staged = mutableListOf<String>()
            suspend fun discard(refs: Iterable<String>) {
                for (ref in refs) try { secretStore.delete(ref) } catch (_: Exception) { /* Unreferenced fresh file. */ }
            }
            try {
                for ((ref, value) in preview.secrets) {
                    if (runCatching { secretStore.get(ref) }.getOrNull() != value) {
                        staged += ref
                        secretStore.put(ref, value)
                    }
                }
            } catch (ex: Exception) {
                discard(staged)
                throw ex
            }
            try {
                settingsStore.write(document, updated.full, theme)
            } catch (ex: Exception) {
                val stored = runCatching { settingsStore.read().let { it.decode() to it.theme } }.getOrNull()
                if (stored?.first != updated || theme != null && stored.second != theme) {
                    if (stored?.first == preview.before) discard(staged)
                    throw ex
                }
            }
            discard(preview.replacedRefs)
            updated
        }
    }

    private suspend fun mutate(allowDuringSession: Boolean = false, change: (SavedSettings) -> SavedSettings): SavedSettings = mutex.withLock {
        if (!allowDuringSession) requireDisconnected()
        val updated = change(settingsStore.read().decode())
        val encoded = SettingsCodec.encode(updated)
        currentCoroutineContext().ensureActive()
        withContext(NonCancellable) {
            settingsStore.write(encoded, updated.full)
            updated
        }
    }

    suspend fun snapshot(availablePackages: Set<String>, directAvailable: Boolean, source: SavedSettings? = null): SessionSettings = mutex.withLock {
        val saved = source ?: settingsStore.read().decode()
        if (saved.full.enabled) {
            val profile = requireNotNull(saved.primaryVpnProfile) { "Выберите сервер" }
            require(!profile.requiresInvitation) { "Введите новое приглашение MIGA для сервера ${profile.name}" }
            val session = SessionValidator.server(profile, secretStore.get(profile.secretRef), saved.protocolLimit.transport)
            return@withLock SessionSettings(mapOf(profile.id to session), emptyMap(), captureMode = CaptureMode.FULL_PUBLIC_IPV4,
                strictFullMode = saved.full.strict, source = saved)
        }
        // App-only routing must leave unassigned UIDs on their physical network.
        val plan = RoutePlan(saved)
        require(plan.conflicts.isEmpty()) { "Разрешите конфликты в списках правил" }
        val assignments = plan.apps
        val ipRules = plan.ips
        val domainRules = plan.domains
        val mode = if (directAvailable && (ipRules.isNotEmpty() || domainRules.isNotEmpty()))
            CaptureMode.PUBLIC_IPV4_RULES else CaptureMode.ASSIGNED_APPS
        if (mode == CaptureMode.ASSIGNED_APPS)
            require(assignments.isNotEmpty()) { "Choose at least one application" }
        else require(assignments.isNotEmpty() || ipRules.isNotEmpty() || domainRules.isNotEmpty()) {
            "Choose an application or add an IPv4 or domain rule before public capture"
        }
        val activeAssignments = assignments.filterKeys { it in availablePackages }
        if (mode == CaptureMode.ASSIGNED_APPS) require(activeAssignments.isNotEmpty()) {
            "Ни одно из выбранных приложений не установлено. Правила сохранены."
        }
        val needed = activeAssignments.values.toSet() +
            if (mode == CaptureMode.PUBLIC_IPV4_RULES)
                ipRules.map { it.profileId } + domainRules.map { it.profileId }
            else emptySet()
        val required = saved.profiles.filter { it.id in needed }
        val pending = required.filter { it.requiresInvitation }
        require(pending.isEmpty()) {
            "Введите новое приглашение MIGA для серверов: ${pending.joinToString { it.name }}. Правила сохранены."
        }
        val profiles = required.associate { profile ->
            profile.id to SessionValidator.server(profile, secretStore.get(profile.secretRef), saved.protocolLimit.transport)
        }
        val rules = if (mode == CaptureMode.PUBLIC_IPV4_RULES)
            ipRules.map { StaticIpv4Rule(it.id, it.profileId, Ipv4Interval.parse(it.expression)) }
        else emptyList()
        val domains = if (mode == CaptureMode.PUBLIC_IPV4_RULES)
            domainRules.map { DomainRule(it.id, it.profileId, it.pattern) }
        else emptyList()
        SessionSettings(profiles, activeAssignments, captureMode = mode,
            ipv4Rules = rules, domainRules = domains, source = saved)
    }
}
