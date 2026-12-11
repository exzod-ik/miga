package org.miga.android

internal class SettingsEditor(private val savedSecrets: SecretStore) : SettingsStore, SecretStore {
    private var saved = StoredSettings(null)
    private var edited = saved
    private val pendingSecrets = mutableMapOf<String, InvitationSecret>()
    private val removed = mutableSetOf<String>()

    val original get() = saved.decode()
    val originalTheme get() = saved.theme
    val theme get() = edited.theme
    val hasChanges get() = edited.decode() != original || edited.theme != saved.theme

    fun load(settings: StoredSettings) {
        saved = settings
        discard()
    }

    fun discard() {
        edited = saved
        pendingSecrets.clear()
        removed.clear()
    }

    fun selectTheme(theme: ThemeChoice) {
        edited = edited.copy(theme = theme)
    }

    suspend fun saveTheme(theme: ThemeChoice, persist: suspend (ThemeChoice) -> Unit) {
        if (theme != saved.theme) persist(theme)
        saved = saved.copy(theme = theme)
        edited = edited.copy(theme = theme)
    }

    fun changes(): PackagePreview {
        val before = original
        val after = edited.decode()
        val refs = after.vpnProfiles.mapTo(HashSet()) { it.secretRef }
        return PackagePreview(before, after, emptyList(), pendingSecrets.filterKeys { it in refs },
            before.vpnProfiles.mapTo(HashSet()) { it.secretRef } - refs)
    }

    fun addCommittedProfile(committed: SavedSettings, profileId: String): SavedSettings {
        val draft = edited.decode()
        val next = draft.copy(profiles = draft.profiles + committed.profiles.filter { profile ->
            profile.id == profileId && draft.profiles.none { it.id == profile.id }
        })
        saved = saved.copy(document = SettingsCodec.encode(committed), full = committed.full)
        edited = edited.copy(document = SettingsCodec.encode(next), full = next.full)
        return next
    }

    suspend fun removeCommittedProfiles(committed: SavedSettings, profileIds: Set<String>): SavedSettings {
        val draft = edited.decode()
        val deleted = draft.profiles.filter { it.id in profileIds }
        val next = draft.copy(profiles = draft.profiles - deleted.toSet())
        deleted.forEach { delete(it.secretRef) }
        saved = saved.copy(document = SettingsCodec.encode(committed), full = committed.full)
        edited = edited.copy(document = SettingsCodec.encode(next), full = next.full)
        return next
    }

    fun updateControlPorts(profileId: String, committed: SavedSettings): SavedSettings {
        val before = original.vpnProfiles.single { it.id == profileId }
        val update = committed.vpnProfiles.single { it.id == profileId }
        val draft = edited.decode()
        val next = draft.copy(profiles = draft.profiles.map { profile ->
            if (profile.id == profileId && profile.secretRef == before.secretRef)
                profile.copy(firstPort = update.firstPort, lastPort = update.lastPort, secretRef = update.secretRef)
            else profile
        })
        saved = saved.copy(document = SettingsCodec.encode(committed), full = committed.full)
        edited = edited.copy(document = SettingsCodec.encode(next), full = next.full)
        return next
    }

    override suspend fun read() = edited

    override suspend fun write(document: String, full: FullPreferences) {
        edited = edited.copy(document = document, full = full)
    }

    override suspend fun put(ref: String, keys: InvitationSecret) {
        check(ref !in pendingSecrets)
        pendingSecrets[ref] = keys
        removed.remove(ref)
    }

    override suspend fun get(ref: String): InvitationSecret =
        pendingSecrets[ref] ?: if (ref in removed) throw SecretUnavailable() else savedSecrets.get(ref)

    override suspend fun delete(ref: String) {
        pendingSecrets.remove(ref)
        removed.add(ref)
    }
}
