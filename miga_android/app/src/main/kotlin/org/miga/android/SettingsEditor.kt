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
