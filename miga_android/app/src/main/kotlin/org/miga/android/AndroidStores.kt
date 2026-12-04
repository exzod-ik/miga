package org.miga.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.first
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private val Context.settingsDataStore by preferencesDataStore(name = "miga_settings")

enum class ThemeChoice {
    SYSTEM, LIGHT, DARK;
    companion object {
        fun fromStored(value: String?): ThemeChoice = entries.firstOrNull { it.name == value } ?: SYSTEM
    }
}

class ThemePreference(private val context: Context) {
    private val key = stringPreferencesKey("theme")
    val choice: Flow<ThemeChoice> = context.settingsDataStore.data.map { preferences ->
        ThemeChoice.fromStored(preferences[key])
    }
    suspend fun save(choice: ThemeChoice) { context.settingsDataStore.edit { it[key] = choice.name } }
}

class DataStoreSettings(private val context: Context) : SettingsStore {
    private val document = stringPreferencesKey("document")
    private val fullEnabled = booleanPreferencesKey("full_enabled")
    private val fullProfile = stringPreferencesKey("full_profile")
    private val fullStrict = booleanPreferencesKey("full_strict")
    override suspend fun read(): StoredSettings {
        val preferences = context.settingsDataStore.data.first()
        return StoredSettings(preferences[document], FullPreferences(preferences[fullEnabled] ?: false,
            preferences[fullProfile], preferences[fullStrict] ?: false))
    }
    override suspend fun write(document: String, full: FullPreferences) {
        context.settingsDataStore.edit {
            it[this.document] = document
            it[fullEnabled] = full.enabled
            if (full.profileId == null) it.remove(fullProfile) else it[fullProfile] = full.profileId
            it[fullStrict] = full.strict
        }
    }
}

class KeystoreSecretStore(context: Context) : SecretStore by DispatchingSecretStore(KeystoreFiles(context))

private class KeystoreFiles(context: Context) : BlockingSecretStore {
    private val files = ProtectedFiles(context, "secrets", "miga_profile_invitations_v2")
    override fun put(ref: String, keys: InvitationSecret) {
        parseServerQr(keys.invitation)
        files.put(ref, ref, keys.invitation, replace = false)
    }
    override fun get(ref: String): InvitationSecret {
        val value = files.read(ref, ref)
        parseServerQr(value)
        return InvitationSecret(value)
    }
    override fun delete(ref: String) = files.delete(ref)
}

internal class ProtectedFiles(private val context: Context, private val folder: String, private val alias: String) {
    private fun directory(): File = File(context.noBackupFilesDir, folder)
        .also { check(it.isDirectory || it.mkdirs()) }

    private fun file(ref: String): File {
        require(UUID.fromString(ref).toString() == ref) { "Invalid secret reference" }
        return File(directory(), ref)
    }

    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").also { it.load(null) }
        val existing = store.getKey(alias, null) as? SecretKey
        if (existing != null) return existing
        if (!create) throw SecretUnavailable()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build())
        return generator.generateKey()
    }

    fun put(ref: String, contextKey: String, value: String, replace: Boolean) {
        val target = file(ref)
        check(replace || !target.exists()) { "Secret reference already exists" }
        require(value.toByteArray(Charsets.UTF_8).size in 1..4096)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(true)) // Provider creates a fresh random IV.
        cipher.updateAAD(contextKey.toByteArray(Charsets.UTF_8))
        val ciphertext = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        val iv = cipher.iv
        check(iv.size == 12) { "Unsupported nonce length" }
        val temporary = File.createTempFile("key-", ".tmp", directory())
        try {
            temporary.writeBytes(byteArrayOf(2) + iv + ciphertext)
            check(temporary.renameTo(target)) { "Could not save keys" }
        } finally { temporary.delete() }
    }

    fun read(ref: String, contextKey: String): String {
        try {
            val data = file(ref).readBytes()
            if (data.size !in 30..4125 || data[0] != 2.toByte()) throw SecretUnavailable()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, data.copyOfRange(1, 13)))
            cipher.updateAAD(contextKey.toByteArray(Charsets.UTF_8))
            val plain = cipher.doFinal(data.copyOfRange(13, data.size))
            return try { plain.toString(Charsets.UTF_8) } finally { plain.fill(0) }
        } catch (_: Exception) { throw SecretUnavailable() }
    }

    fun exists(ref: String): Boolean = file(ref).exists()

    fun delete(ref: String) {
        val target = file(ref)
        check(!target.exists() || target.delete()) { "Could not delete old keys" }
    }
}
