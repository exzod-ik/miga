package org.miga.android

import android.content.Context
import org.json.JSONArray

internal fun android.content.SharedPreferences.removedAdministrationProfiles() =
    getStringSet("removed_administration_profiles", null).orEmpty().toSet()

internal fun android.content.SharedPreferences.savedVps(): List<Vps> {
    val array = JSONArray(getString("servers", "[]"))
    return List(array.length()) { index ->
        val row = array.getJSONObject(index)
        Vps(row.getString("id"), row.getString("name"), row.getString("host"), row.getInt("port"), row.getString("user"),
            if (row.has("vpnKey")) VpnIdentity(row.getString("vpnHost"), row.getString("vpnKey")) else null,
            row.optString("pin"), row.optBoolean("verified", true))
    }
}

internal class VpsDirectoryStore(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences("vps_directory", 0)

    fun servers() = preferences.savedVps()
    fun removedProfiles() = preferences.removedAdministrationProfiles()

    fun save(rows: List<Vps>, removed: Set<String>) {
        preferences.edit().putString("servers", JSONArray(rows.map { it.json() }).toString())
            .putStringSet("removed_administration_profiles", removed).apply()
    }
}
