package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.util.UUID

class VpsDirectoryTest {
    @Test fun newVpsStartsWithStandardPortValue() {
        assertEquals("22", vpsPortDraft(null))
    }

    @Test fun existingVpsOpensWithSavedPort() {
        assertEquals("2222", vpsPortDraft(2222))
        assertEquals("22", vpsPortDraft(22))
    }

    @Test fun onlyConfirmedIdentityMergesSshEndpointsAndVpnProfiles() {
        val host = "192.0.2.1"
        val primary = VpnIdentity(host, "primary")
        val other = VpnIdentity(host, "other")
        val endpoint = Vps("ssh-1", "VPS", host, 22, "operator", primary, pin = "pinned")
        val extra = endpoint.copy(id = "ssh-2", port = 2222)
        val unverified = endpoint.copy(id = "ssh-3", verified = false)
        val primaryProfile = ServerProfile("profile-1", "VPS", host, 1024, 1027, "local-1")
        val otherProfile = primaryProfile.copy(id = "profile-2", secretRef = "local-2")
        val cards = administrationCards(listOf(endpoint, extra, unverified), listOf(primaryProfile, otherProfile),
            mapOf(primaryProfile.id to primary, otherProfile.id to other))

        assertEquals(3, cards.size)
        assertEquals(listOf(endpoint, extra), cards.single { it.identity == primary }.ssh)
        assertEquals(listOf(primaryProfile), cards.single { it.identity == primary }.profiles)
        assertEquals(emptyList<Vps>(), cards.single { it.identity == other }.ssh)
        assertEquals(listOf(otherProfile), cards.single { it.identity == other }.profiles)
        assertEquals(listOf(unverified), cards.single { it.identity == null }.ssh)
    }

    @Test fun roleProofRequiresTheSameClientAcrossPages() = runBlocking {
        suspend fun pages(command: JSONObject): JSONObject = if (command.has("after")) {
            assertEquals("next", command.getString("after"))
            JSONObject("""{"clients":[{"id":"admin-id","role":"admin"}],"next":null}""")
        } else JSONObject("""{"clients":[{"id":"regular-id","role":"user"}],"next":"next"}""")
        assertEquals(true, isAdminClient("admin-id", ::pages))
        assertEquals(false, isAdminClient("regular-id", ::pages))
        assertEquals(false, isAdminClient("unlisted-id", ::pages))
    }

    @Test fun removedVpsDoesNotReappearFromItsSavedProfiles() {
        val host = "192.0.2.1"
        val identity = VpnIdentity(host, "primary")
        val endpoint = Vps("ssh-1", "VPS", host, 22, "operator", identity, pin = "pinned")
        val invitation = ServerProfile("admin", "VPS", host, 1024, 1027, "local-1", hiddenFromRoutes = true)
        val tunnel = invitation.copy(id = "tunnel", secretRef = "local-2", hiddenFromRoutes = false)
        val other = invitation.copy(id = "other", address = "192.0.2.2", secretRef = "local-3")
        val profiles = listOf(invitation, tunnel, other)
        val identities = mapOf(invitation.id to identity, tunnel.id to identity,
            other.id to VpnIdentity(other.address, "other"))
        val card = administrationCards(listOf(endpoint), profiles, identities).first()
        val removed = card.profiles.map { it.id }.toSet()

        assertEquals(listOf(other), administrationCards(emptyList(), profiles, identities, removed).flatMap { it.profiles })
        assertEquals(listOf(other), administrationCards(emptyList(), profiles, emptyMap(), removed).flatMap { it.profiles })
        assertEquals(listOf(invitation, tunnel),
            administrationCards(listOf(endpoint), profiles, identities, removed).first().profiles)
    }

    @Test fun sshUsesOnlyCatalogCommandsAndTreatsInvitationNameAsAnArgument() {
        val id = UUID.fromString("00000000-0000-0000-0000-000000000001")
        val name = "O'Brien; --role"
        val invitation = JSONObject().put("operation", "add").put("name", name).put("role", "user")
        assertEquals(listOf("client", "add", "--json", "--request-id", "00000000000000000000000000000001",
            "--name", name, "--role", "user"), adminCliArguments(id, invitation))
        assertThrows(IllegalArgumentException::class.java) {
            adminCliArguments(id, JSONObject().put("scope", "server").put("operation", "stop"))
        }
    }

    @Test fun activeSshRetainsPriorityWhenAuthorizationIsDenied() {
        val first = Vps("ssh-1", "VPS", "192.0.2.1", 22, "operator", pin = "pinned")
        val second = first.copy(id = "ssh-2", port = 2222)
        val chosen = preferredSshEndpoint(listOf(first, second), first.id) { it.id == second.id }
        assertEquals(second, chosen)
        assertEquals(listOf("SSH denied"), administrationCandidates("SSH denied", listOf("MIGA admin")))
        assertEquals(listOf("MIGA admin"), administrationCandidates(null, listOf("MIGA admin")))
    }

    @Test fun authenticatedSshInvalidatesCachedVpnWhileSshPermissionsArePending() {
        val endpoint = Vps("ssh", "VPS", "192.0.2.1", 22, "operator", pin = "pinned")
        var authenticated = false
        fun selection() = administrationSsh<Any>(listOf(endpoint), null, { null }, { authenticated })
        val vpn = AdministrationProbe(selection(), "VPN")
        assertEquals(true, selection().permits(null))
        assertEquals("VPN", vpn.forSource(selection()))

        authenticated = true
        assertEquals(false, selection().permits(null))
        assertEquals(null, vpn.forSource(selection()))
    }

    @Test fun lossOfSudoDoesNotSplitConfirmedCard() {
        val identity = VpnIdentity("192.0.2.1", "key")
        val ssh = Vps("ssh", "VPS", identity.host, 22, "operator", identity, "SHA256:pinned")
        val vpn = ServerProfile("vpn", "VPS", identity.host, 1024, 1027, "local")
        val withoutSudo = ssh.observeIdentity(null, "pinned")
        assertEquals(identity, withoutSudo.confirmedIdentity)
        assertEquals(listOf(withoutSudo), administrationCards(listOf(withoutSudo), listOf(vpn),
            mapOf(vpn.id to identity)).single().ssh)
        assertEquals(null, ssh.observeIdentity(null, "changed").confirmedIdentity)
    }

    @Test fun portUpdateKeepsVpnOnlyCardButNewKeyChangesIt() = runBlocking {
        val identity = VpnIdentity("192.0.2.1", "key")
        val vpn = ServerProfile("vpn", "VPS", identity.host, 1024, 1027, "local")
        val original = VpnDirectoryProfiles().refresh(listOf(vpn)) { identity }
        val before = administrationCards(emptyList(), original.profiles, original.identities).single()

        val update = original.refresh(listOf(vpn.copy(firstPort = 1028, lastPort = 1031, secretRef = "ports"))) {
            assertEquals(before.id, administrationCards(emptyList(), original.profiles, original.identities).single().id)
            identity
        }
        val after = administrationCards(emptyList(), update.profiles, update.identities).single()
        assertEquals(before.id, after.id)
        assertEquals(1028, after.profile?.firstPort)

        val renewed = update.refresh(listOf(vpn.copy(secretRef = "new key"))) { identity.copy(publicKey = "new") }
        assertEquals(identity.copy(publicKey = "new").cardId,
            administrationCards(emptyList(), renewed.profiles, renewed.identities).single().id)
    }
}
