package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

class VpsDirectoryTest {
    @Test fun installOffersSeparateIpv4AddressesWithoutAmbiguousOrInternalInterfaces() {
        val choices = VpsInstallAddress.parse(JSONArray("""
            [{"ifname":"lo","addr_info":[{"local":"127.0.0.1"}]},
             {"ifname":"tun_miga","addr_info":[{"local":"10.64.0.1"}]},
             {"ifname":"bad name","addr_info":[{"local":"192.0.2.50"}]},
             {"ifname":"eth0","addr_info":[{"local":"192.0.2.44"},{"local":"192.0.2.45"},
                {"local":"192.0.2.45"},{"local":"192.0.2.46"},{"local":"2001:db8::1"}]},
             {"ifname":"eth1","addr_info":[{"local":"192.0.2.46"}]},{"ifname":"eth2"}]
        """))
        assertEquals(listOf("192.0.2.44 · eth0", "192.0.2.45 · eth0"), choices.map { it.label })
        assertEquals("192.0.2.45", VpsInstallAddress.initial(choices, "192.0.2.45"))
        assertEquals("", VpsInstallAddress.initial(choices, "ssh.example"))
        assertEquals("192.0.2.44", VpsInstallAddress.initial(choices.take(1), "ssh.example"))
        assertEquals("", VpsInstallAddress.initial(emptyList(), "192.0.2.45"))
    }

    @Test fun manualInstallAddressRequiresUnicastIpv4() {
        for (ip in listOf("", "localhost", "127.0.0.1", "0.0.0.0", "169.254.1.2", "224.0.0.1",
            "255.255.255.255", "192.0.2.256", "192.0.2.01", "::1", "192.0.2.1;id"))
            assertEquals(ip, false, VpsInstallAddress.valid(ip))
        assertEquals(true, VpsInstallAddress.valid("192.0.2.45"))
    }

    @Test fun changedServiceKeyKeepsTheOldKeyAndCannotGrantManagementOnRetry() {
        val identity = VpnIdentity("192.0.2.1", "old")
        val original = Vps("ssh", "VPS", identity.host, 22, "root", identity, "SHA256:pinned")
        val changed = identity.copy(publicKey = "new")
        val blocked = original.observeIdentity(changed)
        assertEquals(null, blocked.confirmedIdentity)
        assertEquals(identity, blocked.identity)
        assertEquals(blocked, blocked.observeIdentity(changed))
        assertEquals(blocked, blocked.observeIdentity(null))
        assertEquals(original, blocked.observeIdentity(identity))
    }

    @Test fun firstLoginPinsSshBeforeAuthenticationAndNeverRetriesAChangedKey() = runBlocking {
        var saved = ""
        val attempts = mutableListOf<String>()
        val result = VpsAccess.withHostKey("", { saved = it }) { pin ->
            attempts.add(pin)
            if (pin.isEmpty()) throw VpsAccess.UnknownHostKey("SHA256:first")
            assertEquals("SHA256:first", saved)
            "connected"
        }
        assertEquals("connected", result)
        assertEquals(listOf("", saved), attempts)
        val rejected = runCatching {
            VpsAccess.withHostKey(saved, { error("replaced an existing pin") }) {
                attempts.add(it)
                throw VpsAccess.HostKeyChanged()
            }
        }
        assertEquals(true, rejected.exceptionOrNull() is VpsAccess.HostKeyChanged)
        assertEquals(listOf("", saved, saved), attempts)
    }

    @Test fun firstOrMatchingServiceKeyIsAcceptedAndApprovalIsBoundToTheRecheckedKey() {
        val key = VpnIdentity("192.0.2.1", "A".repeat(43))
        assertEquals("66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925", key.serviceFingerprint())
        assertEquals("Отпечаток недоступен", key.copy(publicKey = "!").serviceFingerprint())
        val fresh = Vps("ssh", "VPS", key.host, 22, "root")
        val bound = fresh.observeIdentity(key, "SHA256:host")
        assertEquals(key, bound.confirmedIdentity)
        assertEquals(bound, bound.observeIdentity(key))
        assertEquals(null, bound.observeIdentity(key, "SHA256:wrong", key).confirmedIdentity)
        assertEquals(bound.pin, bound.observeIdentity(key, "SHA256:wrong").pin)
        val newKey = key.copy(publicKey = "B".repeat(43))
        val changedAgain = newKey.copy(publicKey = "C".repeat(43))
        val blocked = bound.observeIdentity(newKey)
        assertEquals(VpsSetupAction.CONFIRM_KEY, vpsSetupAction(VpsAccess.Probe.MANAGED, true, true,
            VpsSetupAction.CONNECT, blocked.serviceKeyChanged(newKey)))
        assertEquals(blocked, blocked.observeIdentity(changedAgain, approved = newKey))
        assertEquals(blocked, blocked.observeIdentity(null, approved = newKey))
        val accepted = blocked.observeIdentity(newKey, approved = newKey)
        assertEquals(newKey, accepted.confirmedIdentity)
        assertEquals(accepted, accepted.observeIdentity(newKey))
        assertEquals(false, accepted.serviceKeyChanged(newKey.copy(host = "192.0.2.2")))
    }

    @Test fun nextStepRequiresConfirmedAccessAndAnInstallationKit() {
        assertEquals(VpsSetupAction.INSTALL, vpsSetupAction(VpsAccess.Probe.CLEAN, true, false, null))
        assertEquals(null, vpsSetupAction(VpsAccess.Probe.CLEAN, false, false, null))
        assertEquals(null, vpsSetupAction(VpsAccess.Probe.DENIED, true, false, null))
        assertEquals(null, vpsSetupAction(null, true, false, null))
        assertEquals(VpsSetupAction.RETRY, vpsSetupAction(VpsAccess.Probe.FAILED, true, false, null))
    }

    @Test fun pendingOperationTakesPriorityOverInstallationRetryOrIssuingAnotherInvitation() {
        for (state in listOf<VpsAccess.Probe?>(null) + VpsAccess.Probe.entries) {
            assertEquals(VpsSetupAction.CHECK_OUTCOME, vpsSetupAction(state, true, true, VpsSetupAction.CONNECT))
        }
    }

    @Test fun verifiedServiceCanImmediatelyConnectOrResumeWithoutRestoringManagementAgain() {
        for (action in listOf(VpsSetupAction.CONNECT, VpsSetupAction.RESUME, null)) {
            assertEquals(action, vpsSetupAction(VpsAccess.Probe.MANAGED, false, false, action))
        }
        assertEquals(VpsSetupAction.CONNECT, vpsSetupAction(null, false, false, VpsSetupAction.CONNECT))
    }

    @Test fun newVpsStartsWithStandardPortValue() {
        assertEquals("22", vpsPortDraft(null))
    }

    @Test fun sshLoginIsRequiredBeforeSavingOrCheckingConnection() {
        for (user in listOf("", "   ", " bad", "a@b", "a".repeat(65))) assertEquals(false, validVpsUser(user))
        for (user in listOf("root", "ops.user_1-a", "a".repeat(64))) assertEquals(true, validVpsUser(user))
    }

    @Test fun exportOffersCreationOnlyForReachableAdministrationCards() {
        val identity = VpnIdentity("192.0.2.1", "primary")
        val vpn = ServerProfile("vpn", "Home", identity.host, 1024, 1027, "secret")
        val directory = VpnDirectoryProfiles(listOf(vpn), mapOf(vpn.id to identity))
        val removed = setOf(vpn.id)
        val ssh = Vps("ssh", "VPS", identity.host, 22, "operator", identity, "SHA256:pinned")
        assertEquals(listOf(vpn), SavedSettings(profiles = listOf(vpn)).enabledVpnProfiles)
        assertEquals(true, directory.hasAdministrationCard(vpn.id, emptyList(), emptySet()))
        assertEquals(false, directory.hasAdministrationCard(vpn.id, emptyList(), removed))
        assertEquals(false, directory.hasAdministrationCard(vpn.id, listOf(ssh.copy(identity = null)), removed))
        assertEquals(true, directory.hasAdministrationCard(vpn.id, listOf(ssh), removed))
        assertEquals(false, directory.hasAdministrationCard("missing", listOf(ssh), emptySet()))
        val other = vpn.copy(id = "other")
        val shared = VpnDirectoryProfiles(listOf(vpn, other), mapOf(vpn.id to identity, other.id to identity))
        assertEquals(true, shared.hasAdministrationCard(vpn.id, emptyList(), removed))
        assertEquals(false, shared.hasAdministrationCard(vpn.id, emptyList(), removed + other.id))
    }

    @Test fun existingVpsOpensWithSavedPort() {
        assertEquals("2222", vpsPortDraft(2222))
        assertEquals("22", vpsPortDraft(22))
    }

    @Test fun tunnelResumesSavedEndpointsAndPrefersOnlyMatchingHiddenAccess() {
        val host = "192.0.2.1"
        val identity = VpnIdentity(host, "primary")
        val ssh = Vps("ssh", "VPS", host, 22, "root", identity, pin = "pinned")
        val other = ssh.copy(id = "other", user = "operator", identity = VpnIdentity(host, "other"))
        val unverified = ssh.copy(id = "unverified", verified = false)
        val hidden = ServerProfile("admin", "Home", host, 1024, 1027, "secret", enabled = false, hiddenFromRoutes = true)
        val directory = VpnDirectoryProfiles(listOf(hidden), mapOf(hidden.id to identity))
        val restore = SavedConnection.Profile(hidden, identity)

        assertEquals(emptyList<SavedConnection>(), savedConnections(emptyList(), VpnDirectoryProfiles()))
        assertEquals(listOf(SavedConnection.Ssh(ssh)), savedConnections(listOf(ssh), VpnDirectoryProfiles()))
        assertEquals(listOf(restore), savedConnections(emptyList(), directory))
        val removed = setOf(hidden.id)
        assertEquals(emptyList<SavedConnection>(), savedConnections(emptyList(), directory, removed))
        assertEquals(listOf(SavedConnection.Ssh(ssh)), savedConnections(listOf(ssh), directory, removed))
        assertEquals(listOf(restore), savedConnections(emptyList(), directory, setOf("other")))
        assertEquals(listOf(restore, SavedConnection.Ssh(other), SavedConnection.Ssh(unverified)),
            savedConnections(listOf(ssh, other, unverified), directory))
        assertEquals(listOf(SavedConnection.Ssh(ssh)), savedConnections(listOf(ssh), directory.copy(identities = emptyMap())))
        assertEquals(listOf(SavedConnection.Ssh(ssh)), savedConnections(listOf(ssh),
            directory.copy(profiles = listOf(hidden.copy(requiresInvitation = true)))))
    }

    @Test fun tunnelBorrowsOnlyTheOpenInvitationAndRestoresItOnce() = runBlocking {
        val saved = ServerProfile("profile", "Server", "192.0.2.1", 12000, 12000, "ref")
        val identity = VpnIdentity(saved.address, "key")
        val target = VpnAdminTarget(saved.id, identity, "admin")
        fun tunnel(client: String) = mapOf(saved.id to ServerSession(saved.address, 0, 12000, 12000,
            "fixture", "${saved.id}/key/$client"))
        val events = mutableListOf<String>()
        val handoff = AdministrationHandoff(this, { events += "close:$it" }) { profile, selected ->
            assertEquals(saved, profile)
            assertEquals(target, selected)
            events += "open"
            true
        }
        handoff.switchTo(tunnel("admin"))
        handoff.switchTo(emptyMap())
        yield()
        assertEquals(emptyList<String>(), events)
        handoff.connected(saved, target)
        handoff.switchTo(tunnel("user"))
        assertEquals(emptyList<String>(), events)
        handoff.switchTo(tunnel("admin"))
        handoff.switchTo(tunnel("admin"))
        assertEquals(listOf("close:${identity.cardId}"), events)
        assertEquals(true, handoff.pending(identity.cardId))
        handoff.switchTo(emptyMap())
        handoff.switchTo(emptyMap())
        yield()
        assertEquals(listOf("close:${identity.cardId}", "open"), events)
        assertEquals(false, handoff.pending(identity.cardId))
        handoff.switchTo(tunnel("admin"))
        handoff.switchTo(emptyMap())
        handoff.switchTo(tunnel("admin"))
        yield()
        assertEquals(1, events.count { it == "open" })
        handoff.switchTo(emptyMap())
        yield()
        assertEquals(2, events.count { it == "open" })
    }

    @Test fun changedOrForgottenInvitationAndFailedRestoreDoNotReconnectLater() = runBlocking {
        val saved = ServerProfile("profile", "Server", "192.0.2.1", 12000, 12000, "ref")
        val identity = VpnIdentity(saved.address, "key")
        val target = VpnAdminTarget(saved.id, identity, "admin")
        val tunnel = mapOf(saved.id to ServerSession(saved.address, 0, 12000, 12000, "fixture", "profile/key/admin"))
        var attempts = 0
        val handoff = AdministrationHandoff(this, {}) { _, _ -> attempts++; false }
        for (profiles in listOf(emptyList(), listOf(saved.copy(secretRef = "new")))) {
            handoff.connected(saved, target)
            handoff.switchTo(tunnel)
            handoff.retain(profiles)
            handoff.switchTo(emptyMap())
            yield()
        }
        handoff.connected(saved, target)
        handoff.switchTo(tunnel)
        handoff.forget(identity.cardId)
        handoff.switchTo(emptyMap())
        yield()
        assertEquals(0, attempts)
        handoff.connected(saved, target)
        repeat(2) {
            handoff.switchTo(tunnel)
            handoff.switchTo(emptyMap())
            yield()
        }
        assertEquals(1, attempts)
        assertEquals(false, handoff.pending(identity.cardId))
    }

    @Test fun directManagementOffersBothKindsOfInvitationOnlyForTheVerifiedServer() {
        val identity = VpnIdentity("192.0.2.1", "key")
        val ssh = Vps("ssh", "VPS", identity.host, 22, "operator", identity, pin = "pinned")
        val visible = ServerProfile("visible", "VPS", identity.host, 1024, 1027, "local-1")
        val hidden = visible.copy(id = "hidden", secretRef = "local-2", enabled = false, hiddenFromRoutes = true)
        val other = visible.copy(id = "other", secretRef = "local-3")
        val pending = visible.copy(id = "pending", requiresInvitation = true)
        val identities = mapOf(visible.id to identity, hidden.id to identity, other.id to identity.copy(publicKey = "other"))
        val card = administrationCards(listOf(ssh), listOf(visible), identities).single()
        assertEquals(listOf(visible), card.directProfiles)
        val cards = administrationCards(listOf(ssh), listOf(visible, hidden, other, pending), identities)
        assertEquals(listOf(visible, hidden), cards.single { it.identity == identity }.directProfiles)
        assertEquals(emptyList<ServerProfile>(), cards.single { it.identity == null }.directProfiles)
        assertEquals(listOf(hidden), card.copy(profiles = listOf(pending, hidden)).directProfiles)
        assertEquals(listOf(visible), card.copy(ssh = emptyList()).directProfiles)
    }

    @Test fun activeTunnelChecksOnlyItsOwnCardAndDoesNotClaimRightsBeforeConfirmation() {
        val identity = VpnIdentity("192.0.2.1", "key")
        val profile = ServerProfile("visible", "VPS", identity.host, 1024, 1027, "local")
        val card = administrationCards(emptyList(), listOf(profile), mapOf(profile.id to identity)).single()
        val pending = card.pendingTunnelAccess(setOf(profile.id))
        assertEquals(true, pending.checkingTunnel)
        assertEquals(null, pending.route)
        assertEquals(false, pending.overview("Не проверена").contains("Управление" to "Доступно"))
        assertEquals(false, card.pendingTunnelAccess(setOf("another")).checkingTunnel)
        assertEquals(false, card.pendingTunnelAccess(emptySet()).checkingTunnel)
        val denied = AdministrationAccess(channel = "Туннель MIGA", role = "Пользователь")
        assertEquals(listOf("Канал" to "Туннель MIGA", "Роль" to "Пользователь"), denied.overview())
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
