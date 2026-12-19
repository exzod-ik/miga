package org.miga.android

internal sealed interface VpsOutcome {
    data class Message(val value: String) : VpsOutcome
    data object Checking : VpsOutcome
    data class Connected(val probe: VpsAccess.Probe) : VpsOutcome
    data object Closed : VpsOutcome

    fun disconnected(): VpsOutcome = when (this) {
        Checking, is Connected -> Closed
        else -> this
    }

    fun visible(sshRequested: Boolean, connected: Boolean, managingBySsh: Boolean): VpsOutcome? = when (this) {
        Closed -> takeUnless { sshRequested || connected }
        Checking -> takeIf { connected }
        is Connected -> takeIf { connected && (probe != VpsAccess.Probe.MANAGED || managingBySsh) }
        is Message -> this
    }
}
