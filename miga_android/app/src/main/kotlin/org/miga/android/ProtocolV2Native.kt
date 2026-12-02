package org.miga.android

internal object ProtocolV2Native {
    init { System.loadLibrary("miga-v2") }
    external fun open(invitation: String, ip: Int, data: Int, control: Int, legacyUtc: Boolean): Long
    external fun rebind(handle: Long, data: Int, control: Int): Boolean
    external fun port(handle: Long): Int
    external fun ready(handle: Long): Boolean
    external fun sendStale(handle: Long): Boolean
    external fun dataSent(handle: Long, port: Int)
    external fun probeGeneration(handle: Long): Long
    external fun sendProbe(handle: Long, generation: Long, ip: Int)
    external fun encode(handle: Long, packet: ByteArray, port: Int): ByteArray?
    external fun decode(handle: Long, packet: ByteArray, port: Int): ByteArray?
    external fun verifyControlPorts(key: ByteArray, message: ByteArray, proof: ByteArray): Boolean
    external fun signAdmin(seed: ByteArray, transcript: ByteArray?): ByteArray?
    external fun close(handle: Long)
}
