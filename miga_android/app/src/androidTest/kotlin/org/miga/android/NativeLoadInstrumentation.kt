package org.miga.android

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import android.content.Intent
import hev.htproxy.TProxyService
import org.junit.runner.JUnitCore
import org.junit.runner.Description
import org.junit.runner.Request
import org.junit.runner.notification.RunListener
import org.miga.core.LocalDirectSocksTest
import org.miga.core.LocalDirectSocksIdleTest
import org.miga.core.LocalDirectSocksStallTest

/** Confirms that Android can load the packaged library and register its JNI methods. */
class NativeLoadInstrumentation : Instrumentation() {
    private var suite = "native"
    private var selectedTest: String? = null

    override fun onCreate(arguments: Bundle?) {
        suite = arguments?.getString("suite") ?: "native"
        selectedTest = arguments?.getString("test")
        super.onCreate(arguments)
        start()
    }

    override fun onStart() {
        super.onStart()
        val result = Bundle()
        try {
            if (suite == "route-echo") {
                check(targetContext.packageName == "org.miga.android.devicechecks")
                val destination = java.net.InetAddress.getByName("192.88.99.0")
                val payload = "MIGA-QA1".toByteArray()
                val until = android.os.SystemClock.elapsedRealtime() + 40000
                var passed = false
                java.net.DatagramSocket().use { socket ->
                    socket.connect(destination, 17777)
                    check(socket.localAddress.hostAddress == "10.254.83.2") { "Peer application has no MIGA route" }
                    socket.soTimeout = 750
                    while (!passed && android.os.SystemClock.elapsedRealtime() < until) {
                        socket.send(java.net.DatagramPacket(payload, payload.size))
                        val answer = java.net.DatagramPacket(ByteArray(64), 64)
                        try { socket.receive(answer) } catch (_: java.net.SocketTimeoutException) { continue }
                        passed = answer.data.copyOf(answer.length).contentEquals(payload)
                    }
                }
                result.putString("route-echo", if (passed) "passed" else "timeout")
                finish(if (passed) Activity.RESULT_OK else Activity.RESULT_CANCELED, result)
                return
            }
            if (targetContext.packageName == "org.miga.android.devicechecks") {
                startActivitySync(Intent().setClassName(targetContext.packageName,
                    "org.miga.android.devicechecks.CheckActivity").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
            require(suite in setOf("native", "direct", "routing")) { "Unknown test suite" }
            if (suite != "native") {
                val runnerThread = Thread.currentThread()
                val watchdog = Thread({
                    try {
                        Thread.sleep(90_000)
                        val timeout = Bundle()
                        timeout.putString("timeout", "$suite suite exceeded 90 seconds")
                        sendStatus(-1, timeout)
                        timeout.putString("runnerStack", runnerThread.stackTrace.joinToString("\n"))
                        finish(Activity.RESULT_CANCELED, timeout)
                    } catch (_: InterruptedException) { }
                }, "device-check-watchdog").apply { isDaemon = true; start() }
                val runner = JUnitCore()
                runner.addListener(object : RunListener() {
                    override fun testStarted(description: Description) {
                        sendStatus(1, Bundle().apply { putString("test", description.displayName) })
                    }
                    override fun testFinished(description: Description) {
                        sendStatus(0, Bundle().apply { putString("finished", description.displayName) })
                    }
                })
                val tests = try {
                    val classes = if (suite == "routing") {
                        check(targetContext.packageName == "org.miga.android.devicechecks")
                        listOf("DnsRoutingTest", "StaticIpv4RulesTest", "MultiTunnelEngineTest")
                            .map { Class.forName("org.miga.core.$it") }
                    } else listOf(LocalDirectSocksTest::class.java,
                        LocalDirectSocksIdleTest::class.java, LocalDirectSocksStallTest::class.java)
                    val requested = selectedTest
                    if (requested == null) runner.run(*classes.toTypedArray()) else {
                        val parts = requested.split("#", limit = 2)
                        require(parts.size == 2) { "Expected Class#method" }
                        val type = classes.single { it.simpleName == parts[0] }
                        runner.run(Request.method(type, parts[1]))
                    }
                } finally { watchdog.interrupt() }
                result.putInt("tests", tests.runCount)
                result.putInt("failures", tests.failureCount)
                result.putInt("ignored", tests.ignoreCount)
                result.putLong("elapsedMillis", tests.runTime)
                result.putString("details", tests.failures.joinToString("\n") { "${it.testHeader}: ${it.trace}" })
                finish(if (tests.wasSuccessful()) Activity.RESULT_OK else Activity.RESULT_CANCELED, result)
                return
            }
            TProxyService.TProxyIsRunning()
            check(ProtocolV2Native.port(0L) == 0)
            result.putString("nativeLoad", "ok")
            finish(Activity.RESULT_OK, result)
        } catch (failure: Throwable) {
            result.putString("nativeLoad", failure.javaClass.simpleName)
            finish(Activity.RESULT_CANCELED, result)
        }
    }
}
