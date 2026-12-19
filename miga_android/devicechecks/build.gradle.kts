import com.android.build.api.artifact.SingleArtifact
import java.util.concurrent.TimeUnit

plugins { id("com.android.application") }

android {
    namespace = "org.miga.android.devicechecks"
    compileSdk = 37
    defaultConfig {
        applicationId = "org.miga.android.devicechecks"
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"
    }
    sourceSets.getByName("main").kotlin.directories.add(layout.buildDirectory.dir("generated/checks").get().asFile.absolutePath)
    sourceSets.getByName("main").jniLibs.directories.apply {
        clear()
        add(rootProject.file("../Build/android/jni").absolutePath)
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core"))
    implementation(project(mapOf("path" to ":core", "configuration" to "deviceTests")))
    implementation("junit:junit:4.13.2")
}

val prepareChecks = tasks.register<Sync>("prepareChecks") {
    from("../core/src/test/kotlin") { include("**/LocalDirectSocks*Test.kt") }
    from("../app/src/androidTest/kotlin") { include("**/NativeLoadInstrumentation.kt") }
    from("../app/src/main/kotlin") {
        include("**/ProtocolV2Native.kt", "**/UdpWarmupConfig.kt", "**/AdministrationError.kt", "**/TProxyService.kt")
    }
    into(layout.buildDirectory.dir("generated/checks"))
}
tasks.named("preBuild") { dependsOn(prepareChecks, ":app:verifyProtocolV2Libraries") }

androidComponents.onVariants(androidComponents.selector().withBuildType("debug")) { variant ->
    val apkDir = variant.artifacts.get(SingleArtifact.APK)
    val loader = variant.artifacts.getBuiltArtifactsLoader()
    val adbFile = androidComponents.sdkComponents.adb
    val selected = providers.environmentVariable("ANDROID_SERIAL")
    tasks.register("directTest") {
        group = "verification"
        description = "Run LocalDirectSocks on the connected Android phone"
        inputs.dir(apkDir)
        doLast {
            val adb = adbFile.get().asFile
            val log = temporaryDir.resolve("adb.log")
            fun runAdb(vararg args: String, timeout: Long = 30): String {
                val process = ProcessBuilder(adb.absolutePath, *args).apply {
                    environment().keys.removeAll { it.startsWith("MIGA_RELEASE_") }
                    redirectErrorStream(true)
                    redirectOutput(log)
                }.start()
                try {
                    check(process.waitFor(timeout, TimeUnit.SECONDS)) {
                        "ADB timed out after $timeout s. " + log.readText()
                    }
                    val output = log.readText()
                    check(process.exitValue() == 0) { "ADB failed. $output" }
                    return output
                } finally {
                    if (process.isAlive) process.destroyForcibly()
                }
            }

            val target = selected.orNull?.trim()?.takeIf { it.isNotEmpty() }
            val devices = runAdb("devices").lineSequence().map { it.trim().split(Regex("\\s+")) }
                .filter { it.size == 2 && it[1] == "device" }
                .map { it[0] }
                .filter { !it.startsWith("emulator-") && (target == null || it == target) }
                .toList()
            if (devices.size != 1) {
                val reason = if (devices.isEmpty()) "No authorized Android phone available."
                    else "Several Android devices available. Set ANDROID_SERIAL to select one."
                logger.warn("WARNING: $reason 14 LocalDirectSocks tests NOT RUN.")
                return@doLast
            }

            val serial = devices.single()
            val apk = checkNotNull(loader.load(apkDir.get())) { "Missing Device Checks APK" }
            check(apk.applicationId == "org.miga.android.devicechecks") { "Unexpected test package" }
            val install = runAdb("-s", serial, "install", "-r", "-t", "--no-incremental",
                apk.elements.single().outputFile, timeout = 90)
            check(install.lineSequence().any { it.trim() == "Success" }) { "Device Checks install failed. $install" }
            val output = runAdb("-s", serial, "shell", "am", "instrument", "-w", "-r", "-e", "suite", "direct",
                "${apk.applicationId}/org.miga.android.NativeLoadInstrumentation", timeout = 120)
            logger.lifecycle(output)
            val lines = output.lines().map { it.trim() }
            fun result(key: String) = lines.singleOrNull { it.startsWith("INSTRUMENTATION_RESULT: $key=") }
                ?.substringAfter('=')?.toIntOrNull()
            check(lines.singleOrNull { it.startsWith("INSTRUMENTATION_CODE:") } == "INSTRUMENTATION_CODE: -1" &&
                result("tests") == 14 && result("failures") == 0 && result("ignored") == 0) {
                "LocalDirectSocks device tests failed or incomplete. See the instrumentation output above."
            }
            logger.lifecycle("LocalDirectSocks: 14/14 passed on Android")
        }
    }
}
