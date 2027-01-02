import java.security.MessageDigest
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val protocolJniDir = rootProject.layout.projectDirectory.dir("../Build/android/jni")

val releaseStorePath = providers.environmentVariable("MIGA_RELEASE_STORE_FILE").orNull
val releaseStorePassword = providers.environmentVariable("MIGA_RELEASE_STORE_PASSWORD").orNull
val releaseKeyAlias = providers.environmentVariable("MIGA_RELEASE_KEY_ALIAS").orNull
val releaseKeyPassword = providers.environmentVariable("MIGA_RELEASE_KEY_PASSWORD").orNull
val qaRelease = providers.gradleProperty("migaQaRelease").orNull == "true"
val endToEnd = providers.gradleProperty("migaE2e").orNull == "true"
val serverAssets = providers.gradleProperty("migaServerAssets").map { file(it) }
val prepareLifecycle = tasks.register<Sync>("prepareLifecycle") {
    from(rootProject.file("../MIGA Agent/Administration/server-lifecycle.py"))
    into(layout.buildDirectory.dir("generated/lifecycleAssets"))
}
val releaseSigningValues = listOf(releaseStorePath, releaseStorePassword, releaseKeyAlias, releaseKeyPassword)
val releaseSigningEnabled = releaseSigningValues.all { !it.isNullOrBlank() }
check(releaseSigningValues.none { !it.isNullOrBlank() } || releaseSigningEnabled) {
    "Set all four MIGA_RELEASE_* environment variables to sign the release APK."
}

android {
    namespace = "org.miga.android"
    compileSdk = 37

    flavorDimensions += "distribution"
    productFlavors {
        create("selfHosted") {
            dimension = "distribution"
            applicationIdSuffix = ".selfhosted"
        }
        create("googlePlay") { dimension = "distribution" }
    }

    defaultConfig {
        applicationId = "org.miga.android"
        minSdk = 29
        targetSdk = 37
        versionCode = 23
        versionName = "1.4.1"
        testInstrumentationRunner = when {
            endToEnd -> "org.miga.android.EndToEndInstrumentation"
            providers.gradleProperty("routingScaleTest").orNull == "true" -> "org.miga.android.RoutingScaleInstrumentation"
            else -> "org.miga.android.NativeLoadInstrumentation"
        }
    }
    sourceSets.getByName("androidTest").kotlin.directories.add(layout.buildDirectory.dir("generated/directTests").get().asFile.absolutePath)
    sourceSets.getByName("main").assets.directories.add(layout.buildDirectory.dir("generated/lifecycleAssets").get().asFile.absolutePath)
    serverAssets.orNull?.let {
        sourceSets.getByName("main").assets.directories.add(it.absolutePath)
    }
    sourceSets.getByName("main").jniLibs.directories.apply {
        clear()
        add(protocolJniDir.asFile.absolutePath)
    }
    buildFeatures { compose = true }
    val releaseSigningConfig = if (releaseSigningEnabled) {
        signingConfigs.create("release") {
            storeFile = file(requireNotNull(releaseStorePath))
            storePassword = requireNotNull(releaseStorePassword)
            keyAlias = requireNotNull(releaseKeyAlias)
            keyPassword = requireNotNull(releaseKeyPassword)
        }
    } else null
    buildTypes {
        getByName("debug") {
            versionNameSuffix = "-qa"
            if (endToEnd) applicationIdSuffix = ".e2e"
        }
        getByName("release") {
            signingConfig = releaseSigningConfig
            if (qaRelease) versionNameSuffix = "-qa"
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("com.github.mwiede:jsch:2.28.0")
    implementation("com.google.code.gson:gson:2.13.2")
    implementation(project(":core"))
    implementation(platform("androidx.compose:compose-bom:2026.02.01"))
    implementation("androidx.activity:activity-compose:1.8.2")
    implementation("androidx.activity:activity-ktx:1.8.2")
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.4")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("androidx.datastore:datastore-preferences:1.2.1")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.bouncycastle:bcpkix-jdk18on:1.80.2")
    androidTestImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20260814")
}

val protocolNativeInputs = rootProject.fileTree("..") {
    include("miga_android/app/src/main/cpp/ProtocolV3Jni.cpp")
    include("miga_android/build-v2.py", "miga_android/app/src/main/cpp/ProtocolV2Jni.cpp")
    include("miga_client/src/ProtocolV2Session.cpp", "miga_client/include/ProtocolV2Session.h")
    include("miga_client/src/ProtocolV3Session.cpp", "miga_client/include/ProtocolV3Session.h")
    include("Shared/ProtocolV2.*", "Shared/ProtocolV3.*", "Shared/ProtocolV2Packets.*", "Shared/ControlPortSignature.h", "Shared/InternetChecksum.*", "Shared/nlohmann/**/*.hpp")
    include("dependencies/manifest.json", "dependencies/libsodium-*.tar.gz", "dependencies/noise-c-*.tar.gz")
}
val protocolAbis = listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
val repositoryDir = rootProject.projectDir.parentFile

fun nativeDigest(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { stream ->
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val count = stream.read(buffer)
            if (count < 0) break
            digest.update(buffer, 0, count)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

val verifyProtocolV2Libraries = tasks.register("verifyProtocolV2Libraries") {
    inputs.files(protocolNativeInputs)
    inputs.files(protocolAbis.flatMap { abi ->
        listOf(protocolJniDir.file("$abi/libmiga-v2.so"), protocolJniDir.file("$abi/libmiga-v2.sha256"))
    })
    doLast {
        val expected = protocolNativeInputs.files.associate {
            it.relativeTo(repositoryDir).invariantSeparatorsPath to nativeDigest(it)
        }
        protocolAbis.forEach { abi ->
            val directory = protocolJniDir.dir(abi)
            val binary = directory.file("libmiga-v2.so").asFile
            val stamp = directory.file("libmiga-v2.sha256").asFile
            val instruction = "Run build-v2.py with the installed NDK before packaging."
            check(binary.isFile && stamp.isFile) { "Missing v2 library or build stamp for $abi. $instruction" }
            val recorded = stamp.readLines().associate { line -> line.substringAfter(' ') to line.substringBefore(' ') }
            check(recorded == expected + (binary.name to nativeDigest(binary))) {
                "Stale v2 library for $abi. $instruction"
            }
        }
    }
}
val verifyHevLibraries = tasks.register("verifyHevLibraries") {
    val manifest = rootProject.file("hev.properties")
    val recipe = rootProject.file("build-hev.ps1")
    inputs.files(manifest, recipe)
    inputs.files(protocolAbis.flatMap { abi ->
        listOf("so", "sha256").map { protocolJniDir.file("$abi/libhev-socks5-tunnel.$it") }
    })
    doLast {
        val version = Properties().apply { manifest.inputStream().use { load(it) } }
        val manifestHash = nativeDigest(manifest)
        val recipeHash = nativeDigest(recipe)
        protocolAbis.forEach { abi ->
            val directory = protocolJniDir.dir(abi)
            val binary = directory.file("libhev-socks5-tunnel.so").asFile
            val stamp = directory.file("libhev-socks5-tunnel.sha256").asFile
            val instruction = "Run build-hev.ps1 with the installed NDK before packaging."
            check(binary.isFile && stamp.isFile) { "Missing HEV library or build stamp for $abi. $instruction" }
            val expected = listOf("abi=$abi", "commit=" + version.getProperty("commit"), "ndk=" + version.getProperty("ndk"),
                "manifest=$manifestHash", "recipe=$recipeHash", "binary=" + nativeDigest(binary))
            check(stamp.readLines() == expected) { "Stale HEV library for $abi. $instruction" }
        }
    }
}
tasks.named("preBuild") { dependsOn(verifyProtocolV2Libraries, verifyHevLibraries, prepareLifecycle) }

abstract class GenerateServerAssets : Exec() {
    @get:OutputDirectory
    abstract val assetsDirectory: DirectoryProperty
}

if (!serverAssets.isPresent) {
    val serverBinary = repositoryDir.resolve("Build/miga_server/bin/x64/Release/miga_server")
    val bundleBuilder = repositoryDir.resolve("miga_server/build-vpn-install-bundle.py")
    val bundleInputs = rootProject.fileTree("..") {
        include("miga_server/ServerVersion.inc", "miga_server/install-v2.sh", "miga_server/install.sh")
        include("miga_server/prepare-dependencies.sh", "miga_server/update-v2.py")
        include("LICENSE.txt", "MigaInstaller.Wix/OpenSSL-LICENSE.txt")
        include("dependencies/manifest.json", "dependencies/libsodium-*.tar.gz", "dependencies/noise-c-*.tar.gz")
    }
    val generateServerAssets = tasks.register<GenerateServerAssets>("generateServerAssets") {
        inputs.files(serverBinary, bundleBuilder, bundleInputs)
        doFirst {
            check(serverBinary.isFile) {
                "Missing Linux server ELF at $serverBinary. Build the Linux server in Release configuration first."
            }
            commandLine(
                "python", "-B", bundleBuilder.absolutePath,
                "--server", serverBinary.absolutePath,
                "--server-sha256", nativeDigest(serverBinary),
                "--assets-dir", assetsDirectory.get().asFile.absolutePath,
            )
        }
    }
    androidComponents.onVariants { variant ->
        if (variant.buildType == "debug" || (variant.buildType == "release" && qaRelease)) {
            variant.sources.assets?.addGeneratedSourceDirectory(generateServerAssets, GenerateServerAssets::assetsDirectory)
        }
    }
}

val verifyServerReleaseAssets = tasks.register("verifyServerReleaseAssets") {
    inputs.files(serverAssets.map { root -> listOf(root.resolve("vpn-server/server-bundle.dat"), root.resolve("vpn-server/SHA256SUMS")) }
        .orElse(emptyList()))
    doLast {
        val directory = checkNotNull(serverAssets.orNull) { "Pass -PmigaServerAssets with the reviewed Linux VPN installation archive." }
        val bundle = directory.resolve("vpn-server/server-bundle.dat")
        val checksum = directory.resolve("vpn-server/SHA256SUMS")
        check(bundle.isFile && checksum.isFile) { "Missing Linux VPN installation archive or checksum." }
        val expected = checksum.readLines().singleOrNull()?.substringBefore("  ")
        check(expected != null && Regex("[0-9a-f]{64}").matches(expected) && nativeDigest(bundle) == expected) {
            "Linux VPN installation archive checksum mismatch."
        }
    }
}
tasks.matching {
    (it.name.endsWith("ReleaseBuild") && it.name.startsWith("pre") && (!qaRelease || serverAssets.isPresent)) ||
        (it.name.endsWith("DebugBuild") && it.name.startsWith("pre") && serverAssets.isPresent)
}.configureEach { dependsOn(verifyServerReleaseAssets) }

tasks.matching { it.name.matches(Regex("package(SelfHosted|GooglePlay)(Debug|Release)")) }.configureEach {
    dependsOn(":devicechecks:directTest")
}

val prepareDirectDeviceTests = tasks.register<Sync>("prepareDirectDeviceTests") {
    from("../core/src/test/kotlin") { include("**/LocalDirectSocks*Test.kt") }
    into(layout.buildDirectory.dir("generated/directTests"))
}
tasks.matching { it.name.endsWith("DebugAndroidTestBuild") && it.name.startsWith("pre") }.configureEach { dependsOn(prepareDirectDeviceTests) }
