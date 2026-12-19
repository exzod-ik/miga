plugins { id("org.jetbrains.kotlin.jvm") }

kotlin { jvmToolchain(17) }

dependencies { testImplementation("junit:junit:4.13.2") }

tasks.test {
    useJUnit()
    if (System.getProperty("os.name").startsWith("Windows") &&
        providers.gradleProperty("migaDirectJvm").orNull != "true") {
        exclude("org/miga/core/LocalDirectSocksTest.class",
            "org/miga/core/LocalDirectSocksIdleTest.class",
            "org/miga/core/LocalDirectSocksStallTest.class")
    }
}

val deviceTests by configurations.creating {
    isCanBeConsumed = true
    isCanBeResolved = false
}
val deviceTestJar by tasks.registering(Jar::class) {
    archiveClassifier.set("device-tests")
    from(sourceSets.test.get().output)
    include("android-ipv4.tsv", "org/miga/core/DnsRoutingTest*.class", "org/miga/core/StaticIpv4RulesTest*.class",
        "org/miga/core/MultiTunnelEngineTest*.class", "org/miga/core/TestAssertionsKt.class")
}
artifacts.add(deviceTests.name, deviceTestJar)
