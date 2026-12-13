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
