// The Android SDK is a plain Kotlin/JVM library: no Android dependency, so it runs on every API level (21+) and its
// tests run on any JVM. Add it to an app as a module (`implementation(project(":meshy-client"))`) or as the jar.
plugins {
    kotlin("jvm") version "2.1.21"
    `java-library`
}

group = "meshy"
version = "1.0.0"

repositories { mavenCentral() }

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11) }
}

dependencies {
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}

tasks.test {
    useJUnitPlatform()
    testLogging { events("passed", "failed") }
}

// `gradle smoke` walks every request kind against a running daemon (tests/e2e-sdks.sh sets the environment).
tasks.register<JavaExec>("smoke") {
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("meshy.client.SmokeKt")
}
