pluginManagement {
    repositories {
        // Maven Central ONLY: the Spring Boot plugin marker POM Central publishes is the one whose sha256 Central
        // also publishes, so every entry in gradle/verification-metadata.xml can be cross-checked against Central.
        // The Gradle plugin portal serves its own generated marker with a different checksum; with the portal as a
        // fallback, a cold-cache CI run that missed Central once failed dependency verification (2026-12-02, PR 1559,
        // ship failure class 25). The build applies no plugin that only the portal publishes.
        mavenCentral()
    }
}

// UI 2.0 — B1-1 skeleton.
//
// Twelve Java subprojects, per contract Correction C-1: `frontend` is a
// build-time npm workspace driven by a root Exec task, NOT a Gradle
// subproject. `./ui2/gradlew -p ui2 projects` must list exactly these
// twelve entries.
rootProject.name = "ui2"

include(
    "platform-core",
    "persistence",
    // Module independence phase 2, step 4b (2026-12-08): "persistence" stays the shared core; one slice per unit of the 4a map.
    "persistence-policy",
    "persistence-devices",
    "persistence-configuration",
    "persistence-failover",
    "persistence-diagnostics",
    "persistence-script",
    "persistence-platform",
    "capability-registry",
    "job-engine",
    "ldap-adapter",
    "service",
    // Module step 2 (2026-12-04): worker is a compatibility aggregate; the code is in worker-* and app.
    "worker",
    "worker-core",
    "worker-backup",
    "worker-compliance",
    "worker-configuration",
    "worker-devices",
    "worker-policy",
    "worker-change",
    "worker-operations",
    "app",
    "scheduler",
    "cli",
    "architecture-tests",
    "integration-tests",
    // Data Sanitizer engine (docs/design/DATA_SANITIZER_CONTRACT.md §4).
    "sanitizer",
    "packet-analysis",
)

// gradle/libs.versions.toml is auto-detected by Gradle's default version
// catalog convention as the "libs" catalog; no explicit
// dependencyResolutionManagement block is needed (and declaring one here
// too triggers "you can only call the 'from' method a single time").
