// worker-devices: inventory and discovery (packages worker.inventory, worker.discovery). Depends on worker-core, worker-backup and worker-configuration.
// Shared test helper: inventory.Fixtures and the fixtures/inventory resources (worker-operations failover tests read them too).
plugins {
    `java-test-fixtures`
}

dependencies {
    api(project(":worker-core"))
    api(project(":worker-backup"))
    api(project(":worker-configuration"))
    implementation(libs.slf4j.api)
    implementation(libs.jsch)
    implementation(libs.jackson.databind)

    testFixturesApi(libs.junit.jupiter)
    testImplementation(testFixtures(project(":worker-core")))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jooq)
    testImplementation(libs.spring.boot.starter.test)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// Three synthetic secret-shaped test fixtures stay at their audited paths under ui2/worker/src/test (.gitleaks.toml and
// security/baseline.yaml allowlist exact paths); they are compiled into this module's tests.
tasks.named<JavaCompile>("compileTestJava") {
    source(fileTree("../worker/src/test/java") { include("**/discovery/cp/StoreBackedSshCredentialResolverTest.java", "**/discovery/pan/PanFixtures.java", "**/discovery/pan/StoreBackedPanCredentialResolverTest.java") })
}
