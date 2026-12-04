// worker-core: what every worker role shares -- the device transports (ssh, https, xmlapi), the confirm claim helpers,
// transcript, health, credential resolvers, the database pool and the classes the device-facing modules both use.
// Module step 2 (docs/design/FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md): the former `worker` module is split into
// this core plus worker-backup/-configuration/-devices/-policy/-operations; `app` assembles the boot jar. Moves only:
// every package name is unchanged. Contract §2: platform-core, persistence, capability-registry, job-engine.
// Shared test helpers other worker modules' tests use (RecordingLifecycleSink, TranscriptAssertions).
plugins {
    `java-test-fixtures`
}

dependencies {
    api(project(":platform-core"))
    api(project(":persistence"))
    api(project(":capability-registry"))
    api(project(":job-engine"))

    // Reuse the service JDBC starter artifacts for the bounded worker pool.
    implementation(libs.hikari)
    implementation(libs.slf4j.api)

    // ssh_exec transport adapter (contract section 5, module-placement table row "ssh_exec adapter... worker"). No test in
    // this environment exercises this against a real network endpoint or a real device.
    implementation(libs.jsch)
    implementation(libs.jackson.databind)

    testFixturesApi(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jooq)
    testImplementation(libs.spring.boot.starter.test)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// Three transport classes stay at their audited paths under ui2/worker/src/main (security/baseline.yaml accepts the semgrep
// findings at exact file:line locations); they are compiled into this module.
tasks.named<JavaCompile>("compileJava") {
    source(fileTree("../worker/src/main/java") { include("**/transport/https/HttpsDeviceClient.java", "**/transport/ssh/SshTransportSession.java", "**/transport/xmlapi/PanXmlApiTransport.java") })
}
