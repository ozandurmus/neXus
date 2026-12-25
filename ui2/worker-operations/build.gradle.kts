// worker-operations: failover, diagnostic, static route, support bundle, SNMP, path validation, system log, script runner and packet analysis claim loops. Depends on worker-core only.
dependencies {
    api(project(":worker-core"))
    implementation(project(":persistence-failover"))
    implementation(project(":persistence-diagnostics"))
    // The topology source storage (V439) the Cisco ACI APIC read writes.
    implementation(project(":persistence-devices"))
    // Tufin rule queries: which firewalls a collected policy is bound to (read only).
    implementation(project(":persistence-policy"))
    implementation(project(":packet-analysis"))
    implementation(libs.slf4j.api)
    implementation(libs.jsch)
    // SNMPv3 device metrics poller (worker/snmp): GET and GETBULK of gated OIDs only, never SET.
    implementation(libs.snmp4j)
    implementation(libs.jackson.databind)

    testImplementation(testFixtures(project(":worker-core")))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jooq)
    testImplementation(libs.spring.boot.starter.test)
    testRuntimeOnly(libs.junit.platform.launcher)
    // The F5 SSH measurement runs end to end against an in-process Apache MINA sshd: the jars Gradle itself ships, as for the
    // service module's upload tests, so no module enters the dependency lock or verification metadata.
    gradle.gradleHomeDir?.resolve("lib/plugins")?.let { plugins ->
        testImplementation(fileTree(plugins) { include("sshd-core-*.jar", "sshd-common-*.jar") })
    }
}

// A synthetic secret-shaped test fixture stays at its audited path under ui2/worker/src/test (.gitleaks.toml and
// security/baseline.yaml allowlist exact paths); it is compiled into this module's tests.
tasks.named<JavaCompile>("compileTestJava") {
    source(fileTree("../worker/src/test/java") { include("**/systemlog/redaction/LogRedactorTest.java") })
}
