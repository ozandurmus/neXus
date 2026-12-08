// integration-tests: real-PostgreSQL-16 Flyway lifecycle and cross-component
// contract tests; production code forbidden. Production modules are
// test-scope fixtures only.
//
// UI2_0_B1_02_SCHEMA_V1_CONTRACT.md §7 names Testcontainers as the carrier;
// the load-bearing requirement is a real PostgreSQL 16 server. Ui2PostgresFixture
// therefore accepts either an already-running server via UI2_TEST_JDBC_URL or a
// Testcontainers postgres:16 container, and fails closed when neither exists --
// hence both the Testcontainers dependency and a direct JDBC/Flyway one.
//
// Flyway, the PostgreSQL driver and jOOQ are declared testImplementation (not
// merely inherited at runtime through :persistence's `implementation` scope)
// because the harness and its tests name MigrateResult, PGSimpleDataSource and
// DSLContext in their own source.
dependencies {
    testImplementation(project(":platform-core"))
    testImplementation(project(":persistence"))
    testImplementation(project(":persistence-policy"))
    testImplementation(project(":persistence-devices"))
    testImplementation(project(":persistence-configuration"))
    testImplementation(project(":persistence-failover"))
    testImplementation(project(":persistence-diagnostics"))
    testImplementation(project(":persistence-script"))
    testImplementation(project(":persistence-platform"))
    testImplementation(project(":capability-registry"))
    testImplementation(project(":job-engine"))
    // ldap-adapter and service are named directly (not only pulled in
    // transitively) so this module's own test sources can reference
    // UnboundIdOperatorBindAdapter, LoginController, LoginFlow, RbacEvaluator
    // and RoleBindingAdminService by type -- the directory-backed identity
    // tests in identity/ exercise the real adapter over a real socket
    // (UnboundID's in-process InMemoryDirectoryServer), never a
    // Testcontainers/container-runtime carrier.
    testImplementation(project(":ldap-adapter"))
    testImplementation(project(":service"))
    // AiviewReachableRoutes: the aiview route enumeration shared with the service's static masking audit.
    testImplementation(testFixtures(project(":service")))
    testImplementation(project(":sanitizer"))
    // AiviewPacketCaseViewsSweepTest builds a case DuckDB with the real engine (CaseRunner, ProjectStore, Topology).
    testImplementation(project(":packet-analysis"))

    testImplementation(libs.junit.jupiter)
    testImplementation(libs.testcontainers)
    testImplementation(libs.testcontainers.postgresql)
    testImplementation(libs.testcontainers.junit.jupiter)

    testImplementation(libs.flyway.core)
    testImplementation(libs.postgresql)
    testImplementation(libs.hikari)
    testImplementation(libs.jooq)
    // UnboundID SDK: already a repository dependency (ldap-adapter/build.gradle.kts),
    // named directly here because this module's tests construct an
    // InMemoryDirectoryServer, not merely the adapter class above it.
    testImplementation(libs.unboundid.ldapsdk)
    // service declares spring-boot-starter-webmvc as `implementation`, which
    // java-library does not expose to a consumer's compile classpath;
    // LoginController's HttpServletResponse parameter type is named
    // directly in this module's test source, so the same dependency is
    // repeated here -- with the same Jackson 2-only web stack as :service
    // (see service/build.gradle.kts).
    testImplementation(libs.spring.boot.starter.webmvc) {
        exclude(group = "org.springframework.boot", module = "spring-boot-starter-jackson")
    }
    testImplementation(libs.spring.boot.jackson2)
    // The in-process test ADFS (saml/TestAdfsSamlIdp) builds, signs and encrypts assertions with OpenSAML 5 and a runtime-generated
    // key pair; the service itself declares the library as `implementation`, which a consumer's compile classpath does not see.
    testImplementation(libs.spring.security.saml2.service.provider)
    // Already used by service; the schedule round-trip tests call JdbcTemplate directly.
    testImplementation(libs.spring.boot.starter.jdbc)
    testRuntimeOnly(libs.flyway.database.postgresql)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// CI shows a failure's full assertion message (the characterization golden prints the differing block) and stderr.
tasks.withType<Test>().configureEach {
    // The HTTP characterization golden records Content-Language: pin the JVM locale so CI (C.UTF-8 -> "en") and
    // workstations ("en-US"/"tr-TR") record the same surface (2026-11-16).
    jvmArgs("-Duser.language=en", "-Duser.country=US", "-Duser.timezone=UTC")
    // No test here talks to the compliance service. Without this the application resolves its cluster DNS name
    // (ui2-compliance.ui2.svc.cluster.local) on every compliance health or evaluate call; on a host or pod with a slow
    // or unreachable resolver each lookup waits, and the aiview sweeps' compliance requests add those waits up (found
    // while chasing the sweep's 60 s read timeouts, 2026-12-06). A closed loopback port is refused at once everywhere.
    environment("OVERWATCH_COMPLIANCE_SERVICE_URL", "http://127.0.0.1:9")
    testLogging {
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        showCauses = true
        showStackTraces = true
        events("failed", "standard_error")
        showStandardStreams = false
    }
}
