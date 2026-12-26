// worker: the former worker module, kept only as a compatibility aggregate (module step 2, 2026-12-04). Its code lives in
// worker-core, worker-backup, worker-configuration, worker-devices, worker-policy and worker-operations; the composition
// root and the boot jar are in `app`. Nothing is compiled here. The project stays so that the commands written for
// the old module keep working without edits in files outside ui2/ (:worker:classes in the measurement selftests,
// :worker:unitTest in .github/workflows/validation.yml):
//   - `:worker:classes` compiles every worker module (api edges below);
//   - `:worker:unitTest` and `:worker:test` run the tests of every worker module in one JVM, and take --tests like before.
//     They are enabled only when named on the command line (a plain `./gradlew test` already runs each module's own
//     test task, so an always-on aggregate would run every worker test twice).
// New work addresses the module that owns the package (ui2/MODULE_MAP.yaml gradle_tests).
val parts = listOf("worker-core", "worker-backup", "worker-compliance", "worker-configuration", "worker-devices", "worker-policy", "worker-change", "worker-operations", "app")

dependencies {
    parts.forEach { api(project(":$it")) }
    // The shared test-support sources (ui2/test-support) compile into every module's test source set.
    testImplementation(libs.junit.jupiter)
}

parts.forEach { evaluationDependsOn(":$it") }

val requestedByName = gradle.startParameter.taskNames.any {
    it.removePrefix(":") in setOf("worker:test", "worker:unitTest")
}

// The few audited files under ui2/worker/src (three transport classes, four secret-shaped test fixtures) keep their paths
// because .gitleaks.toml and security/baseline.yaml pin exact locations; the worker-* build files compile them. This
// project compiles no sources of its own.
tasks.named("compileJava") { enabled = false }
tasks.named("processResources") { enabled = false }
tasks.named("compileTestJava") { enabled = false }
tasks.named("processTestResources") { enabled = false }

listOf("test", "unitTest").forEach { taskName ->
    tasks.named<Test>(taskName) {
        enabled = requestedByName
        val partTests = parts.map { rootProject.project(":$it").the<SourceSetContainer>()["test"] }
        dependsOn(parts.map { ":$it:testClasses" })
        testClassesDirs = files(partTests.map { it.output.classesDirs })
        classpath = files(partTests.map { it.runtimeClasspath })
        // No test class under this project of its own.
        filter.isFailOnNoMatchingTests = false
    }
}
