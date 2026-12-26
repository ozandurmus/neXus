import org.gradle.api.tasks.testing.Test
import org.gradle.api.tasks.Exec
import org.gradle.api.tasks.SourceSetContainer

plugins {
    alias(libs.plugins.spring.boot) apply false
}

// UI 2.0 — B1-1 Gradle multi-module skeleton root build.
//
// Slice A scope only: no Docker/Containerfile work, no image build. The
// `frontend` npm workspace is driven from here as a root Exec-backed task
// per contract Correction C-1 — it is not a Gradle subproject.

val javaProjects = listOf(
    "platform-core",
    "persistence",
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
    "sanitizer",
    "packet-analysis",
)

subprojects {
    if (name in javaProjects) {
        apply(plugin = "java-library")

        // One security baseline, including modules that only use Jackson transitively.
        dependencies {
            add("api", platform(rootProject.extensions.getByType<VersionCatalogsExtension>().named("libs").findLibrary("jackson-bom").get()))
        }

        extensions.configure<JavaPluginExtension> {
            toolchain {
                languageVersion.set(JavaLanguageVersion.of(21))
            }
        }

        tasks.withType<JavaCompile>().configureEach {
            options.encoding = "UTF-8"
        }

        // Shared test helpers (TestTimeouts, @ScaledTimeout): one source directory compiled into every module's test
        // source set, so no test module needs a new project dependency (ship failure class 12, 2026-12-02).
        extensions.getByType<SourceSetContainer>()["test"].java.srcDir(rootProject.file("test-support/java"))

        // Test time scale (ship failure class 12): every fixed test duration is multiplied by ui2.test.timeScale.
        // Precedence: -Pui2.test.timeScale, then UI2_TEST_TIME_SCALE, then 4 inside the ui2-test pod (TEST_JAVA is set by
        // test_runner_pod.sh; the pod shares its CPUs with vitest and integration), else unset (= 1).
        val timeScale: String? = (findProperty("ui2.test.timeScale") as String?)
            ?: System.getenv("UI2_TEST_TIME_SCALE")?.takeIf { it.isNotBlank() }
            ?: if (System.getenv("TEST_JAVA") != null) "4" else null
        tasks.withType<Test>().configureEach {
            if (timeScale != null) systemProperty("ui2.test.timeScale", timeScale)
        }

        tasks.named<Test>("test") {
            useJUnitPlatform()
            // Test speed (docs/design/TEST_SPEED_2026_11_05.md): classes are isolated JVM-wise per fork,
            // so several forks run side by side. Override with -Pui2.test.forks=N (1 restores serial runs).
            // In a ui2-test pod (docs/design/TEST_SPEED_2026_12_02.md) the runner passes its CPU limit (or its share of it
            // when several Gradle phases run in the pod) as -Pui2.test.cpuLimit=N: one fork per CPU, at most
            // -Pui2.test.forks.max (default 8). Without a known limit (laptop, CI) the rule stays half the processors, at most 4.
            val forksMax = ((findProperty("ui2.test.forks.max") as String?)?.toIntOrNull() ?: 8).coerceAtLeast(1)
            val cpuLimit = (findProperty("ui2.test.cpuLimit") as String?)?.toIntOrNull()?.takeIf { it > 0 }
            val forks = (findProperty("ui2.test.forks") as String?)?.toIntOrNull()
                ?: cpuLimit?.coerceAtMost(forksMax)
                ?: (Runtime.getRuntime().availableProcessors() / 2).coerceIn(1, 4)
            maxParallelForks = forks
            maxHeapSize = "768m"
            // Short-lived test JVMs share a few cores: a single serial GC thread avoids GC-thread oversubscription.
            jvmArgs("-XX:+UseSerialGC", "-Xshare:auto")
            // JUnit parallelism is opt-in per class (@Execution(CONCURRENT)); everything else stays same-thread.
            systemProperty("junit.jupiter.execution.parallel.enabled", "true")
            systemProperty("junit.jupiter.execution.parallel.mode.default", "same_thread")
            systemProperty("junit.jupiter.execution.parallel.mode.classes.default", "same_thread")
            // Collector layer-restart pause (production default 3000 ms) has no purpose in tests; the
            // restart logic and its assertions are unchanged, only the real-time wait is removed.
            systemProperty("ui2.policy.cp.layer-restart-backoff-ms", "0")
            // Allow java.net.http.HttpClient in nexus-cli tests to send the Origin header required by GateChain.
            systemProperty("jdk.httpclient.allowRestrictedHeaders", "origin")
        }

        repositories {
            mavenCentral()
            // OpenSAML 5 (pulled in by spring-security-saml2-service-provider, SPRING_SECURITY_MIGRATION_PLAN Step 4) and
            // its Shibboleth support libraries are published only on the Shibboleth project's release repository, never on
            // Maven Central. Restricted to those groups, release artifacts only; every artifact is pinned by the
            // dependency lockfiles and by gradle/verification-metadata.xml like Maven Central ones.
            maven {
                url = uri("https://build.shibboleth.net/maven/releases/")
                content {
                    includeGroupAndSubgroups("org.opensaml")
                    includeGroupAndSubgroups("net.shibboleth")
                }
                mavenContent { releasesOnly() }
            }
        }

        // Contract §3.1: Gradle dependency locking is required.
        dependencyLocking {
            lockAllConfigurations()
        }

        // Container dependency layer (ui2/Containerfile, build stage): `./gradlew resolveBuildDependencies` needs only
        // the build scripts, lockfiles and gradle/, no sources, so the image build downloads and verifies what
        // `:app:bootJar` needs in a layer that changes only when those files change. Resolution goes through the
        // same lockfiles and gradle/verification-metadata.xml as every build; nothing is relaxed. Only external
        // modules are fetched: project dependencies would need their jars built, which is bootJar's job.
        val buildConfigurations = listOf("compileClasspath", "runtimeClasspath", "annotationProcessor",
            "productionRuntimeClasspath", "developmentOnly")
        val resolvable = provider {
            buildConfigurations.mapNotNull { configurations.findByName(it) }.filter { it.isCanBeResolved }
        }
        tasks.register("resolveBuildDependencies") {
            group = "build setup"
            description = "Downloads and verifies the external dependencies the main build needs (container layer)."
            doLast {
                resolvable.get().forEach { configuration ->
                    configuration.incoming.artifactView {
                        componentFilter { it is org.gradle.api.artifacts.component.ModuleComponentIdentifier }
                    }.files.files
                }
            }
        }

        val testSourceSet = extensions.getByType<SourceSetContainer>()["test"]

        // architecture-tests and integration-tests each get their own
        // dedicated task name (contract §3.2 exact commands); every other
        // module gets `unitTest` in place of the default `test` task name.
        when (name) {
            "architecture-tests" -> tasks.register<Test>("architectureTest") {
                group = "verification"
                description = "Runs the Ui2ArchitectureTest ArchUnit suite (DIR-1..DIR-10)."
                testClassesDirs = testSourceSet.output.classesDirs
                classpath = testSourceSet.runtimeClasspath
                useJUnitPlatform()
                // The ArchUnit suites import every module's classes (service, worker, packet-analysis, ...);
                // the Gradle default test heap (512 MB) ran out as the product grew, so the heap is explicit.
                maxHeapSize = "2g"
                maxParallelForks = 1
                forkEvery = 0
                jvmArgs("-XX:+UseSerialGC", "-Xshare:auto")
            }
            "integration-tests" -> tasks.register<Test>("integrationTest") {
                group = "verification"
                description = "Runs PostgreSQL 16 integration tests; requires UI2_TEST_JDBC_URL or container (fails if neither available)."
                testClassesDirs = testSourceSet.output.classesDirs
                classpath = testSourceSet.runtimeClasspath
                useJUnitPlatform()
                systemProperty("jdk.httpclient.allowRestrictedHeaders", "origin")
            }
            else -> tasks.register<Test>("unitTest") {
                group = "verification"
                description = "Runs container-free, wall-clock-free unit tests."
                testClassesDirs = testSourceSet.output.classesDirs
                classpath = testSourceSet.runtimeClasspath
                useJUnitPlatform()
                maxHeapSize = "768m"
                jvmArgs("-XX:+UseSerialGC", "-Xshare:auto")
                systemProperty("jdk.httpclient.allowRestrictedHeaders", "origin")
            }
        }
    }
}

project(":architecture-tests").tasks.withType<Test>().configureEach {
    // The fence tests also read repository files that are not on the test classpath (frontend sources, Containerfiles,
    // build files, SQL migrations, application.yml). Declared as inputs so a build-cache hit can never replay a result
    // computed for different file contents.
    inputs.files(fileTree(rootDir) {
        include("frontend/src/**", "frontend/tests/**", "**/Containerfile*", "build.gradle.kts", "settings.gradle.kts",
            "*/build.gradle.kts", "*/src/test/java/**", "service/src/main/resources/**", "worker/src/main/java/**", "worker-*/src/main/java/**", "app/src/main/java/**", "service/src/main/java/**")
    }).withPropertyName("repositoryFilesRead").withPathSensitivity(PathSensitivity.RELATIVE)
    // On a 7 GB GitHub runner (`unitTest architectureTest` with `org.gradle.parallel=true` and a 1.5 GB Gradle daemon),
    // keep the 2 GB ArchUnit worker JVM from overlapping parallel unitTest worker JVMs when both are scheduled.
    mustRunAfter(subprojects.filter { it.name in javaProjects && it.name != "architecture-tests" }.map { "${it.path}:test" })
    mustRunAfter(subprojects.filter { it.name in javaProjects && it.name != "architecture-tests" && it.name != "integration-tests" }.map { "${it.path}:unitTest" })
}

// ---------------------------------------------------------------------
// Frontend: build-time npm workspace, not a Gradle subproject
// (Correction C-1). Root Exec tasks delegate to npm.
// ---------------------------------------------------------------------

val frontendDir = layout.projectDirectory.dir("frontend")

val frontendCi = tasks.register<Exec>("frontendCi") {
    group = "frontend"
    description = "npm ci in ui2/frontend"
    workingDir = frontendDir.asFile
    commandLine("npm", "ci")
    inputs.file(frontendDir.file("package.json"))
    inputs.file(frontendDir.file("package-lock.json"))
    outputs.dir(frontendDir.dir("node_modules"))
}

val frontendTest = tasks.register<Exec>("frontendTest") {
    group = "frontend"
    description = "npm test in ui2/frontend"
    dependsOn(frontendCi)
    workingDir = frontendDir.asFile
    commandLine("npm", "test")
}

val frontendBuild = tasks.register<Exec>("frontendBuild") {
    group = "frontend"
    description = "npm run build in ui2/frontend"
    dependsOn(frontendCi)
    workingDir = frontendDir.asFile
    commandLine("npm", "run", "build")

    // Declared input/output, not merely an ordering hint: a change under
    // any of these inputs makes this task (and anything consuming its
    // output, e.g. :service:processResources) out of date, and Gradle's
    // content fingerprint on `dist` is what lets a downstream Copy task
    // detect a real change rather than only a rerun.
    inputs.dir(frontendDir.dir("src"))
    inputs.dir(frontendDir.dir("tests"))
    inputs.file(frontendDir.file("index.html"))
    inputs.file(frontendDir.file("package.json"))
    inputs.file(frontendDir.file("package-lock.json"))
    inputs.file(frontendDir.file("tsconfig.json"))
    inputs.file(frontendDir.file("vite.config.ts"))
    inputs.dir(frontendDir.dir("public"))
    outputs.dir(frontendDir.dir("dist"))
    // Ship speed: every pre-ship test run starts in a fresh worktree with no `dist`. All build inputs are declared
    // above (tsc and vite read only these), so the output is restored from the build cache (about 17 s saved)
    // instead of rebuilt; the cache key changes with any input, so a changed screen still rebuilds.
    outputs.cacheIf { true }
}

// Container builds (ui2/Containerfile) compile the frontend in a dedicated
// Node stage and copy `frontend/dist` into the Java stage, which has no npm.
// `-PfrontendPrebuilt=true` tells Gradle the dist directory is already the
// build output: the two npm tasks are skipped, and `:service:processResources`
// still packages the directory `frontendBuild` declares as its output.
val frontendPrebuilt = (findProperty("frontendPrebuilt") as String?) == "true"
frontendCi.configure { enabled = !frontendPrebuilt }
frontendBuild.configure { enabled = !frontendPrebuilt }

val frontendCheck = tasks.register("frontendCheck") {
    group = "verification"
    description = "Full frontend gate: npm ci, npm test, npm run build."
    dependsOn(frontendCi, frontendTest, frontendBuild)
}

// ---------------------------------------------------------------------
// Root aggregation tasks: `./ui2/gradlew -p ui2 unitTest` and
// `architectureTest` run every subproject's own task of that name.
// ---------------------------------------------------------------------

tasks.register("unitTest") {
    group = "verification"
    description = "Aggregates unitTest across all UI 2.0 Java modules."
    dependsOn(subprojects.filter { it.name in javaProjects }.mapNotNull {
        it.tasks.findByName("unitTest")?.let { t -> "${it.path}:${t.name}" }
    })
}

tasks.register("architectureTest") {
    group = "verification"
    description = "Runs the ArchUnit direction-rule suite."
    dependsOn(":architecture-tests:architectureTest")
}

tasks.register("check") {
    group = "verification"
    description = "UI 2.0 aggregate gate: unitTest, architectureTest, frontendCheck."
    dependsOn("unitTest", "architectureTest", frontendCheck)
}
