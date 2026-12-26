// app: assembles the boot jar every role runs (service, worker, scheduler-less roles, cli, script runner, advisory fetch).
// Module step 2: service and the worker-* modules no longer pull each other in at runtime; this module is the one place
// that lists them. Ui2Launcher resolves each role's main class by name (Class.forName against the boot jar's own class
// loader), so the jar must carry every role: it does, through the runtimeOnly edges below. The worker role's own composition
// (Ui2WorkerMain, WorkerComposition, WorkerClaimLoop) lives here because it constructs every executor.
plugins {
    alias(libs.plugins.spring.boot)
}

dependencies {
    api(project(":platform-core"))
    api(project(":persistence"))
    api(project(":persistence-policy"))
    api(project(":persistence-devices"))
    api(project(":persistence-configuration"))
    api(project(":persistence-failover"))
    api(project(":persistence-diagnostics"))
    api(project(":capability-registry"))
    api(project(":job-engine"))
    api(project(":worker-core"))
    api(project(":worker-backup"))
    api(project(":worker-compliance"))
    api(project(":worker-configuration"))
    api(project(":worker-devices"))
    api(project(":worker-policy"))
    api(project(":worker-change"))
    api(project(":worker-operations"))
    implementation(project(":packet-analysis"))
    implementation(libs.hikari)
    implementation(libs.slf4j.api)
    implementation(libs.jsch)
    implementation(libs.jackson.databind)

    // Every other role rides in the same boot jar.
    runtimeOnly(project(":service"))
    // cli_parity_for_every_ui_action: the CLI rides in the same boot jar (`cli` launcher role).
    runtimeOnly(project(":cli"))

    // JobTranscriptWorkerWriterTest reads the worker's transcript writer through the service's controller.
    testImplementation(project(":service"))
    testImplementation(libs.spring.boot.starter.webmvc) {
        exclude(group = "org.springframework.boot", module = "spring-boot-starter-jackson")
    }
    testImplementation(libs.spring.boot.jackson2)
    testImplementation(testFixtures(project(":worker-core")))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jooq)
    testImplementation(libs.spring.boot.starter.test)
    testRuntimeOnly(libs.junit.platform.launcher)
}

springBoot {
    mainClass.set("com.securityexpert.nexus.ui2.platform.launch.Ui2Launcher")
}

// Layout of the shipped jar stays what it was before the split: the service's classes and resources (config, db/migration,
// static frontend, logback, catalogs) sit in BOOT-INF/classes, and every other module is a nested jar in BOOT-INF/lib.
// Flyway and the resource lookups of every role keep scanning the same kind of location they did when the service was
// the Boot application.
val serviceMain = project(":service").the<SourceSetContainer>()["main"]
tasks.named<org.springframework.boot.gradle.tasks.bundling.BootJar>("bootJar") {
    enabled = true
    val withoutServiceJar = classpath.filter { !(it.name.startsWith("service") && it.name.endsWith(".jar")) }
    classpath = files(withoutServiceJar, serviceMain.output)
}
tasks.named("jar") {
    enabled = true
}
