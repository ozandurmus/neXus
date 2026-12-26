// architecture-tests: ArchUnit and artifact inspections; production code
// forbidden (src/main intentionally does not exist). Every Java module is
// a test-scope input only.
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
    testImplementation(project(":ldap-adapter"))
    testImplementation(project(":service"))
    // The worker role is split (module step 2): every worker-* module and the app composition root are inspected.
    testImplementation(project(":worker-core"))
    testImplementation(project(":worker-backup"))
    testImplementation(project(":worker-compliance"))
    testImplementation(project(":worker-configuration"))
    testImplementation(project(":worker-devices"))
    testImplementation(project(":worker-policy"))
    testImplementation(project(":worker-change"))
    testImplementation(project(":worker-operations"))
    testImplementation(project(":app"))
    testImplementation(project(":scheduler"))
    testImplementation(project(":cli"))
    testImplementation(project(":sanitizer"))
    testImplementation(project(":packet-analysis"))

    testImplementation(libs.junit.jupiter)
    testImplementation(libs.archunit.junit5)
    testRuntimeOnly(libs.junit.platform.launcher)
}

// ArchUnit imports every UI 2.0 module's compiled classes once per test JVM
// (Ui2ArchitectureTest.productionClasses); keep a single non-recycled fork with
// an explicit 2 GB heap on both `test` and `architectureTest` so local and CI runs
// share the same cached class graph and memory ceiling.
tasks.withType<Test>().configureEach {
    maxHeapSize = "2g"
    maxParallelForks = 1
    forkEvery = 0
}
