// worker-configuration: configuration collection (package worker.configuration). Depends on worker-core only (module step 3:
// the worker modules are a star; the compliance evaluator is its own module, worker-compliance).
dependencies {
    api(project(":worker-core"))
    implementation(project(":persistence-configuration"))
    implementation(libs.slf4j.api)
    implementation(libs.jsch)
    implementation(libs.jackson.databind)

    testImplementation(testFixtures(project(":worker-core")))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jooq)
    testImplementation(libs.spring.boot.starter.test)
    testRuntimeOnly(libs.junit.platform.launcher)
}
