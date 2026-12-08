// worker-compliance: the compliance evaluator, catalog and server (package worker.compliance). Depends on worker-core only
// (module independence phase 2, step 3): the parsed-configuration types it reads (worker.configuration.core and the Check Point
// Gaia parser) live in worker-core, so a compliance change tests this module, app and the architecture tests only.
dependencies {
    api(project(":worker-core"))
    implementation(libs.slf4j.api)
    implementation(libs.jsch)
    implementation(libs.jackson.databind)

    testImplementation(testFixtures(project(":worker-core")))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jooq)
    testImplementation(libs.spring.boot.starter.test)
    testRuntimeOnly(libs.junit.platform.launcher)
}
