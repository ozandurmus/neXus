// worker-change: the rule change program (package worker.rulechange), the only code that may send a configuration write to a
// Panorama or a Check Point management domain (RULE_CHANGE_JOBS_CONTRACT section 2). Depends on worker-core only.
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
