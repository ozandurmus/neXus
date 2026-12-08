// worker-policy: Check Point and Panorama policy collection (package worker.policy, plus the two Panorama log readers it owns). Depends on worker-core only.
dependencies {
    api(project(":worker-core"))
    implementation(project(":persistence-policy"))
    implementation(libs.slf4j.api)
    implementation(libs.jsch)
    implementation(libs.jackson.databind)

    testImplementation(testFixtures(project(":worker-core")))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jooq)
    testImplementation(libs.spring.boot.starter.test)
    testRuntimeOnly(libs.junit.platform.launcher)
}
