// worker-configuration: configuration collection and compliance (packages worker.configuration, worker.compliance). Depends on worker-core and worker-backup.
dependencies {
    api(project(":worker-core"))
    api(project(":worker-backup"))
    implementation(libs.slf4j.api)
    implementation(libs.jsch)
    implementation(libs.jackson.databind)

    testImplementation(testFixtures(project(":worker-core")))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jooq)
    testImplementation(libs.spring.boot.starter.test)
    testRuntimeOnly(libs.junit.platform.launcher)
}
