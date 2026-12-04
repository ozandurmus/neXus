// worker-backup: the backup, snapshot and lifecycle-read executors of every vendor (package worker.backup). Depends on worker-core only.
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
