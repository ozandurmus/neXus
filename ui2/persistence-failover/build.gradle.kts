// persistence-failover: the Check Point, FortiGate and Panorama failover repositories and the actor authority (package persistence.failover).
// Module independence phase 2, step 4b (2026-12-08): a slice of the former persistence module (moves only, package names
// unchanged). It depends on the shared core (:persistence) and on no other slice, so a change here selects this slice's tests,
// the modules that use it and the architecture tests only. A class two slices both need belongs in the core, same package.
dependencies {
    api(project(":persistence"))

    implementation(libs.jooq)
    implementation(libs.jackson.databind)
    implementation(libs.postgresql)

    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}
