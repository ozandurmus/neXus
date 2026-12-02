# test-support

Java test helpers shared by every module. `java/` is added to the test source set of every Java project in
`ui2/build.gradle.kts` (no project dependency, no new Gradle module).

- `TestTimeouts.scaled(Duration)`: a fixed test time bound multiplied by `-Dui2.test.timeScale` (default 1). Use it for
  every `assertTimeout` / `assertTimeoutPreemptively`.
- `@ScaledTimeout(value, unit)`: drop-in for JUnit's `@Timeout`, scaled the same way.
- `TestTimeBoundsFenceTest` (architecture-tests) refuses a raw `@Timeout` or an unscaled `assertTimeout` in any test.

The factor comes from `-Pui2.test.timeScale=N`, else `UI2_TEST_TIME_SCALE`, else 4 inside the ui2-test pod
(`TEST_JAVA` is set there), else 1. The bound stays a bound: a hang still fails, a loaded host no longer does
(ship failure class 12, 2026-12-02).
