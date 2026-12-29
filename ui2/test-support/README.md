# test-support

Java test helpers shared by every module. `java/` is added to the test source set of every Java project in
`ui2/build.gradle.kts` (no project dependency, no new Gradle module).

It is test code only: a ship treats a change here as reaching no workload. `TestSupportIsTestOnlyFenceTest`
(architecture-tests) fails when a build file uses this directory in any other way.

- `TestTimeouts.scaled(Duration)`: a fixed test time bound multiplied by `-Dui2.test.timeScale` (default 1). Use it for
  every `assertTimeout` / `assertTimeoutPreemptively`.
- `@ScaledTimeout(value, unit)`: drop-in for JUnit's `@Timeout`, scaled the same way.
- `TestCertificate.of(dname, san, number)`: a self-signed certificate for an in-process TLS server, made by `keytool` once per
  test JVM. Use it instead of starting `keytool` in a test.
- `TestTimeBoundsFenceTest` (architecture-tests) refuses a raw `@Timeout` or an unscaled `assertTimeout` in any test.

The factor comes from `-Pui2.test.timeScale=N`, else `UI2_TEST_TIME_SCALE`, else 4 inside the ui2-test pod
(`TEST_JAVA` is set there), else 1. The bound stays a bound: a hang still fails, a loaded host no longer does
(ship failure class 12, 2026-12-02).

## `testsupport.rulechange`: simulated Panorama and Check Point manager

For the rule change jobs (`docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md`). `PanoramaSimulator` and
`CheckPointSimulator` serve real HTTPS on 127.0.0.1 with a certificate made at run time, and answer the requests of contract
section 7 only. Use one in try-with-resources: any other request is a violation and `close()` fails the test for it
(`takeViolations()` when the test is about the refusal). Its own tests are in
`worker-core/src/test/java/.../worker/rulechange`.

- Trust: `certificate().fingerprintSha256()` for the product's pin, `certificate().clientContext()` for a plain client;
  `presentOtherCertificate()` changes it on the same port.
  `keepConnections()` lets a connection serve further requests; `connectionsOpened()` and `connectionsOpen()` count them.
- State: `candidate(..)`, `running(..)`, `requests()`, `kinds()`. It does not depend on the client's connection.
- Faults: `fault(requestNumber, SimFault..)` or `fault(kind, occurrence, SimFault..)`; `unfiredFaults()` shows what never
  happened. Foreign locks and edits: `administrator(..)`, at a given request with `beforeRequest` / `afterRequest`.
  An account without write right: `account(name, password, false)`.
- Jobs and publish tasks end after later requests (`jobLength`, default 1) or with `finishJobs()` / `finishTasks()`.
- Unmeasured behaviour has no default: `PanBehaviour` and `CpBehaviour` name each switch, `everyVariant(..)` lists them all.

The answer bodies are not recorded from real managers. Compare these at the first real read and correct the simulator:
Panorama's lock lists, change summary and refusal codes; Check Point's HTTP status of each error, the lock state words and the
rulebase page.
