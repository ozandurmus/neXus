# Test speed 2026-12-29: slow setups in the service and worker tests

## Status

DRAFT (engineering record, not a contract), 2026-12-29, lane `q-20261224-2100-G3047-D322-slow-test-setups`.
Test sources and test support only; no product code, build script, migration or harness change.

## Result

Test setup is a very small part of these four modules' test time. The changes here save about 15 s of class time,
about 8 s of it certain (one test class). The module check is not measurably faster. The large times are product code
running in heavy tests, and real waits.

## How it was measured

The harness reports class seconds for the integration phase only. For these modules a temporary JUnit extension was
committed, run on the test server through `hosta_test_run.py`, and reset again (it is not in the branch). It returned
class names, whole tenths of seconds and the sampled kind of stack. Seconds are wall time per class while the pod's test
JVMs share its CPUs.

**The two full runs below are not comparable class by class.** Classes this change never touched differ by up to 2x
between them (for example `PolicyHygieneScaleTest` 147 s and 72 s): the server's load differs. Totals: 2639 s before,
1996 s after; that difference is mostly load, not this change.

## What changed, measured side by side

Old and new code, only the changed classes, both runs at the same time on the test server. One run each.

| Change | Classes | Before s | After s | Reading |
|---|---|---|---|---|
| SSH front forgets the last login instead of six 1.1 s sleeps | `SshOneConnectionPerLoginTest` | 10.9 | 3.0 | real |
| Oracle sets application/port pairs a run at a time | 8 `PolicyHygiene*` classes using `PartialPriorOracle` | 69.3 | 62.8 | about 9%, near the noise |
| One certificate per test JVM (`testsupport/TestCertificate`) | TLS, SMTP, loopback stub, simulator pin (7 classes) | 44.6 | 43.1 | no measurable gain |
| Total of the changed classes (16) | | 123 | 108 | |

The certificate change gains little because a certificate is shared only between classes that run in the same test
JVM, and these few classes mostly do not. It stays because it replaces six copies of the keytool call with one.

## Slowest classes per module (top 15)

### `:service:test` — 932 classes, 2272 s before, 1575 s after

| Class | Before s | After s | Where the time goes |
|---|---|---|---|
| PolicyHygieneScaleTest | 147.0 | 72.1 | CPU, product code (repeated 10k-rule analysis) |
| PolicyProposalScaleTest | 128.9 | 87.2 | CPU, product code |
| PolicyHygieneDifferentialTest | 127.9 | 93.8 | CPU, about 60/40 product code and test oracle; GC about 18% |
| PolicyHygieneNonContainmentTest | 110.6 | 75.2 | test thread waits for its own parallel work; product code and oracle |
| PolicyProposalMergesScaleTest | 102.8 | 64.6 | CPU, product code; GC about 14% |
| ScriptExecutionControllerAiviewProjectionOracleTest | 79.1 | 65.9 | CPU, half test oracle, half product; GC about 11% |
| LayerBExpectedWindowGoldenTest | 64.1 | 43.0 | CPU, mostly log template normalisation (product) |
| PolicyPanScaleTest | 62.1 | 37.8 | CPU, product code; GC about 25% |
| HaPolicyPairingOracleTest | 49.5 | 32.6 | CPU, product 59% / test 41% |
| LogBacktestServiceTest | 46.5 | 22.7 | CPU, product code |
| CheckPointPaloAltoLookupOracleTest | 46.3 | below top list (<= 18.8) | CPU, product 62% / test oracle 38% |
| LogCatalogBuilderTest | 42.7 | 33.0 | CPU, product code |
| PolicyProposalSubsetPreviewTest | 28.4 | 27.0 | CPU, product code; GC about 11% |
| PolicyMaskedSearchViewTest | 27.2 | below top list (<= 18.8) | CPU, product code |
| LogDetectionP2ServiceTest | 27.1 | 19.7 | CPU, product code |

### `:worker-operations:test` — 102 classes, 241 s before, 274 s after

| Class | Before s | After s | Where the time goes |
|---|---|---|---|
| F5SourceJobExecutorTest | 28.3 | 32.0 | shell quiet-period waits over SSH |
| PinnedMeasurementChannelTest | 18.8 | 18.2 | stalled-answer cases wait out the client timeout |
| Snmp4jLoopbackTest | 18.1 | 18.2 | SNMP client timeouts on an agent that does not answer (product) |
| LogRedactorTest | 12.4 | 13.9 | CPU |
| ScriptRunPodSpecHostileValueOracleTest | 12.3 | 13.4 | CPU, with bash processes |
| AsaSupportBundleJobExecutorTest | 12.3 | 12.9 | CPU |
| F5BigIpSshMeasurementJobExecutorTest | 11.6 | 11.5 | shell quiet-period waits over SSH |
| PanFailoverJobExecutorTest | 9.7 | 11.6 | CPU |
| CpFailoverJobExecutorTest | 9.7 | 11.9 | CPU |
| RouterCommandTrialJobExecutorTest | 9.3 | 10.2 | shell quiet-period waits |
| SshOneConnectionPerLoginTest | 9.1 | below top list (<= 6.0) | six fixed 1.1 s sleeps (fixed here) |
| CpSystemLogCollectJobExecutorTest | 8.7 | 12.4 | CPU, harness setup |
| ScriptRunBrokerTest | 6.4 | 7.2 | CPU, with bash processes |
| ApicCommandMeasurementJobExecutorTest | 6.2 | 8.0 | CPU, harness setup |
| Snmp4jClientTest | 6.0 | 6.0 | SNMP client timeouts (product) |

### `:worker-devices:test` — 67 classes, 26 s before, 34 s after

| Class | Before s | After s | Where the time goes |
|---|---|---|---|
| NxosSwitchJobExecutorTest | 3.3 | 3.2 | CPU and first-use class loading |
| NxosSwitchConfigJobExecutorTest | 3.3 | 3.5 | CPU and first-use class loading |
| InventoryJobExecutorEndToEndTest | 2.6 | 3.7 | CPU and first-use class loading |
| JobTranscriptTest | 2.4 | 2.3 | CPU and first-use class loading |
| StoreBackedSshCredentialResolverTest | 1.9 | 2.8 | CPU and first-use class loading |
| CiscoRouterReadJobExecutorTest | 1.3 | 2.2 | CPU and first-use class loading |
| StoreBackedPanCredentialResolverTest | 1.2 | 3.0 | CPU and first-use class loading |
| InventoryCapabilitiesGateAlignmentTest | 0.9 | 1.4 | CPU and first-use class loading |
| LifecycleReadsPaloAltoTest | 0.6 | 0.6 | CPU and first-use class loading |
| InventoryInstallHistoryTest | 0.6 | 0.8 | CPU and first-use class loading |
| LifecycleParsersRobustnessTest | 0.6 | below top list (<= 0.4) | CPU and first-use class loading |
| PanConfiguredInterfacesTest | 0.5 | 0.6 | CPU and first-use class loading |
| LifecycleReadsCheckPointTest | 0.5 | 0.9 | CPU and first-use class loading |
| ProxySgOutputsTest | 0.4 | below top list (<= 0.4) | CPU and first-use class loading |
| FortinetParsersTest | 0.3 | 0.5 | CPU and first-use class loading |

### `:worker-core:test` — 68 classes, 100 s before, 113 s after

| Class | Before s | After s | Where the time goes |
|---|---|---|---|
| InteractiveShellSessionReadTest | 13.9 | 13.8 | sleeps in the product read loop (real timeouts) |
| PanoramaSimulatorTest | 11.9 | 12.4 | HTTP calls to the in-process simulator; keytool |
| CheckPointSimulatorTest | 10.3 | 10.5 | HTTP calls to the in-process simulator; keytool |
| InteractiveShellSessionAsaPagerTest | 10.2 | 10.6 | waits for the shell run (bounded by its own 10 s limit) |
| PanRefusedConnectionReleasesSlotTest | 6.0 | 6.2 | waits on a refused connection (product behaviour) |
| AsaConfigRelationOracleTest | 5.3 | 8.5 | CPU |
| InteractiveShellLargeReadTest | 4.5 | 4.1 | poll sleeps in the product read loop |
| InteractiveShellSessionDropTest | 3.5 | 3.6 | sleeps in the product read loop |
| RuleChangeSimulatorPinTest | 3.0 | 3.7 | keytool processes (two certificates) |
| FortiGateExecutorTest | 2.8 | 2.6 | CPU, class loading, first-use setup |
| ConfirmJobExecutorEndToEndTest | 2.3 | 2.5 | CPU, class loading |
| JobCancellationScopeTest | 2.2 | 2.1 | CPU, class loading |
| WorkerDatabasePoolTest | 2.0 | 2.3 | not profiled further |
| JobLiveRecorderTest | 1.7 | 2.6 | not profiled further |
| SshRangedFetchTest | 1.6 | below top list (<= 2.1) | not profiled further |

## Left for the Product Owner

Making these faster needs a change to what a test proves, or work outside this lane. Nothing below was changed.

1. **Heavy policy and log tests in `:service`** (scale, differential, oracle, golden classes). Fewer seeds, samples or
   rules would be faster and would prove less. Most of their CPU is product code (`PolicyRuleMetrics`,
   `PolicyNormalization`, `PolicyUnionCover`, `LogTemplateNormaliser`): making the product faster is a product build.
2. **Test JVM memory.** Heavy classes spend 11 to 25% of their time in garbage collection with the 768 MB heap. A larger
   heap for `:service:test` is a change in `ui2/build.gradle.kts`, which needs the test runner image rebuilt
   (`IMAGE_STALE` otherwise), so it could not be measured from this lane. Recommended as the next step.
3. **Real waits in product code:** interactive shell read loop, SNMP client timeouts, refused PAN connection. Faster
   only with an injectable clock or configurable timeouts in product code.
4. **Waits a test chooses:** the F5 and router shell quiet periods (300 to 500 ms) and the stalled-answer client
   timeouts. Shorter values would cut the margin that keeps them stable on a loaded server.
5. **Harness:** report class seconds for the module test phase as it already does for the integration phase
   (`tools/delivery/TestRunSummary.java`), so this measurement does not need a temporary extension.
