# full-regression architectureTest runs out of Java heap

status: planned · target: validation workflow full-regression job

The heap fix landed in 8938f843 (batch b56a): ui2/architecture-tests/build.gradle.kts sets maxHeapSize 2g, maxParallelForks 1, forkEvery 0 and the fence tests share one cached ArchUnit class import. The item stays open only for a green full-regression CI run as evidence (validation.yml still runs unitTest architectureTest there; this lane cannot read CI), and the Gradle worker split (G1796/G1588) adds modules to the ArchUnit import, so the first full-regression run after it is the one to watch.

2026-12-24 backlog truth: waits for nobody (can be developed now). Still no green full-regression: scheduled runs of 2026-12-19 to 12-22 failed in 'Full live tooling suite', 12-23 was cancelled at 30 minutes in 'Java unit and architecture regression' (read with gh).
