# Rule object usage: memory and speed of the uploaded-log reader, 2026-11-30

## Status

MEASUREMENT RECORD (evidence, not a contract) - 2026-11-30. Cited by `RULE_OBJECT_USAGE_CONTRACT.md` (FROZEN) section 3:
"Raising the row limit needs a memory measurement first." The limits are **unchanged** by this record: 100 MB and
2 000 000 rows (`OfflineCsv.MAX_BYTES`, `OfflineCsv.MAX_ROWS`). Product reason (PO 2026-11-30): operators will upload a month
of firewall logs and later daily files; the estate produces billions of rows a day, so the product will receive
**pre-aggregated distinct tuples with a count column**, not raw rows.

Evidence grade: automated measurement on a developer workstation with the service's production heap flags. **Not**
real-environment evidence: nothing here ran on the HOST-A test namespace, and the figures say nothing about the service pod's
other heap users. A limit change that cites this record still needs its own real-environment check (`AGENTS.md`: automated
validation is not real-environment validation).

## Result

1. **The read was already one pass and streaming; it did not hold the file.** `OfflineAnalysis.analyze` pulls one record at a
   time from `OfflineCsv.next()` and folds it into the per-rule aggregates; the upload route streams the multipart body
   (`OfflineMultipartConfiguration` keeps Spring's resolver off this path) and inflates `.csv.gz` as a stream
   (`OfflineCsv.gzip`), with the decompressed-size limit counted on the inflated bytes. The only state that survives a row is
   the aggregate maps. This record shows it ("Where the read holds memory", and the tests of 5.4) and adds tests that pin it; the code of the read path is unchanged.
2. **Retained heap does not depend on the number of rows.** It depends on the number of *aggregates* (distinct observed values
   per dimension per rule), which `OfflineAnalysis.MAX_DISTINCT` caps at 500 000. Measured: 2-3 MiB retained at 500 000 raw rows
   and still 3 MiB at 20 000 000; 24 MiB for 20 000 000 distinct tuples with counts (it stops growing at 8 000 000 rows, when
   every value has been seen); about 220 bytes per aggregate; **84 MiB at 401 111 aggregates, about 100 MiB at the 500 000 cap.**
3. A 20 000 000-row run completes, in every shape, inside the production heap (6 144 MiB) with the retained set at
   most 24 MiB after a full collection (the highest heap in use right after any collection: 34 MiB), and a 2 000 000-row run completes inside a **128 MiB** heap.
4. A count column is summed correctly everywhere: a file of distinct tuples with counts gives exactly the result of the same
   flows written as raw rows (test `OfflineAnalysisStreamingTest#aCountColumnIsExactlyThatManyIdenticalRows`, 36 cases in
   whole-policy and one-rule mode, with IPv6, unsupported-protocol, rule-identity and time columns).
5. **Time, not memory, is what binds.** 13.5 s of wall time per million rows on a 101-rule policy (12.5 raw, 11.4 in
   one-rule mode), about 108 s per million rows on a 1 001-rule policy. The per-row cost is the lookup engine's scan of the
   policy, so it grows with the number of rules. A per-row regex compilation was the largest single cost; compiling the
   patterns once removed about 40 % of it (section 5.1).
6. **What the numbers support:** memory permits at least 20 000 000 rows (0.99 GB uncompressed, the largest measured) per
   upload, whatever the row count between 2 000 000 and 20 000 000; raising the row limit alone changes nothing, because
   100 MB is about 2.0-2.25 million rows of these shapes (and fewer of a vendor's wider export), so the byte limit has to move
   with it; and the time budget ("What the numbers support", Time) has to be decided before either.

## Method

**Program.** `OfflineAnalysisMeasure` (`ui2/service/src/test/java/.../policy/`), a standalone `main`, not a unit test, so it
runs in its own JVM with the production flags (the unit-test JVM is 768 MB with the serial collector). The log is generated
while it is read, in a 64 KB buffer: no file, no big array. The limits of the upload route are lifted for the run (the
package-private `analyze(snapshot, input, mapping, maxBytes, maxRows, ruleId)`), the 500 000-aggregate cap is **not**. Output
is counters and heap figures only.

**Production heap.** `deploy/ui2/50-service-deployment.yaml`: container `resources.limits.memory: 8Gi`, `cpu: "4"`;
`ui2/Containerfile`: `-XX:MaxRAMPercentage=75.0` -> a 6 144 MiB maximum heap, default collector (G1). The runs use
`-Xmx6144m -XX:ActiveProcessorCount=4 -XX:-UseBASE64Intrinsics` (the Containerfile's own interim JVM flag) on JDK
Temurin 21.0.12. Small-heap runs use `-Xmx128m` / `-Xmx256m` otherwise unchanged.

**Machine.** A developer workstation (macOS, 10 cores, 32 GiB), shared with other work: single wall-time runs vary by
up to 2x with load. The timing table in 5.1 therefore uses five interleaved before/after repeats and reports medians and
CPU time; every other time figure is a single run and informational. Heap figures are not affected by load.

**Row shapes** (deterministic, no real addresses; documentation-style synthetic values):

| Shape | Header | Example row | Bytes/row |
|---|---|---|---|
| raw | `src,dst,port,proto,time` | `<IPv4>,<IPv4>,1031,tcp,1795012345` | 44.5 |
| tuples | `src,dst,port,proto,time,count` | `<IPv4>,<IPv4>,1031,tcp,1795012345,412` | 49.4 |

Tuple `t`: raw rows draw `t = hash(row) mod population` (population = number of distinct tuples the rows repeat over); tuples
rows use `t = row` (every row distinct, count 1-1000, a 2 000 000-row file stands for about 1.0 x 10^9 flows, a 20 000 000-row
file for about 1.0 x 10^10). Then `s = t mod sources`, `d = (t / sources) mod destinations`, `p = (t / (sources x destinations))
mod ports`; source = the first address of the generator's source block plus `(s x 5003 mod 6 553 600)` (a /8 holding 100 /16 nets), destination = the first address of its destination block plus `d`, port `1024 + p`, udp when `t mod 7 = 0`
else tcp, time a pseudo-random second of one day. Defaults: sources 5 000, destinations 1 000, ports 50. Time and count
columns are mapped, so every row pays the time parse.

**Policy.** One PAN snapshot (`PolicyLookupTest.pan`): 100 allow rules `r0`-`r99` (source: the k-th /16 net of the source block, service tcp 1-65535) and
a catch-all deny, 101 rules. Whole-policy mode has no rule id; one-rule mode analyses `r7` (about 1 % of the rows are
attributed to it). `fillers=900` adds 900 rules in front that no row matches (1 001 rules).

**Heap measures.** *Retained*: a full collection forced from the reading thread every N rows, then heap in use minus the start
value; this is the live set, the figure that answers "how does heap grow". *maxAfterGc*: the highest heap in use directly after
any collection (an upper bound of the live set). *peakUsed*: the highest heap in use sampled every 20 ms, garbage included; it
shows the collector's pacing under a 6 GiB ceiling, not need, and is given only to be complete.

**Before / after.** Before = the classes of `4d3d116a` (main when the lane started). After = this lane (commit `b0eb34db`
changes `OfflineAnalysis`, `PolicyLookup`, `PolicyRuleQuery`: patterns compiled once). Whole-result equality: the program prints
a SHA-256 fingerprint of the complete result with maps in key order; it is equal before and after for whole-policy and one-rule,
raw and tuples, and 1 001 rules (5 inputs). `ROU-8` (`RuleObjectUsageOracleTest#wholePolicyResultOnAFixedFixtureIsPinned`)
and the 1 103 tests of the policy package and the offline-analysis, cutover and rule-query classes ran with 0 failures
(2 skipped, as before).

## Results

### 5.1 Time per million rows (101 rules, 2 000 000 rows, `-Xmx6144m`, five interleaved repeats, median)

| Mode and shape | Before wall s/M | After wall s/M | After CPU s/M | GCs (before -> after) |
|---|---|---|---|---|
| whole policy, raw | 20.6 (20.1-21.9) | 12.5 (12.3-13.6) | 13.3 | 513 -> 221 |
| whole policy, tuples | 21.1 (20.8-21.6) | 13.5 (13.2-13.7) | 14.5 | 556 -> 257 |
| one rule, raw | 16.5 (16.2-17.0) | 11.3 (10.8-11.7) | 12.0 | 665 -> 386 |
| one rule, tuples | 17.4 (17.2-18.1) | 11.4 (11.3-12.4) | 12.2 | 723 -> 362 |

Parts of the cost: the generator alone 0.1-0.2 s/M; generator plus the CSV reader 0.9-2 s/M. The rest is the lookup of each
row against the policy. A profile before the change put about a third of the samples in `PolicyRuleQuery.ipv4` compiling
`"0|[1-9][0-9]{0,2}"` for every octet of every address (the same address is parsed by the row check, the lookup query and the
aggregate key). Policy size: 1 001 rules, 200 000 raw rows, whole policy, single runs: 116 s/M before, 108 s/M after.

### 5.2 Heap against rows and against distinct tuples (after; `-Xmx6144m`; whole-policy mode)

Retained MiB after a forced full collection, by rows read:

| Input | Rows read -> retained MiB | Aggregates at the end |
|---|---|---|
| raw, 100 000 distinct tuples, 20 000 000 rows | 4M: 3, 8M: 3, 12M: 3, 16M: 3, 20M: 3 | 12 121 |
| raw, 2 000 000 distinct tuples, 2 000 000 rows | 1M: 10, 2M: 10 | 50 501 |
| tuples, 20 000 000 distinct, counts (1.0 x 10^10 flows) | 4M: 19, 8M: 24, 12M: 24, 16M: 24, 20M: 24 | 111 404 |

Heap follows the number of *aggregates*, not rows and not tuples: 20 000 000 distinct tuples over 5 000 sources, 1 000
destinations and 50 ports are 111 404 aggregates (a rule's observed source, destination and service values), and the heap
stops growing once every value has been seen. Sweep of source cardinality, 2 000 000 distinct tuples with counts:

| sources | Aggregates | Retained MiB | MiB per 100 000 aggregates | maxAfterGc MiB |
|---|---|---|---|---|
| 1 000 | 80 156 | 17 | 21 | 24 |
| 20 000 | 50 201 | 11 | 22 | 18 |
| 60 000 | 123 535 | 27 | 22 | 38 |
| 100 000 | 202 121 | 44 | 22 | 59 |
| 200 000 | 401 111 | 84 | 21 | 102 |
| 300 000 | refused `AGGREGATE_LIMIT` after about 1.35 M rows | 91 at the 1M-row checkpoint | - | 118 |
| 400 000 / 1 000 000 | refused `AGGREGATE_LIMIT` | 82-94 at the checkpoint | - | 96-108 |

The generator enumerates tuples in order, so how many distinct destinations and ports a file reaches depends on `sources`; the
aggregate count is the measured figure and the heap follows it. About 220 bytes per aggregate (a count and the first and last row time of the value, in tree maps). At the 500 000 cap the live
set is therefore about 100-110 MiB, and it is **independent of the row count**. The cap, not the row limit, is the memory bound.
Peak heap in use including garbage (a collector's choice under a 6 GiB ceiling) was 0.19-1.6 GiB across all runs and is not a
measure of need: the same inputs completed in 128 MiB and 256 MiB (5.3).

### 5.3 Small heaps (after)

| Heap | Input | Outcome |
|---|---|---|
| `-Xmx128m` | whole policy, 2 000 000 distinct tuples with counts (5 000 x 1 000 x 50) | completes; maxAfterGc 24 MiB |
| `-Xmx256m` | whole policy, 2 000 000 distinct tuples, 100 000 sources (202 121 aggregates) | completes; maxAfterGc 171 MiB |
| `-Xmx256m` | whole policy, 2 000 000 raw rows, gzip streamed | completes; maxAfterGc 11 MiB |

Lower heaps were not tried.

### 5.4 Gzip

2 000 000 raw rows (about 89 MB), compressed on the fly by a producer thread and read through `OfflineCsv.gzip`: completes at
`-Xmx256m` with maxAfterGc 11 MiB; the retained set is that of the plain file. `OfflineAnalysisStreamingTest` adds: a body that
inflates to about 60 MB (under 1 MB compressed) is refused at the 1 MB limit having pulled less than half of the compressed
bytes, and a gzip body gives the same answer as the plain text.

### 5.5 Full-size runs (after, `-Xmx6144m`, whole policy, single runs, wall time under load)

| Input | Rows | Bytes | Flows | Wall | Retained MiB at the end |
|---|---|---|---|---|---|
| raw | 20 000 000 | 0.89 GB | 2.0 x 10^7 | 275 s | 3 |
| tuples with counts | 20 000 000 | 0.99 GB | 1.0 x 10^10 | 271 s | 24 |

`flowCount` carries the sum of the count column (10 008 092 582 here), `rowCount` the rows read; both are `long`. The count
validator allows 1 to 1 000 000 000 per row, so 1 000 000 rows at the maximum add up to 10^15, far from `Long.MAX_VALUE`.

## Where the read holds memory

| Stage | Held | Bound |
|---|---|---|
| Multipart body (`OfflineAnalysisController.upload`) | Commons FileUpload item stream; the mapping part is read to 16 KiB | none beyond one buffer |
| Gzip (`OfflineCsv.gzip`) | one 8 KiB compressed block and the inflater state | constant |
| Size limit (`OfflineCsv.limited`) | a byte counter | constant |
| Reader (`OfflineCsv.next`) | one record: at most 65 536 characters, 256 columns | constant |
| Row (`OfflineAnalysis.analyze`) | the parsed fields of one row; garbage after the row | constant |
| Lookup (`PolicyLookup`) | the prepared engine; a per-access-list cache that does not grow with rows | policy size |
| Aggregates (`Traffic`) | per rule: three `TreeMap<Long, Long>` of counts and three of first/last time | 500 000 aggregates |
| Result | the aggregate maps are read into arrays and lists by `finish`; at most 50 top values, 2 000 object entries | policy size |

## What the numbers support

- **Memory.** The retained set is bounded by the 500 000-aggregate cap at about 100-110 MiB, against a 6 144 MiB heap: at least
  50x headroom for the upload itself, for any row count measured (2 000 000 to 20 000 000). Because the upload route admits one
  upload at a time (`Semaphore(1)`) and also takes a `PolicyBulkhead` permit, two uploads never add up. The rest of the
  service's heap use was not measured; the headroom leaves room for it.
- **Rows and bytes.** Measured and green up to 20 000 000 rows (0.99 GB uncompressed). The two limits are coupled: 100 MB is
  2.0-2.25 million rows of these shapes, so `MAX_ROWS` is not the binding limit today for narrow rows, and for a vendor's wider
  export (hundreds of bytes per row) `MAX_BYTES` binds first. A change has to move both, and the multipart caps in the controller
  (`setSizeMax`, `setFileSizeMax`) follow `MAX_BYTES`.
- **Time.** At 13.5 s per million rows on 101 rules, 20 000 000 rows take about 4.5 minutes; at about 108 s per million rows on
  1 001 rules, 36 minutes. The request thread, the upload permit and the bulkhead permit are held for that long; the
  repository's manifests set no read timeout (the platform's default is not measured here). Cost per row grows with the number of rules, so a time-based ceiling (rows x rules) is a better guard than a
  row count; that is a product decision, not a measurement.
- **Distinct values.** A pre-aggregated file from a busy estate can still exceed 500 000 distinct (rule, value) aggregates
  (300 000 sources in this shape): the run is refused whole with `AGGREGATE_LIMIT`, by design, and raising it costs about 220
  bytes per aggregate (1 000 000 aggregates is about 210 MiB).

## Not measured

- HOST-A or any pod: no real-environment run; the service pod's other heap users; a loaded database connection pool.
- Rule counts above 1 001 (the per-row cost is expected to keep growing with the rule count; only 101 and 1 001 were run).
- Concurrent requests (not possible through the route: one upload at a time).
- A real vendor export: row width, count field and time format are those of a generic CSV. Vendor presets still need their own
  measurement record (contract section 3, ROU-9).
- Heap below 128 MiB.

## Reproduce

All commands run from the repository root. The program is compiled with the test classes.

```
# 1. The runtime classpath of the service tests, written to a file (an init script, kept outside the repository)
cat > /tmp/cp.init.gradle <<'EOF'
allprojects { afterEvaluate { p ->
  if (p.path == ':service') {
    p.tasks.register('printTestClasspath') {
      dependsOn p.tasks.named('testClasses')
      doLast { new File('/tmp/rou-test-classpath.txt').text = p.sourceSets.test.runtimeClasspath.asPath }
    }
  }
} }
EOF
(cd ui2 && ./gradlew --offline -q -I /tmp/cp.init.gradle :service:printTestClasspath)

# 2. Run one scenario. The classpath names the service jar; replace it with a classes directory so that "before" and "after"
#    can be swapped: "after" = ui2/service/build/classes/java/main of this branch, "before" = the same directory built from 4d3d116a.
ROOT=$PWD/ui2; MAIN=$ROOT/service/build/classes/java/main
CP=$(cat /tmp/rou-test-classpath.txt); CP=${CP//$ROOT\/service\/build\/libs\/service-plain.jar/$MAIN}
java -Xmx6144m -XX:ActiveProcessorCount=4 -XX:-UseBASE64Intrinsics -cp "$CP" \
  com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisMeasure \
  mode=whole shape=tuples rows=20000000 checkpoint=4000000
```

Arguments (all optional): `mode=gen|parse|whole|one`, `shape=raw|tuples`, `rows`, `population` (raw), `sources`, `destinations`,
`ports`, `fillers`, `rule` (one-rule mode, default 7), `gzip=true`, `checkpoint` (forced-collection interval in rows).
Scenarios of this record: 5.1 `mode={whole,one} shape={raw,tuples} rows=2000000 population=100000`, five times, before and after
alternating; 5.2 `mode=whole shape=tuples rows=2000000 checkpoint=1000000 sources={1000,20000,60000,100000,200000,300000}`,
`mode=whole shape=tuples rows=20000000 checkpoint=4000000`, `mode=whole shape=raw rows=20000000 population=100000
checkpoint=4000000`, `mode=whole shape=raw rows=2000000 population=2000000 checkpoint=1000000`; 5.3 `-Xmx128m mode=whole
shape=tuples rows=2000000`, `-Xmx256m mode=whole shape=tuples rows=2000000 sources=100000`, `-Xmx256m mode=whole shape=raw
rows=2000000 population=100000 gzip=true`; the 1 001-rule run `mode=whole shape=raw rows=200000 population=100000 fillers=900`.

The tests: `cd ui2 && ./gradlew --offline :service:test --tests 'com.securityexpert.nexus.ui2.service.policy.*'`
(`OfflineAnalysisStreamingTest` is the new class).
