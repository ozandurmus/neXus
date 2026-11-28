# Policy Insights real-data measurement harness (counts only)

`measure.mjs` measures the Policy Insights engine on real stored packages: the two
largest Check Point packages and the largest Palo Alto package by rule count. It is
read-only (GET routes only) and prints **numbers, booleans and a few closed-vocabulary
words**. It never prints names, ids, addresses or rule text; policy ids stay inside the
script, and every output line is checked against the ids seen during the run before it
is written (a hit aborts the run).

This lane only writes and self-tests it. The Product Owner session runs it:

```sh
~/Codo/ops-scripts/runprobe.sh tools/measurement/policy_insights_measure/measure.mjs
```

`runprobe.sh` copies the single file into the cluster and runs it with the machine token
in env `T` (same pattern as the other aiview probes). Do not run it during a ship e2e.
Optional overrides: `POLICY_MEASURE_BASE_URL`, `POLICY_MEASURE_LOGIN_URL`.

## What it reads

| Route | Used for |
| --- | --- |
| `/api/v2/zone-matrix/summary?limit=1` | policy ids and vendors |
| `/api/v2/policy/devices` | rule count per policy (ranking) |
| `/api/v2/policy/hygiene-summary` | fleet totals (record `fleetHygiene`) |
| `/api/v2/policy/policies/{id}/hygiene` | shadow coverage (decided / undecidable), budget flag |
| `/api/v2/policy/policies/{id}/insights` | I1..I12 counts, I3/I4/I5/I7 engine passes, decided/undecidable |
| `/api/v2/policy/policies/{id}/proposal` | reorder proposal steps, accepted, refused, budget |

If the zone-matrix list is empty or unavailable the catalog is the policy universe.

## Output (one JSON line per record)

* `run`: counts of listed policies and chosen packages, retry settings.
* `fleetHygiene`: fleet rule total, pending, container count, class totals.
* `package` (`CP-1`, `CP-2`, `PAN-1`, ranked by rule count; labels only):
  * `hygiene`: `rules`, `shadowDecided` / `shadowUndecidable` (shadow-proven vs not), hits coverage, `budgetReached`, class counts.
  * `insights` (Check Point only; PAN answers `supported:false` in the service): `rules`, `decided`, `undecidable`
    (= rules - decided), `byType` and `headline` (I1, I3, I4, I5, I9, I10), `byGrade`, the I3/I4 pass numbers,
    `i5Merge` (merge candidates and why pairs were not), `i7Reorder` (safe, safe with inspection changes, refused kinds),
    `notProven` per pass and `budgetReached` (true when any pass has `notProven > 0`).
  * `proposal`: `accepted`, `stepsRejectedByOwnProof` (steps whose own proof refused the move), `refused` by closed
    refusal word, `candidatesTotal` / `tried` / `notTried` / `truncated`, `budgetStopped`, `packageVerdict`, `sectionsMoved`.
  * `engineMs`: sum of the three response times of the package; each view also has its own `ms`. This is the response time of
    the successful attempt (retry waits excluded). The service caches analyses per snapshot, so run right after a rollout
    for cold numbers; a repeat run shows warm numbers.
* `done`: package count and total engine milliseconds. An `abort` record means the policy catalog never answered.

A route that never answers 200 yields `{"status": <last status or 0>, "tries": 12}` for that view and the run continues.

## Retry

Any non-200 answer (or network/login failure) drops the session, logs in again and retries the same route: up to **12 tries,
20 s apart** (ship rollouts restart the service about every 10 minutes). Only the attempt number and last status are logged
to stderr, never URLs or bodies.

## Self-test

```sh
node tools/measurement/policy_insights_measure/measure.mjs --self-test
node tools/measurement/policy_insights_measure/measure.mjs --self-test --stub my_stub.json   # custom stub, leak/shape checks only
node --test tools/tests/policy_insights_measure.test.mjs
```

The built-in stub (sentinel ids and names that must never reach the output) injects a login failure and two 503s on the
insights route, then asserts ranking, every printed count, the budget flags, the retry/re-login path (20 s pauses, 12-try
limit) and that no sentinel appears in the output. `--stub` takes a JSON file shaped like `BUILTIN_STUB` in the script
(`zoneMatrix`, `catalog`, `fleet`, `hygiene`/`insights`/`proposal` keyed by policy id, optional `failures`).
