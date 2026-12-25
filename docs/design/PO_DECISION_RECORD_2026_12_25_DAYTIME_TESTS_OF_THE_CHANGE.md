# PO decision record - 2026-12-25: by day a change runs only its own tests

**Status: RATIFIED - PO DECISION (poll and chat, 2026-12-25; rule text approved with "Evet, uygula", "Yes, apply it").**
The rule is `docs/operations/delivery/ORCHESTRATOR_METHOD.md` section 4a; the selection is `tools/delivery/related_scope.py`.

## Reason

The check ran 7,800 to 13,100 Java tests (8 to 17 minutes) and the whole frontend suite (6 to 13 minutes) for one change,
also a small one. The nightly full run on main was green again on 2026-12-25 (about 20 minutes).

## Known price

A break in a distant part (two or more steps from the change) can be seen the next morning, after it went live. A red
nightly test is fixed before new work and reported to the Product Owner the same morning.

## Limits kept

- Integration tests are selected as before; the masked-session integration sweeps run only when that selection holds them.
- The wide set returns while the newest nightly run is older than 48 hours, or the last two were not green (one red
  night alone does not bring it back). A missing answer is not green.
- Off without a release: create the file `RELATED_TESTS_OFF` in the ops state directory.

## Replay on the last 60 landed items (static count of tests; no test was run)

Per item: `G2839_DAYTIME_TESTS_REPLAY.md`.

- 37 items would run the related set, 23 the wide set (14 a changed resource read by name: route decision table, table
  ownership list, gate fixture, application settings; 3 build file; 3 path without a rule; 2 test fixture; 1 property).
- Related items that ran more than 1,000 Java tests (24): median 12,736 before, 1,238 now (183 to 5,233). The other 13
  ran about 135 architecture tests or a project change, and do not grow beyond what the real check ran.
- Related items with a frontend run (23): median 5,243 before, 376 now; 6 stay above 4,000 (widely imported files).
- All 60 together: about 41% fewer Java and 36% fewer frontend tests.
- Misses: none among the Java unit and frontend failures the logs still hold. That evidence is thin: one of them was on a
  related item (the preview masking test, selected); the others ran wide. A failed masked-session sweep and a failed
  Postgres handoff test are integration tests (selected as before). Tool-test selection is unchanged. No rollback in the
  ship logs was caused by a test.

## Evidence: the frontend import walk (item G2858, 2026-12-25)

Added after ratification; the decision above is unchanged. The last 60 landed items, replayed statically (no test was
run): 29 changed no frontend file, 12 run the wide set, 19 take the related frontend selection (the table).
"Test seconds" adds each file's median duration in the earlier check logs: a relative measure, not wall time.
"`vitest related`" is approximated by the static import graph plus the always-run files.

**What makes the selection wide.** The shell and the route table are not the main cause: only 4 to 9 files per item
reach the change through `src/App.tsx` or `src/main.tsx` alone, so stopping there takes the median item from 2,774 to
2,740 seconds. The cause is `src/auth/adminApi.ts`, which re-exports every module's API client and is imported by most
screens. The walk therefore follows that one file **by name** (an importer reaches only the module clients whose export
names it mentions; all of them when it can use a name without writing it), and stops at the two shell files.
Result: median item 374 to 125 files, 2,774 to 980 seconds (per-item gain, median: 39%; 12 of 19 items save one third
or more; all 19 together 43%). The item that prompted this (G2842): 378 to 203 files.

| item | `vitest related` files | only through `App`/`main` | only through `adminApi` | walk files | test seconds before | stop at shell only | walk |
|---|---:|---:|---:|---:|---:|---:|---:|
| G2772-D47 | 41 | 9 | 0 | 38 | 348 | 194 | 228 |
| G2792-D67 | 41 | 9 | 0 | 38 | 348 | 194 | 228 |
| G2800-D75 | 34 | 7 | 0 | 32 | 311 | 176 | 210 |
| G2776-D15 | 130 | 6 | 0 | 130 | 1226 | 1134 | 1170 |
| G2801-D76 | 371 | 4 | 180 | 199 | 2771 | 2736 | 1698 |
| G2780-D19 | 69 | 8 | 0 | 66 | 919 | 765 | 799 |
| G2806-D81 | 374 | 4 | 343 | 44 | 2776 | 2742 | 274 |
| G2782-D21 | 374 | 4 | 181 | 201 | 2774 | 2740 | 1700 |
| G2807-D82 | 35 | 7 | 0 | 33 | 313 | 178 | 212 |
| G2783-D22 | 94 | 7 | 0 | 92 | 1057 | 946 | 980 |
| G2812-D87 | 375 | 4 | 181 | 202 | 2778 | 2744 | 1703 |
| G2826-D101 | 375 | 4 | 181 | 202 | 2778 | 2744 | 1703 |
| G2785-D24 | 376 | 4 | 181 | 203 | 2780 | 2745 | 1705 |
| G2835-D110 | 391 | 5 | 0 | 391 | 2812 | 2778 | 2812 |
| G2840-D115 | 377 | 4 | 227 | 159 | 2781 | 2747 | 934 |
| G2787-D26 | 45 | 7 | 0 | 43 | 446 | 311 | 346 |
| G2823-D98 | 379 | 4 | 283 | 109 | 2785 | 2751 | 1058 |
| G2825-D100 | 379 | 4 | 262 | 125 | 2785 | 2751 | 821 |
| G2842-D117 | 378 | 4 | 183 | 203 | 2783 | 2749 | 1705 |

**Recorded failures.** The 60 items hold two frontend failure records: one on an item without a frontend change, one on
an item that ran the wide set; the walk selects that test too. All older records whose lane branch still exists (327
item and test pairs, 67 items): 48 selected; 70 where the walk gives up (`vitest related` as before); 149 on items
without a frontend change; 13 wide; 41 not reachable from the change over any import (`vitest related` would not have
run them either); 6 that `vitest related` would have run and the walk does not. All 6 are one item (G2253-D118): that
check ran on an overloaded host (test files of 1,000 to 3,000 seconds, 30 second timeouts) and the item's change on the
way to those tests is type declarations only, so it did not cause them. No rule was widened for them.

**Limits.** A name put together at run time, or a behaviour of the whole application that only a test rendering it
through the route table sees, is not selected by day; the sweep, role, navigation and shell tests still run for every
frontend change, and the nightly run is the full suite. The walk gives up (today's `vitest related`) when a shell file
or `adminApi.ts` itself changed, a changed file is not code, the test setup reaches the change, or an import cannot be
followed. `RELATED_TESTS_OFF` works as before.
