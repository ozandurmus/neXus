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
