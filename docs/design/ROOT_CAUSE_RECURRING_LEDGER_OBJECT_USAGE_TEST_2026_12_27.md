# Root cause: recurring failure of the rule object usage screen test

Status: finding, no fix implemented (PO 2026-12-16 and 2026-12-18: a third failure with the same cause becomes
technical debt; the PO decides about the fix). Technical debt item: `TDB-P5`.

Test: `ui2/frontend/tests/RuleLedgerObjectUsage.test.tsx`, "shows loading, then the per-object rows with the closed
words, days and the two D1 lines" (the first test of its file). Component:
`ui2/frontend/src/product-modules/policy/RuleLedgerObjectUsage.tsx`.

## How often

Three release pretests on HOST-A, in changes that did not target this screen: 2026-12-12 (batch D20261212-18),
2026-12-25 (batch D20261225-26) and 2026-12-27 (batch D20261227-03). The release records name the failing test
only. They hold no assertion message, and this lane did not reproduce the failure.

## Cause

**The test waits for something that is already on the screen while the data is still loading.** It does
`await screen.findByRole("heading", { name: "Seen in logs, per object" })`, then reads the loaded data with
synchronous queries. The component draws that heading in every state, including "loading". The wait is therefore
met at its first check and does not wait for the data.

The data is usually there anyway, by a side effect. When the wait resolves, React Testing Library lets one
`setTimeout(0)` pass before it returns. During that turn the stubbed answer is parsed, the component sets its state,
and React schedules the redraw with `setImmediate`. Which of the two runs first depends on the Node event loop phase
and on how much time has passed. If the timer wins, the test goes on with the loading screen and the first data
assertion (`[data-ledger-summary]`) finds nothing.

## Time limits are not the cause

`findByRole` does not run with its 1 s default here. `tests/setup.ts` sets `asyncUtilTimeout` for the whole suite:
15 s since 2026-11-15, 60 s since 2026-12-24 (`testTimeout` 180 s). The second and third failures came after the
60 s value was committed. A wait that is met at once never reaches any limit.

## Proven and assumed

Proven from the source (component, test, `tests/setup.ts`, `@testing-library/react` `asyncWrapper`, `scheduler`
0.23.2):

- the awaited heading exists before the data arrives;
- no statement in the test waits for the data;
- the only delay between the wait and the data assertions is the library's 0 ms timer turn;
- React's redraw and that timer are two separate macrotasks.

Assumed, not verified:

- that the timer ran first in the three failures, and that the failing assertion was a data assertion;
- that the first test of the file is the one that fails because it is cold (first load of the fetch and response
  code, not yet compiled paths), so more time passes before the timer phase.

## Other tests with the same shape

- This file has 24 tests; 17 waits use the same heading. All have the same gap, only the first has been seen to fail.
- Of 362 test files that use React Testing Library, 148 first tests await a `findBy*` query first. That alone is not
  a fault: a wait for an element that exists only with data is correct.
- Of those, 4 first tests wait for a heading and then assert. Three were read and are not affected: the awaited
  heading or a following wait depends on the data, or the screen is static. The fourth is this test.
- Not screened: waits on a button, text or table that is also drawn while loading, and tests other than the first of a
  file. The counts come from a text search and are approximate.

## Can a real user meet it?

No. A user sees the heading with "Loading what the uploaded logs say…" and then the rows when the answer arrives.
Nothing in the screen reads the data before it has it. The fault is in the test.

## Fix options (none implemented)

| Option | Gains | Costs |
|---|---|---|
| 1. Test: in this file, wait for an element that exists only with data (for example `[data-ledger-summary]` or a row) through one shared helper | Removes the race in all 17 waits; no assertion or time limit changes | A small test-only change; the error and empty cases need their own marker |
| 2. Option 1, plus a search of the other test files for waits on loading-state elements | Finds the same fault before it fails a release | Reading many files; no other failure of this kind is known |
| 3. Component: draw the heading only when the data is there | The present test would pass reliably | Changes the screen to suit a test; the section loses its title while loading |
| 4. Raise time limits | None: the wait is met at once | Slower reports of real hangs |
| 5. Accept and re-run | No work | Each failure blocks an unrelated release and costs a full pretest (800 s and 998 s in the last two) |

## Recommendation

Option 1. It is small and removes the cause. Do option 2 only if a second test fails the same way. Priority is low
(`P4`): the failure is in a test and no user is affected.
