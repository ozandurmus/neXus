# TDB-P5: rule object usage screen test fails now and then: it waits for a heading that is already there while loading

status: automated_validated · target: docs/design/ROOT_CAUSE_RECURRING_LEDGER_OBJECT_USAGE_TEST_2026_12_27.md

2026-12-29: fix option 1 of the root cause note: the screen's test file waits for the loaded summary (shared helper) instead of the heading, which is drawn while loading. Test code only; no time limit, retry or assertion change. Evidence: the file's vitest run on HOST-A; a race that failed now and then is not proven gone by one pass.
