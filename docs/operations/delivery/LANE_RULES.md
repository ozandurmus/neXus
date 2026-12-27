## Common rules
- Read AGENTS.md first. Work only in this worktree; commit on its branch with English messages; never push, never open a PR, never deploy, never ssh, never reach HOST-A or any device. The ship runner ships this branch automatically once it has a commit, through the full pipeline (unit tests, preview e2e, security gate, prod e2e), so commit only finished, tested work.
- No new database migration unless the brief names its number. No change under deploy/, scripts/, tools/delivery/, security/, .github/, capability gate files or any *Allowlist.java: if the task seems to need one, stop and say so in the final report (the ship runner holds such branches anyway).
- No new or changed device command, gate row, frequency or command context.
- Follow the design: UI work in the alternative Estate view follows design/opus-bold/CONCEPT.md (`git show design/opus-1119:design/opus-bold/CONCEPT.md`) and the patterns already in ui2/frontend/src/estate (EstatePrimitives, estateTokens, an existing lens or screen as the model). Read-only screens; actions link to the standard view with `standard=1`. UNKNOWN or unreadable is never shown as OK; every count says what it counts; capped lists print "+N more"; every age is the age of the evidence.
- Synthetic test data only (FW-TANGO-04 style names, 192.0.2.x / 198.51.100.x addresses). No real hostnames, IPs, serials, usernames or bank names; build secret-shaped test values at runtime, never as literals (gitleaks).
- Existing screens, tabs, links and thresholds keep their name, place and behaviour. Change one only when the brief quotes the
  Product Owner's yes to exactly that; otherwise leave it and write the idea into the final report (PO 2026-12-27).
- Product rule: warn, do not refuse, operator input on policy grounds (PO 2026-11-18).
- Tests never run on this Mac (PO decisions 2026-11-24 D6 and 2026-12-09): no gradle, vitest, npm test, pytest, tsc or local PostgreSQL here. Commit first, then run `python3 tools/delivery/hosta_test_run.py --repo . --commit HEAD --base origin/main` with the flags you need; it runs in HOST-A's ui2-test namespace and prints a sanitized summary. This tool is the only HOST-A access a lane has.
- Tests: run only the narrow set named under "Delivery model" below; the harness runs the wide set once. New backlog items need project/java_product_plan.json backlog_classifications.
- DIR-10 (Ui2ArchitectureTest): no file under ui2/ outside build/node_modules/fixtures (tests and UI text included, .md excepted) may contain the words "pyth"+"on", "main."+"py", "conso"+"le/", "_runner"+".py" or "_collector"+".py". Write "script" or the file extension alone; build such strings by concatenation if a test truly needs one. For any change under ui2/ add :architecture-tests:architectureTest to your one HOST-A run (--tasks), never locally, (auto ship 2026-11-22 17:08 failed on this).
- Derived files (validate check failed twice on 2026-11-23): a new tools/tests/test_*.py needs its row in docs/repo_inventory.csv (copy a neighbouring LIVE_TOOLING tests/ row, keep sort order); an edit of project/build_history.json needs `python3 tools/delivery/build_history_index.py`. For any change under tools/, project/ or docs/ run the governance tests on HOST-A (hosta_test_run.py --governance), never pytest locally.
- Final report: what changed, files, tests and results, open issues, commit hashes.

## Migration numbers (PO 2026-11-23)
Never pick a Flyway version number yourself. If the task needs a new migration, get the number first with
`bash ~/Codo/ops-scripts/reserve-migration.sh <your lane name>` and use exactly the number it prints
(V<number>__<name>.sql). It is above main and every open lane, and it is the same number if you ask again.
Port, repair and continued lanes (class 50, 2026-12-10): if the branch already carries a migration whose number is not above
the highest V on origin/main, re-run reserve-migration.sh with YOUR lane name, git mv the file to the new number and update
every reference (comments, tests, allowlist notes). Flyway outOfOrder is off: an older number never deploys.

## Delivery model (PO decision 2026-11-24, docs/design/PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md)
- Your work is "done" only when the tests of what you changed pass, not when you commit. The harness runs the wide set (the tests
  related to the change, the type check, governance; every test each night) once after you finish, so do
  NOT run that set yourself (PO 2026-12-24: a lane must be live in 45 minutes, no test dropped, none run twice).
- Run on HOST-A through `python3 tools/delivery/hosta_test_run.py --repo . --commit HEAD --base origin/main` only the narrow part:
  the type check for a frontend change (`--java none --tsc`), the module you changed for Java (`--tasks :<module>:test`), only the
  integration classes you added or that name a class you changed (`--java none --integration-tests a.b.FooTest`). Put them in ONE
  run, normally one or two runs for the whole task. Use `--vitest`, `--java scoped` or `--integration` only when a failure cannot
  be judged with the narrow run, and say why in the final report. If a run ends without a verdict (infrastructure), start it once
  more; if that ends the same way, commit, say so and finish: the harness runs it. Never wait in a loop.
- A failing check you could not fix is reported in your final report, never hidden.
- Stay inside the paths your brief names. New migrations take the number from reserve-migration.sh; never renumber
  another lane's migration.
