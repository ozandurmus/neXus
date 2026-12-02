# Migration number assigned at ship merge (2026-12-02)

## Status

DRAFT -- engineering record of module independence review step 4 (`docs/design/FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md`
section 3.2), PO approved 2026-12-02. It adds no device command, no network action and no new authority. The ship runner
wiring (section 5) is not part of this change.

## 1. Rule

- A lane that needs a Flyway migration commits `V_NEXT__<module>_<name>.sql` and never picks a number. `<module>` is one
  lower-case tag (`policy`, `backup`, ...), `<name>` is lower case letters, digits and underscores.
- The ship's merge step runs `python3 tools/migrations/renumber_vnext.py --repo . --apply` on the merged tree **before any
  test**. Each placeholder becomes `V<n>__<module>_<name>.sql`, `n` being one above the highest numbered migration in the
  tree and in `origin/main`, in the order the placeholders were added to the branch (batch order when the ship calls the
  tool after each lane merge). Numbers are consecutive, so a batch leaves no gap. References to the placeholder stem in the
  files the branch changed are rewritten to the numbered stem. A second run finds nothing to do.
- Flyway `outOfOrder` stays off (`FlywayMigrationRunner` does not set it; pinned by a test). Flyway ignores a name it does
  not recognise, so a `V_NEXT__` file is never applied: a lane's own database tests see its migration only after the
  rename, which is why the ship renames before the tests.
- `reserve-migration.sh` keeps working for lanes that already hold a number: it counts only `V<digits>__` names, so a
  placeholder never moves its numbers.

## 2. Fences

- `MigrationPlaceholderFenceTest` (architecture tests): a `V_NEXT` file must match the name pattern and may exist only on a
  `lane/` or `fix/` branch (`NEXUS_BRANCH`, `GITHUB_REF_NAME`, then `git rev-parse`); main, a `batch/` branch, a detached
  HEAD or an unknown branch fails closed.
- `MigrationAdditiveFenceTest` also checks every placeholder (they sit above the baseline), so the expand-only law holds
  before the number exists.
- `renumber_vnext.py --check-none` exits 1 when any placeholder exists; the ship runs it after the rename and on main.

## 3. Refusals

The tool changes nothing and exits 1 for a malformed placeholder name (upper case, no module tag, wrong separator, `.SQL`)
or a target name that already exists.

## 4. Tests

`tools/tests/test_migration_vnext_renumber.py` (dry run, add order, main moved, base ref ahead of the tree, idempotence,
reference rewrite with exact stems, refusals, `--check-none`, `reserve-migration.sh` compatibility, `outOfOrder` off) and the
two architecture tests above.

## 5. Open: ship runner and lane harness wiring

Both live under `tools/delivery/`, outside this lane's allowed paths, and need a follow-up lane:

1. The ship merge step (`shipq3.sh` / the orchestrator) calls the tool after each lane merge and then `--check-none`.
2. `lane_harness.py` `step_migration_rule` currently fails a new file whose name is not `V<version>__...`; it must accept
   `V_NEXT__<module>_<name>.sql` and skip the version-order and queue checks for it.
3. The lane's own pretest of a placeholder migration runs the tool in the pretest worktree first (Flyway would otherwise
   ignore the file).
