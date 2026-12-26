# Root cause: recurring failure of the build script signal test

Status: finding, no fix implemented (PO 2026-12-16 and 2026-12-18: a third failure with the same cause becomes
technical debt; the PO decides about the fix). Technical debt item: `TDB-P4`.

Test: `tools/tests/test_faster_ship.py::test_build_script_signal_during_slow_snapshot_drains_snapshot_skips_start_and_cleans_up`
(SIGTERM and SIGINT variants). Script: `deploy/ui2-image-build/run_build.sh`.

## How often

Three failures on HOST-A, each in a change that touches no delivery tool: 2026-12-23 (lane G2693), 2026-12-25
(lane G2798), 2026-12-26 (lane G2818). Source: the brief of lane G2922. The repository holds neither the failing
assertion, its message, nor which signal variant failed, and this lane did not reproduce the failure.

## Cause

**The test does not signal at a defined point of the script.** It sends the signal as soon as two markers exist:
the snapshot stub has started and `build_done` exists. The side-image stub creates `build_done` while it is still
running. The script then still has to see that stub exit, parse its output with two command substitutions, print
two lines and reach `wait "$SECURITY_PID"`. Where the signal lands depends on the scheduler, so a busy machine
runs different interleavings from an idle one. The test name and comments assume the script is already at the
join; nothing ensures it.

What happens next depends on where the signal landed:

| Where `run_build.sh` is | Expected behaviour | Possible failure (assumed) |
|---|---|---|
| Waiting for a foreground child or command substitution | Bash runs the trap after the child ends | SIGINT sent to the shell alone, with a child that exits normally, is treated specially by Bash and in some versions may not reach the trap |
| Between the last pending-trap check and the blocking call inside `wait` | `wait` is interrupted and the trap runs | In some Bash versions the trap runs only after the waited subshell ends |
| Blocked in `wait` | `wait` is interrupted, the trap runs | None known |

In either assumed case the job file stays, the subshell stays blocked until the test releases it, and the test
fails after 120 s with `SECURITY_JOB_FILE was not removed on signal (rc=None)`.

A second, weaker candidate is plain slowness: every stub is a new Python interpreter, and the test has fixed 120 s
limits (the snapshot stub has a 180 s hang guard). Such a failure would read `build did not reach security join`
or a `TimeoutExpired`. It would need a stall of about two minutes.

## Proven and assumed

Proven from the source:

- the signal is not synchronised with the `wait`;
- only the shell gets the signal, not its process group, its foreground child or the background subshell;
- Bash documents that a trapped signal received during a foreground command is acted on after that command ends;
- the only `sleep` calls are in branches the stubbed run does not take before the join, and only the job file is
  written to the scratch `TMPDIR`, so neither explains the failure.

Assumed, not verified:

- that one of the two Bash windows above is what failed. The Bash version on HOST-A was not read, and Bash source
  was not consulted;
- that the three failures were the same assertion.

## Can a real build do the same?

- **Deferred trap, yes, by design.** A TERM or INT sent only to the script while it runs `kubectl logs -f`, the job
  poll or any other foreground command is acted on only when that command ends. This delays the stop, possibly by
  minutes.
- **Lost or late signal at the join, possible but not shown.** If the SIGINT case is real, a build signalled that
  way would carry on to the security gate and the rollout. If the `wait` case is real, the stop comes after the
  snapshot and gate start, and `start` may run although an abort was asked for.
- A terminal Ctrl-C signals the whole process group, so the children end too; this differs from the test.
- A lost SSH connection sends HUP, which the script does not trap. The test does not cover it.

## Fix options (none implemented)

| Option | Gains | Costs |
|---|---|---|
| 1. Test only: run the script with `bash -x` to a trace file and add its tail and the Bash version to the failure messages | The next failure names the interleaving; no assertion or limit changes | Does not stop the next failure; test-only work |
| 2. Test only: signal only once the script is provably in `wait` (trace shows the `wait` line and the shell is sleeping) | The test checks one defined behaviour and becomes much steadier | No longer covers a signal during the side-image step; the process state check is Linux specific |
| 3. Script: replace the blocking join with a short poll loop (`kill -0` and `sleep`), then `wait` | Closes the `wait` window for real builds too | Changes a guarded deploy script; up to one poll interval of added time; HOST-A's copy must be updated; does not address the SIGINT case |
| 4. Script: run long steps in the background and wait for them, so a signal stops the script at once | Removes the deferred trap | Largest change, needs child cleanup of its own |
| 5. Accept and re-run | No work | Each failure blocks an unrelated ship and costs a full re-run |

Raising the 120 s limits is not proposed: it does not help a late or lost signal.

## Recommendation

Option 1 first: it is small and turns the assumption into evidence. If the trace shows the signal arriving before
or at the `wait`, do option 2 for the test, and decide option 3 separately on whether the same window matters for
real deploys. Priority is low (`P4`): the failure is in a test, no real deploy is known to have been affected.
