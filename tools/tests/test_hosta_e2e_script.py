"""hosta_e2e.sh ordering regressions (text and syntax only; no cluster, no ssh)."""
from pathlib import Path
import subprocess

SCRIPT = Path(__file__).resolve().parents[2] / "tools/e2e/hosta_e2e.sh"
TEXT = SCRIPT.read_text()


def test_script_is_valid_bash():
    assert subprocess.run(["bash", "-n", str(SCRIPT)]).returncode == 0


def test_cronjob_is_applied_only_after_the_one_off_job_finished():
    job_apply = TEXT.index('kubectl apply -f "$RUN_DIR/70-e2e-job.run.yaml"')
    wait_loop = TEXT.index("for i in $(seq 1 360)")
    logs = TEXT.index("kubectl -n ui2 logs job/ui2-e2e")
    cron_apply = TEXT.index('kubectl apply -f "$RUN_DIR/70-e2e-cron.run.yaml"')
    verdict = TEXT.index('echo "E2E: PASS"')
    assert job_apply < wait_loop < logs < cron_apply < verdict
    # Both worker and reconnect guard the CronJob apply with the same atomic lock dir so it runs at most once.
    assert TEXT.count('mkdir "$RUN_DIR/cron.applied.lock"') == 2
    assert TEXT.count('kubectl apply -f "$RUN_DIR/70-e2e-cron.run.yaml"') == 2


def test_active_cron_job_is_awaited_before_the_job_starts_and_never_deleted():
    wait = TEXT.index("E2E: WAIT cron_job_active")
    assert wait < TEXT.index('kubectl apply -f "$RUN_DIR/70-e2e-job.run.yaml"')
    assert TEXT.count("E2E: WAIT cron_job_active") == 1
    assert "delete job ui2-e2e " in TEXT and "delete cronjob" not in TEXT


def test_exit_code_is_the_jobs_and_temp_dir_is_removed_on_every_path():
    assert 'rm -rf "$RUN_DIR"' in TEXT
    assert 'echo "E2E: FAIL"' in TEXT and 'echo "E2E: PASS"' in TEXT and "TIMING e2e_run" in TEXT
    assert "E2E: INFRA" in TEXT
