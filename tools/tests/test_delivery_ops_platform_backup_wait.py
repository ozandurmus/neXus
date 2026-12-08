"""Ship failure class 40: the deploy waits while the HOST-A platform backup runs (tools/delivery/ops/platform_backup_wait.sh)."""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "tools/delivery/ops/platform_backup_wait.sh"


def _run(tmp_path: Path, states: list[str], max_s: int = 5400, poll: int = 60):
    script = tmp_path / "fake_ssh.sh"
    counter = tmp_path / "n"
    counter.write_text("0")
    seq = " ".join(states)
    # The counter picks the state of each call; the last state repeats.
    script.write_text(
        f'#!/bin/bash\nn=$(cat {counter}); echo $((n+1)) > {counter}\nstates=({seq})\n'
        'i=$n; [ $i -ge ${#states[@]} ] && i=$((${#states[@]}-1)); echo "${states[$i]}"\n'
    )
    script.chmod(0o755)
    cmd = (f'. {LIB}; NEXUS_PLATFORM_BACKUP_SSH="bash {script}" NEXUS_PLATFORM_BACKUP_POLL_S={poll} '
           f'NEXUS_PLATFORM_BACKUP_MAX_S={max_s} wait_platform_backup host')
    out = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=60)
    return out, int(counter.read_text())


def test_inactive_proceeds_without_waiting(tmp_path):
    out, calls = _run(tmp_path, ["inactive"])
    assert out.returncode == 0 and out.stdout == "" and calls == 1


def test_active_waits_logs_once_then_proceeds(tmp_path):
    out, calls = _run(tmp_path, ["active", "activating", "active", "inactive"], poll=0)
    assert out.returncode == 0
    assert out.stdout.count("WAIT platform-backup") == 1
    assert "ALERT" not in out.stdout and calls == 4


def test_bound_expires_with_alert_and_proceeds(tmp_path):
    out, _ = _run(tmp_path, ["active"], max_s=3, poll=0)
    assert out.returncode == 0
    assert out.stdout.count("WAIT platform-backup") == 1 and "ALERT platform-backup" in out.stdout


def test_deploy_script_waits_before_pushing():
    src = (ROOT / "tools/delivery/hosta_deploy.sh").read_text()
    assert src.index("wait_platform_backup") < src.index("git-receive-pack")
