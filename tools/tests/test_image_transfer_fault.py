"""An image build survives a broken download (2026-12-25): the side image builders retry a transfer fault, the ship
blames nobody for one. Fakes for kubectl and time; nothing waits and nothing reaches a cluster."""
from __future__ import annotations

from datetime import datetime, timezone
import io
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
sys.path.insert(0, str(ROOT / "tools" / "tests"))

import hosta_packet_analysis_image as pa  # noqa: E402
import hosta_script_exec_image as sx  # noqa: E402
import hosta_side_images as side  # noqa: E402
from tools.delivery import standalone_orchestrate as sa  # noqa: E402
from delivery_ops_support import OpsEnv  # noqa: E402

COMMIT = "a" * 40
MAIN = pa.REPOSITORY + "@sha256:" + "b" * 64
DIGEST = "sha256:" + "c" * 64
SECRET_LINE = "synthetic-log-text-that-must-stay-in-memory"
EOF_LOG = (SECRET_LINE + "\nerror building image: error building stage: failed to get filesystem from image: "
           "unexpected EOF\n")
RUN_LOG = (SECRET_LINE + "\ncurl: (56) Recv failure: Connection reset by peer\nerror building image: error building "
           "stage: failed to execute command: waiting for process to exit: exit status 56\n")


def job(state):
    return dict(metadata=dict(uid="synthetic-job", annotations={"nexus/commit": COMMIT, "nexus/service-image": MAIN},
                              creationTimestamp=datetime.now(timezone.utc).isoformat()),
                status=dict(conditions=[dict(type=state, status="True")] if state else []),
                spec=dict(template=dict(spec=dict(containers=[dict(name="builder")]))))


class Cluster:
    """One Job: every start() takes the next outcome; a failed outcome carries the log its pod would show."""

    def __init__(self, monkeypatch, tool, outcomes):
        self.outcomes, self.current, self.starts, self.slept, self.now = list(outcomes), None, 0, [], 0
        monkeypatch.setattr(tool, "start", self.start)
        monkeypatch.setattr(tool.builds, "kubectl", self.kubectl)

    def start(self, commit, repo, base):
        self.current = self.outcomes[min(self.starts, len(self.outcomes) - 1)]
        self.starts += 1

    def kubectl(self, *args, **kwargs):
        if args[:2] == ("get", "job"):
            if self.current is None:
                return ""
            return json.dumps(job("Complete" if self.current == "ok" else "Failed"))
        if args[0] == "logs":
            if self.current is Ellipsis:
                raise RuntimeError("E2E cluster operation failed")
            return self.current
        return json.dumps(dict(items=[dict(metadata=dict(ownerReferences=[dict(uid="synthetic-job")]), status=dict(
            containerStatuses=[dict(name="builder", state=dict(terminated=dict(exitCode=0, message=DIGEST)))]))]))

    def build(self, tool, **kwargs):
        def sleep(seconds):
            self.slept.append(seconds)
            self.now += seconds
        return tool.build(COMMIT, ROOT, MAIN, sleep=sleep, monotonic=lambda: self.now, **kwargs)


TOOLS = [pytest.param(pa, "packet-analysis", id="packet-analysis"), pytest.param(sx, "script-exec", id="script-exec")]


# ------------------------------------------------------------------------------------------------- the builders

@pytest.mark.parametrize("tool,image", TOOLS)
def test_a_transfer_fault_then_success_returns_the_digest_and_prints_one_retry_line(monkeypatch, capsys, tool, image):
    cluster = Cluster(monkeypatch, tool, [EOF_LOG, "ok"])
    assert cluster.build(tool) == DIGEST
    out, err = capsys.readouterr()
    assert out == "" and err.splitlines() == ["IMAGE BUILD RETRY %s 1 UNEXPECTED_EOF" % image]
    assert cluster.starts == 2 and cluster.slept == [15]


@pytest.mark.parametrize("tool,image", TOOLS)
def test_three_transfer_faults_end_with_the_fixed_word_and_never_show_the_log(monkeypatch, capsys, tool, image):
    cluster = Cluster(monkeypatch, tool, [EOF_LOG])
    with pytest.raises(pa.TransferFault) as caught:
        cluster.build(tool)
    assert str(caught.value) == "IMAGE_TRANSFER_FAULT"
    assert cluster.starts == 3 and cluster.slept == [15, 45]
    out, err = capsys.readouterr()
    assert err.splitlines() == ["IMAGE BUILD RETRY %s %d UNEXPECTED_EOF" % (image, n) for n in (1, 2)]
    assert SECRET_LINE not in out + err


@pytest.mark.parametrize("log", [
    RUN_LOG,
    "error building image: error building stage: failed to execute command: waiting for process to exit: exit status 1",
    "error building image: error verifying sha256 checksum after reading 10 bytes; got \"sha256:00\"",
    "error building image: GET https://registry.example.invalid/v2/x: MANIFEST_UNKNOWN: manifest unknown",
    "WARN retrying after: unexpected EOF\n",                    # no closing error line: not judged
    "",
    Ellipsis,                                                    # the log cannot be read
], ids=["run-step-reset", "run-step", "checksum", "bad-digest", "no-fatal-line", "empty", "unreadable"])
def test_any_other_failure_fails_at_once(monkeypatch, capsys, log):
    cluster = Cluster(monkeypatch, pa, [log])
    with pytest.raises(RuntimeError) as caught:
        cluster.build(pa)
    assert not isinstance(caught.value, pa.TransferFault)
    assert cluster.starts == 1 and cluster.slept == []
    out, err = capsys.readouterr()
    assert out + err == ""


@pytest.mark.parametrize("line,reason", [
    ("error building image: error building stage: failed to get filesystem from image: unexpected EOF", "UNEXPECTED_EOF"),
    ("error building image: read tcp 192.0.2.1:1->192.0.2.2:443: read: connection reset by peer", "CONNECTION_RESET"),
    ("error building image: net/http: TLS handshake timeout", "TLS_HANDSHAKE_TIMEOUT"),
    ("error building image: dial tcp 192.0.2.2:443: i/o timeout", "IO_TIMEOUT"),
    ('error building image: Get "https://cdn.example.invalid/layer"', "REGISTRY_GET"),
    ("error building image: GET https://r.example.invalid/v2/x: unexpected status code 503 Service Unavailable",
     "REGISTRY_HTTP_STATUS"),
    ("error building image: GET https://r.example.invalid/v2/x: TOOMANYREQUESTS: slow down", "REGISTRY_HTTP_STATUS"),
    ("error pushing image: failed to push: PUT https://r.example.invalid/v2/x: 502 Bad Gateway", "REGISTRY_HTTP_STATUS"),
    ("error building image: GET https://r.example.invalid/v2/x: unexpected status code 404 Not Found", None),
    ("error building image: GET https://r.example.invalid/v2/x: unexpected status code 401 Unauthorized", None),
])
def test_the_closed_list_of_transfer_faults(line, reason):
    assert pa.transfer_fault("INFO Retrieving image\n" + line + "\n") == reason


def test_the_overall_deadline_stays(monkeypatch):
    cluster = Cluster(monkeypatch, pa, [EOF_LOG])
    with pytest.raises(pa.TransferFault):
        cluster.build(pa, timeout=30)          # 15 s fits, the 45 s wait does not
    assert cluster.starts == 2 and cluster.slept == [15]


# ------------------------------------------------------------------------------------------------- the deploy

def run_side(pa_outcome, sx_outcome):
    def make(outcome):
        def build(commit, repo, base):
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        return build
    out, err = io.StringIO(), io.StringIO()
    code = side.main(["build", "--commit", COMMIT, "--service-image", MAIN, "--packet-analysis", "--script-exec"],
                     builders={"PA_IMAGE": make(pa_outcome), "SX_IMAGE": make(sx_outcome)}, out=out, err=err)
    return code, err.getvalue().splitlines()


def test_a_required_image_that_stays_broken_closes_the_side_images_with_the_fixed_word():
    code, err = run_side(pa.TransferFault("x"), DIGEST)
    assert code == 1 and err[-1] == "IMAGE_TRANSFER_FAULT packet-analysis"
    assert any(l.startswith("PACKET ANALYSIS IMAGE:") and l.endswith(" IMAGE_TRANSFER_FAULT") for l in err)


def test_an_optional_image_or_another_failure_never_explains_the_deploy():
    code, err = run_side(DIGEST, pa.TransferFault("x"))
    assert code == 0 and not any(l.startswith("IMAGE_TRANSFER_FAULT") for l in err)
    assert any(l.startswith("SCRIPT EXEC IMAGE:") and l.endswith(" IMAGE_TRANSFER_FAULT") for l in err)
    code, err = run_side(RuntimeError("synthetic"), DIGEST)
    assert code == 1 and not any("IMAGE_TRANSFER_FAULT" in l for l in err)


@pytest.mark.parametrize("stop", ["STOP: build failed", "STOP: run_build.sh ended without Done."])
def test_the_main_image_uses_the_same_closed_list(stop):
    assert sa._registry_fetch_failed("t=9s build=Error\n" + stop + "\n" + EOF_LOG)
    assert not sa._registry_fetch_failed("t=9s build=Error\n" + stop + "\n" + RUN_LOG)
    assert not sa._registry_fetch_failed(EOF_LOG + stop + "\n")           # only what follows the stop line
    assert sa._image_transfer_fault("x\nIMAGE_TRANSFER_FAULT packet-analysis\ny\n")
    assert not sa._image_transfer_fault("note IMAGE_TRANSFER_FAULT inside another line\n")


@pytest.mark.parametrize("returncode,output,builds,word", [
    (1, "STOP: build failed\n" + EOF_LOG, 3, True),
    (5, "STOP: run_build.sh ended without Done.\n" + EOF_LOG, 3, True),
    (5, "STOP: run_build.sh ended without Done.\nIMAGE_TRANSFER_FAULT packet-analysis\nno image reported\n", 1, True),
    (5, "STOP: run_build.sh ended without Done.\n" + RUN_LOG, 1, False),
])
def test_the_failed_deploy_says_the_fixed_word_after_the_exit_code(monkeypatch, tmp_path, returncode, output, builds,
                                                                   word):
    runs, waits = [], []
    monkeypatch.setattr(sa, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(sa.time, "sleep", waits.append)

    def run(args, **kwargs):
        assert args[0] == "bash"
        runs.append(args)
        kwargs["stdout"].write(output)
        return subprocess.CompletedProcess(args, returncode)
    monkeypatch.setattr(sa.subprocess, "run", run)
    with pytest.raises(SystemExit) as caught:
        sa._deploy()
    expected = "deploy failed (rc=%d)%s; see " % (returncode, " IMAGE_TRANSFER_FAULT" if word else "")
    assert str(caught.value).startswith(expected)
    assert len(runs) == builds and len(waits) == builds - 1


# ------------------------------------------------------------------------------------------------- the ship runner

@pytest.fixture
def ops(tmp_path):
    env = OpsEnv(tmp_path)
    env.git_repo(env.repo)
    (env.state / "lane-common-rules.md").write_text("## Common rules\n")
    for sub in ("done", "failed", "held", "inflight"):
        (env.sq / sub).mkdir(exist_ok=True)
    return env


@pytest.mark.parametrize("log,expected", [
    ('{"merged": "abc1234"}\ndeploy failed (rc=5) IMAGE_TRANSFER_FAULT; see x: y', "YES"),
    ('{"merged": "abc1234"}\ndeploy failed (rc=5); see x: IMAGE_TRANSFER_FAULT', "NO"),
    ('{"module": "service"}\ndeploy failed (rc=1) IMAGE_TRANSFER_FAULT; see x: y', "NO"),   # something was rolled out
])
def test_shipq3_reads_the_fixed_word_only_before_any_module_changed(ops, tmp_path, log, expected):
    path = tmp_path / "ship.log"
    path.write_text(log + "\n")
    done = ops.source("shipq3.sh", f'image_transfer_fault "{path}" && echo YES || echo NO')
    assert done.stdout.strip() == expected, done.stderr


def test_shipq3_neither_rolls_back_nor_reverts_for_a_transfer_fault():
    text = (ROOT / "tools/delivery/ops/shipq3.sh").read_text()
    fault = text.index("if [ $image_fault = 1 ]; then")
    assert fault < text.index('elif [ -n "$infra_reason" ]; then') < text.index("git revert --no-edit")
    branch = text[fault:text.index('elif [ -n "$infra_reason" ]; then')]
    assert "ENV_FAILURE $BR: BLAME none: IMAGE_TRANSFER_FAULT" in branch
    assert "rollback" not in branch and "pause_pipeline" not in branch


def inflight(ops, batch, name, extra=""):
    directory = ops.sq / "inflight" / batch
    directory.mkdir(parents=True)
    (directory / f"{name}.ship").write_text(f"branch=lane/q-{name}\nname={name}\n{extra}")
    (ops.logs / f"ship-{batch}.out").write_text(
        f"ENV_FAILURE batch/{batch}: BLAME none: IMAGE_TRANSFER_FAULT (synthetic)\nFAILED batch/{batch}: deploy failed\n"
        "DONE\n")


def test_the_runner_queues_the_entry_again_without_blame(ops):
    name = "20261225-0000-synthetic-lane"
    inflight(ops, "T1", name)
    done = ops.source("ship-runner.sh", "finish_batch T1")
    assert done.returncode == 0, done.stderr
    entry = ops.sq / f"{name}.ship"
    assert entry.exists() and "env_requeued=1" in entry.read_text()
    assert "BLAME none: IMAGE_TRANSFER_FAULT" in done.stdout and "old image" not in done.stdout
    assert list(ops.lq.glob("*.brief")) == [] and not (ops.sq / "failed" / f"{name}.ship").exists()
    assert not (ops.sq / "PAUSED").exists() and not (ops.sq / "MAIN_RED").exists()


def test_a_second_transfer_fault_for_the_entry_holds_it_without_blame(ops):
    name = "20261225-0000-synthetic-lane"
    inflight(ops, "T2", name, extra="env_requeued=1\n")
    done = ops.source("ship-runner.sh", "finish_batch T2")
    assert done.returncode == 0, done.stderr
    assert (ops.sq / "failed" / f"{name}.ship").exists() and not (ops.sq / f"{name}.ship").exists()
    assert "no blame lane, no revert" in done.stdout
    assert list(ops.lq.glob("*.brief")) == [] and not (ops.sq / "MAIN_RED").exists()
