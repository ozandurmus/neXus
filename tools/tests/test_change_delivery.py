"""Rule change module delivery (RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md section 2): its own pod, database login and
network reach, the lock open in both production manifests, and a first release that waits for the hand-made login. Local doubles only;
secret-shaped values are built at run time."""
import base64
import json
from pathlib import Path
import sys

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/delivery"))
import change_db_login as login  # noqa: E402
import module_deploy as deploy  # noqa: E402
import release_snapshot  # noqa: E402

SERVICE = "registry.kube-system.svc.cluster.local/nexus-ui2-service@sha256:" + "a" * 64


def _docs(text):
    return [d for d in yaml.safe_load_all(text) if d]


def _of(kind):
    return next(d for d in _docs(deploy.render_change(SERVICE)) if d["kind"] == kind)


def test_the_pod_runs_the_change_role_with_the_lock_open_and_no_cluster_token():
    pod = _of("Deployment")["spec"]["template"]["spec"]
    (container,) = pod["containers"]
    env = {e["name"]: e.get("value") for e in container["env"]}
    assert container["image"] == SERVICE and container["args"] == ["worker", "change"]
    assert env["NEXUS_RULE_CHANGE_ENABLED"] == "true"
    assert pod["automountServiceAccountToken"] is False
    mounted = {v["secret"]["secretName"] for v in pod["volumes"] if "secret" in v}
    stores = {"ui2-%s-store-key" % kind for kind in ("artefact", "credential")}
    assert mounted == stores | {login.DB_LOGIN_OBJECT}


def _service_lock():
    service = next(d for d in _docs((ROOT / "deploy/ui2/50-service-deployment.yaml").read_text())
                   for d in d.get("items", [d]) if d["kind"] == "Deployment")
    env = {e["name"]: e.get("value") for e in service["spec"]["template"]["spec"]["containers"][0]["env"]}
    return env["NEXUS_RULE_CHANGE_ENABLED"]


def test_the_service_has_the_lock_open():
    assert _service_lock() == "true"


def test_both_manifests_carry_the_same_lock_value():
    (container,) = _of("Deployment")["spec"]["template"]["spec"]["containers"]
    env = {e["name"]: e.get("value") for e in container["env"]}
    assert env["NEXUS_RULE_CHANGE_ENABLED"] == _service_lock()


def test_the_network_reach_is_dns_the_database_and_the_managers_https_only():
    spec = _of("NetworkPolicy")["spec"]
    assert spec["ingress"] == [] and sorted(spec["policyTypes"]) == ["Egress", "Ingress"]
    assert sorted(p["port"] for rule in spec["egress"] for p in rule["ports"]) == [53, 53, 443, 5432]


def test_the_release_tools_know_the_module_and_never_hand_it_to_the_general_worker():
    assert deploy.TARGETS["change"] == "change" and deploy.ROLES["change"] == "change"
    assert "change" in deploy.NEVER_GENERAL and "change" in deploy.SELF_OWNED
    assert release_snapshot.KEEP_ON_ROLLBACK["ui2-change"] == "change"


def test_first_release_defers_the_deployment_until_the_database_login_exists(monkeypatch):
    calls = []
    present = set()

    def run(*args, **kw):
        calls.append((args, kw.get("input")))
        if args[4:5] == ("secret",) and args[5] in present:
            return args[5]
        return ""

    monkeypatch.setattr(deploy, "run", run)
    out = deploy.replace("change", SERVICE, "snap-1", defer_e2e=True)
    assert out["ready"] is False
    (applied,) = [inp for args, inp in calls if args[-3:] == ("apply", "-f", "-")]
    assert {d["kind"] for d in _docs(applied)} == {"PriorityClass", "ServiceAccount", "NetworkPolicy"}

    calls.clear()
    present.add("ui2-db-change")
    assert deploy.ensure_change(SERVICE) is None
    (full,) = [inp for args, inp in calls if args[-3:] == ("apply", "-f", "-")]
    assert "Deployment" in {d["kind"] for d in _docs(full)}


def test_db_login_sends_secrets_on_stdin_only():
    calls = []

    class Result:
        returncode = 0
        stdout = ""
        stderr = ""

    def runner(args, input=None, **kw):
        calls.append((args, input))
        return Result()

    password = "pw-" + "c" * 30
    assert login.db_login(runner=runner, password=password) == ["ui2-db-change", "role ui2_change"]
    for args, _ in calls:
        assert password not in " ".join(args), "never on a command line"
    sql = calls[0][1]
    assert "ALTER ROLE ui2_change LOGIN PASSWORD 'SCRAM-SHA-256$" in sql and password not in sql
    assert "to_regprocedure('ui2_apply_change_role_grants(text)') IS NOT NULL" in sql
    secret = json.loads(calls[1][1])
    assert secret["metadata"]["name"] == login.DB_LOGIN_OBJECT == deploy.CHANGE_DB_LOGIN_OBJECT
    assert base64.b64decode(secret["data"]["password"]).decode() == password
