"""HOST-A test namespace (docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md, DRAFT; PO 2026-11-24).

Offline: no host, no cluster. The manifests under deploy/ui2-test/ are checked for the PO's rules (production always
wins, 8 CPU / 24 GiB / 3 pods, default-deny egress, no Secret, no RBAC); hosta_test_run.py is driven end to end through
a stub ssh (runs the host side locally, as the security pre-gate tests do) and a stub kubectl; the pod runner script
and its summary program run with a fake Gradle and the real JDK when one is installed.
"""
import base64
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import time
import zlib

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "delivery"))
import hosta_test_run as driver  # noqa: E402
import hosta_test_run_remote as remote  # noqa: E402
import hosta_test_runner_image as image_build  # noqa: E402
import test_shards  # noqa: E402

NS_DIR = ROOT / "deploy" / "ui2-test"
IMAGE = "registry.kube-system.svc.cluster.local/nexus-ui2-test-runner@sha256:" + "a" * 64
RUN_NAME = "ui2-test-run-0123456789ab"


def docs_in(path):
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]


def all_docs():
    return [(p.name, d) for p in sorted(NS_DIR.glob("*.yaml")) for d in docs_in(p)]


def one(kind, name=None):
    found = [d for _, d in all_docs() if d["kind"] == kind and (name is None or d["metadata"]["name"] == name)]
    assert len(found) == 1, (kind, name, len(found))
    return found[0]


def quantity(value):
    """CPU in millicores or memory/storage in bytes, for the units these manifests use."""
    value = str(value)
    units = {"m": 1, "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3}
    for suffix, factor in units.items():
        if value.endswith(suffix):
            return int(value[:-len(suffix)]) * factor
    return int(float(value) * 1000)  # whole cores


def template():
    return one("Job")


def scope(**over):
    s = {"java": "scoped", "tasks": [":worker:test", ":architecture-tests:test"], "integration": True, "vitest": False}
    s.update(over)
    return s


# ------------------------------------------------------------------------------------------------ manifest rules

def test_every_object_is_in_the_test_namespace_or_cluster_scoped_priority():
    for name, doc in all_docs():
        if doc["kind"] in ("Namespace", "PriorityClass"):
            continue
        assert doc["metadata"]["namespace"] == "ui2-test", name
    assert one("Namespace")["metadata"]["name"] == "ui2-test"
    assert one("Namespace")["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"


def test_priority_is_below_every_production_class_and_the_default_and_never_preempts():
    test_class = one("PriorityClass", "ui2-test")
    production = [d for d in docs_in(ROOT / "deploy" / "ui2" / "01-priority-classes.yaml") if d["kind"] == "PriorityClass"]
    assert production, "the production classes must be readable"
    for path in (ROOT / "deploy").rglob("*.yaml"):
        if NS_DIR in path.parents:
            continue
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("kind") == "PriorityClass":
                production.append(doc)
    assert test_class["value"] < 0
    assert test_class["value"] < min(d["value"] for d in production)
    assert test_class["preemptionPolicy"] == "Never"
    assert test_class["globalDefault"] is False
    assert template()["spec"]["template"]["spec"]["priorityClassName"] == test_class["metadata"]["name"]


def test_quota_is_six_pods_and_forbids_secrets_services_and_claims():
    # PO 2026-11-25: the host is half idle; pods request little (priority -1000 keeps production first) and may burst
    # into idle CPU: the runner up to 8 cores, the database sidecar up to 4 (13 per pod). Class 52 (2026-12-10): four
    # pods instead of three, requests and limits x 4/3 (8 -> 10.667 cores, 24 -> 32 GiB, 39 -> 52 cores, 45 -> 60 GiB).
    # PO 2026-12-24: six pods, limits x 1.5; the host's load and free memory decide what starts (test_hosta_test_origin.py).
    hard = one("ResourceQuota")["spec"]["hard"]
    assert quantity(hard["requests.cpu"]) == 10667
    assert quantity(hard["limits.cpu"]) == 78000
    # 2026-11-25: java and integration side by side were OOMKilled at 6.75 GiB; requests 32 GiB, limits burst to 60.
    assert quantity(hard["requests.memory"]) == 48 * 1024 ** 3
    assert quantity(hard["limits.memory"]) == 90 * 1024 ** 3
    assert quantity(hard["requests.ephemeral-storage"]) == quantity(hard["limits.ephemeral-storage"]) == 60 * 1024 ** 3
    assert hard["pods"] == "6" and hard["count/jobs.batch"] == "8"
    for key in ("secrets", "services", "persistentvolumeclaims", "services.nodeports", "services.loadbalancers"):
        assert hard[key] == "0", key


def test_limit_range_lets_exactly_six_largest_pods_fit_the_quota():
    hard = one("ResourceQuota")["spec"]["hard"]
    limits = {item["type"]: item for item in one("LimitRange")["spec"]["limits"]}
    pod_max = limits["Pod"]["max"]
    assert quantity(pod_max["cpu"]) == 13000 and quantity(pod_max["memory"]) == 15 * 1024 ** 3  # unchanged by class 52
    assert 6 * quantity(pod_max["cpu"]) <= quantity(hard["limits.cpu"])
    assert 6 * quantity(pod_max["memory"]) <= quantity(hard["limits.memory"])
    assert 6 * quantity(pod_max["ephemeral-storage"]) <= quantity(hard["limits.ephemeral-storage"])
    container = limits["Container"]
    for key in ("default", "defaultRequest", "max"):
        assert {"cpu", "memory"} <= set(container[key]), key


def test_network_policy_is_default_deny_with_only_the_database_and_registry_egress():
    policies = {d["metadata"]["name"]: d for _, d in all_docs() if d["kind"] == "NetworkPolicy"}
    deny = policies.pop("default-deny")["spec"]
    assert deny["podSelector"] == {} and set(deny["policyTypes"]) == {"Ingress", "Egress"}
    assert "ingress" not in deny and "egress" not in deny
    allowed = []
    for policy in policies.values():
        spec = policy["spec"]
        assert spec["policyTypes"] == ["Egress"], "no policy opens ingress"
        assert "ingress" not in spec
        allowed += spec["egress"]
    assert len(allowed) == 2
    database, registry = allowed
    assert database["to"] == [{"podSelector": {"matchLabels": {"nexus-test/role": "postgres"}}}]
    assert database["ports"] == [{"protocol": "TCP", "port": 5432}]
    assert registry["to"] == [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                               "podSelector": {"matchLabels": {"app.kubernetes.io/component": "registry"}}}]
    assert registry["ports"] == [{"protocol": "TCP", "port": 5000}]
    text = json.dumps(allowed)
    for forbidden in ("ipBlock", '"ui2"', "kube-dns", '"port": 53', "0.0.0.0"):
        assert forbidden not in text, forbidden


def test_no_secret_and_no_rbac_object_exists_and_the_service_account_mounts_no_token():
    kinds = {d["kind"] for _, d in all_docs()}
    assert not kinds & {"Secret", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "Service",
                        "PersistentVolumeClaim", "ConfigMap"}
    account = one("ServiceAccount")
    assert account["automountServiceAccountToken"] is False


def pod_checks(job):
    spec = job["spec"]["template"]["spec"]
    assert job["metadata"]["namespace"] == "ui2-test"
    assert job["spec"]["backoffLimit"] == 0 and job["spec"]["activeDeadlineSeconds"] <= 3600
    assert job["spec"]["ttlSecondsAfterFinished"] > 0
    assert spec["serviceAccountName"] == one("ServiceAccount")["metadata"]["name"]
    assert spec["automountServiceAccountToken"] is False and spec["enableServiceLinks"] is False
    assert spec["securityContext"]["runAsNonRoot"] is True
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        assert not spec.get(key)
    text = json.dumps(spec)
    for forbidden in ("secret", "Secret", "hostPath", "serviceAccountToken", "configMap"):
        assert forbidden not in text, forbidden
    limits = {item["type"]: item for item in one("LimitRange")["spec"]["limits"]}
    containers = spec.get("initContainers", []) + spec["containers"]
    long_running = [c for c in containers if c in spec["containers"] or c.get("restartPolicy") == "Always"]
    for c in containers:
        assert c["securityContext"]["allowPrivilegeEscalation"] is False
        assert c["securityContext"]["readOnlyRootFilesystem"] is True
        assert c["securityContext"]["capabilities"]["drop"] == ["ALL"]
        assert "envFrom" not in c
        for resource in ("cpu", "memory", "ephemeral-storage"):
            assert quantity(c["resources"]["requests"][resource]) <= quantity(c["resources"]["limits"][resource])
            assert quantity(c["resources"]["limits"][resource]) <= quantity(limits["Container"]["max"][resource])
    short = [c for c in containers if c not in long_running]
    for resource in ("cpu", "memory", "ephemeral-storage"):
        # Worst case: the admission adds the largest one-shot init container on top of everything long running.
        total = sum(quantity(c["resources"]["limits"][resource]) for c in long_running)
        total += max([quantity(c["resources"]["limits"][resource]) for c in short], default=0)
        assert total <= quantity(limits["Pod"]["max"][resource]), resource
    return spec


def test_job_template_runs_as_an_unprivileged_secretless_low_priority_pod():
    spec = pod_checks(template())
    postgres, = [c for c in spec["initContainers"] if c["name"] == "postgres"]
    assert postgres["args"] == ["-c", "listen_addresses=127.0.0.1"]
    assert postgres["image"].startswith("postgres:16@sha256:")
    assert quantity(postgres["resources"]["limits"]["cpu"]) == 4000  # measured 2026-11-25: 0.5 core doubled the integration phase


def test_database_starts_with_the_brokers_login_role_like_the_in_cluster_hook_leaves_it():
    # V261 grants ui2_job_owner_valid to ui2_script_runner only if the role exists when the migration runs; the live
    # server has it from the in-cluster hook, the integration fixture does not create it. On a fresh sidecar
    # ScriptRunnerDatabaseRoleIntegrationTest therefore failed until the sidecar's first start creates it NOLOGIN.
    spec = template()["spec"]["template"]["spec"]
    password, postgres = spec["initContainers"]
    script = "\n".join(password["command"])
    assert "CREATE ROLE ui2_script_runner NOLOGIN;" in script and "/run/test-db-init/" in script
    assert "LOGIN PASSWORD" not in script and "SUPERUSER" not in script
    mounts = {m["name"]: m for m in postgres["volumeMounts"]}
    assert mounts["pg-init"]["mountPath"] == "/docker-entrypoint-initdb.d" and mounts["pg-init"]["readOnly"] is True
    assert {m["mountPath"] for m in password["volumeMounts"] if m["name"] == "pg-init"} == {"/run/test-db-init"}
    assert "ui2_script_runner" in (ROOT / "deploy" / "ui2" / "10-configmap.yaml").read_text(encoding="utf-8")


@pytest.mark.parametrize("integration", [True, False])
def test_rendered_job_keeps_every_rule_and_drops_the_database_when_unused(integration):
    job = remote.render_job(template(), RUN_NAME, IMAGE, scope(integration=integration), 1800)
    spec = pod_checks(job)
    assert job["metadata"]["name"] == RUN_NAME and job["spec"]["activeDeadlineSeconds"] == 1800
    assert job["spec"]["template"]["metadata"]["labels"]["nexus-test-run"] == RUN_NAME
    runner, = spec["containers"]
    assert runner["image"] == IMAGE
    env = {e["name"]: e.get("value") for e in runner["env"]}
    assert env["TEST_JAVA"] == "scoped" and env["TEST_GRADLE_TASKS"] == ":worker:test :architecture-tests:test"
    # Forks and vitest workers follow the runner's own CPU limit (docs/design/TEST_SPEED_2026_12_02.md).
    cpu, = [e for e in runner["env"] if e["name"] == "TEST_CPU_LIMIT"]
    assert cpu["valueFrom"] == {"resourceFieldRef": {"containerName": "runner", "resource": "limits.cpu", "divisor": "1"}}
    assert env["TEST_INTEGRATION"] == ("1" if integration else "0")
    if integration:
        assert [c["name"] for c in spec["initContainers"]] == ["db-password", "postgres"]
        assert env["UI2_TEST_JDBC_URL"].startswith("jdbc:postgresql://127.0.0.1:5432/")
    else:
        assert spec["initContainers"] == [] and "UI2_TEST_JDBC_URL" not in env
        assert not any(v["name"] in ("test-db", "pg-init") for v in spec["volumes"])


@pytest.mark.parametrize("bad", [
    dict(name="ui2-test-run-xyz"), dict(image="docker.io/library/evil:latest"), dict(deadline=30), dict(deadline=99999),
    dict(scope=scope(tasks=[":worker:test; rm -rf /"])), dict(scope=scope(tasks=[":integration-tests:test"])),
    dict(scope=scope(java="none", tasks=[], integration=False)), dict(scope=scope(java="full")),
])
def test_render_refuses_anything_outside_the_closed_form(bad):
    args = dict(name=RUN_NAME, image=IMAGE, scope=scope(), deadline=1800)
    args.update(bad)
    with pytest.raises(ValueError):
        remote.render_job(template(), args["name"], args["image"], args["scope"], args["deadline"])


def test_runner_image_builds_from_the_pinned_jdk_base_with_node_22_and_a_non_root_user():
    text = (ROOT / "ui2" / "Containerfile.test-runner").read_text()
    assert "FROM registry.access.redhat.com/ubi9/openjdk-21@sha256:" in text
    assert "nodejs:22" in text and "GRADLE_RO_DEP_CACHE" in text and "seed.sha256" in text
    assert text.rstrip().splitlines()[-2:] == ["USER 999", "HEALTHCHECK NONE"]
    args = image_build.builder_args(["--context=dir:///workspace", "--destination=x", "--cache=false"], "c" * 40)
    assert "--dockerfile=/workspace/ui2/Containerfile.test-runner" in args
    assert "--destination=" + image_build.REPOSITORY + ":" + "c" * 12 in args
    assert "--destination=x" not in args and "--cache=false" not in args
    assert remote.IMAGE.fullmatch(image_build.REPOSITORY + "@sha256:" + "b" * 64)


def test_image_record_accepts_only_a_digest_reference(tmp_path):
    target = tmp_path / "nexus" / "test-runner-image"
    image_build.record(IMAGE, target)
    assert target.read_text() == IMAGE + "\n"
    with pytest.raises(ValueError):
        image_build.record("registry.kube-system.svc.cluster.local/nexus-ui2-test-runner:latest", target)


# ------------------------------------------------------------------------------------------------ summary rules

def phase(**over):
    p = dict(name="java", status="PASS", reason="none", exit_code=0, duration_s=12, tests=40, failures=0, errors=0,
             skipped=1, failed=[])
    p.update(over)
    return p


def test_summary_validation_accepts_consistent_phases():
    remote.validate_summary({"status": "PASS", "reason": "none", "phases": [phase()]})
    remote.validate_summary({"status": "FAIL", "reason": "none", "phases": [
        phase(), phase(name="integration", status="FAIL", exit_code=1, failures=1, failed=["SchemaTest.columns"])]})
    remote.validate_summary({"status": "IMAGE_STALE", "reason": "dependency_files_changed", "phases": []})


@pytest.mark.parametrize("summary", [
    {"status": "PASS", "reason": "none", "phases": []},
    {"status": "PASS", "reason": "none", "phases": [phase(status="FAIL", exit_code=1)]},
    {"status": "PASS", "reason": "none", "phases": [phase(failures=1)]},
    {"status": "PASS", "reason": "none", "phases": [phase(tests=0)]},
    {"status": "PASS", "reason": "none", "phases": [phase(), phase()]},
    {"status": "FAIL", "reason": "none", "phases": [phase(status="FAIL", failed=['x"; echo'])]},
    {"status": "FAIL", "reason": "none", "phases": [phase(status="FAIL", failed=["a"] * 41)]},
    {"status": "PASS", "reason": "none", "phases": [phase(tests=-1)]},
    {"status": "PASS", "reason": "none", "phases": [phase(tests=True)]},
    {"status": "PASS", "reason": "none", "phases": [phase(message="raw")]},
    {"status": "PASS", "reason": "none", "phases": [phase()], "raw": "x"},
    {"status": "IMAGE_STALE", "reason": "x", "phases": [phase()]},
])
def test_summary_validation_refuses_contradictions_and_raw_text(summary):
    with pytest.raises(ValueError):
        remote.validate_summary(summary)


def test_summary_validation_accepts_flaky_names_only_on_a_passing_java_phase():
    ok = phase(flaky=["FooTest.breaks (AssertionFailedError)"])
    assert remote.validate_summary({"status": "PASS", "reason": "none", "phases": [ok]})["phases"][0]["flaky"]
    for bad in (phase(flaky=[]), phase(flaky=["x\"; echo"]), phase(flaky="FooTest.a"), phase(name="vitest", flaky=["a.b"]),
                phase(status="FAIL", exit_code=1, flaky=["a.b"])):
        with pytest.raises(ValueError):
            remote.validate_summary({"status": bad["status"], "reason": "none", "phases": [bad]})


def test_merged_shards_keep_the_flaky_names_of_a_passing_java_phase_and_drop_them_when_it_fails():
    from test_shards import merge_phases
    a, b = phase(flaky=["AlphaTest.one (Timeout)"]), phase(flaky=["BetaTest.two (Timeout)"], tests=3)
    assert merge_phases([a, b])["flaky"] == ["AlphaTest.one (Timeout)", "BetaTest.two (Timeout)"]
    assert "flaky" not in merge_phases([phase(), phase()])
    assert "flaky" not in merge_phases([a, phase(status="FAIL", exit_code=1, failed=["X.y"], failures=1)])


def test_summary_line_must_be_unique():
    line = "TESTRUN_SUMMARY " + json.dumps({"status": "PASS", "reason": "none", "phases": [phase()]})
    assert remote.summary_from_logs("noise\n" + line + "\n")["status"] == "PASS"
    for text in ("", line + "\n" + line, "TESTRUN_SUMMARY {not json}"):
        with pytest.raises(ValueError):
            remote.summary_from_logs(text)


# ------------------------------------------------------------------------------------------------ scope

def test_scope_follows_pretest_scope_and_falls_back_to_full():
    scoped = lambda repo, base: {"scope": "scoped", "gradle_tasks": [":worker:test"], "frontend": True, "why": "x"}
    full = lambda repo, base: {"scope": "full", "gradle_tasks": [], "frontend": True, "why": "y"}
    s, _ = driver.build_scope(ROOT, "origin/main", "scoped", True, False, scope_of=scoped)
    assert s == {"java": "scoped", "tasks": [":worker:test"], "integration": True, "vitest": True}
    s, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False, scope_of=full)
    assert s == {"java": "full", "tasks": [], "integration": False, "vitest": False}
    with pytest.raises(ValueError):
        driver.build_scope(ROOT, "origin/main", "none", False, False)


def test_explicit_tasks_name_the_module_tests_and_skip_pretest_scope():
    boom = lambda repo, base: pytest.fail("pretest_scope.py must not be asked for explicit tasks")
    s, why = driver.build_scope(ROOT, "origin/main", "scoped", False, False, scope_of=boom,
                                tasks=[":service:test", ":worker:test"])
    assert s == {"java": "scoped", "tasks": [":service:test", ":worker:test"], "integration": False, "vitest": False}
    assert why == "explicit tasks"
    for java, tasks in (("full", [":service:test"]), ("none", [":service:test"]), ("scoped", [":integration-tests:test"]),
                        ("scoped", ["test"]), ("scoped", [":service:test", ":service:test"])):
        with pytest.raises(ValueError):
            driver.build_scope(ROOT, "origin/main", java, False, False, tasks=tasks)


def test_the_architecture_task_is_read_under_both_names(monkeypatch, capsys):
    seen = {}
    monkeypatch.setattr(driver, "host_name", lambda: "host")
    monkeypatch.setattr(driver.signal, "signal", lambda *a: None)
    monkeypatch.setattr(driver, "run", lambda repo, commit, scope_, *a, **k: seen.update(scope_) or 0)
    alias, real = ":architecture-tests:architectureTest", ":architecture-tests:test"
    assert driver.main(["--repo", str(ROOT), "--tasks", alias + "," + real, "--test-classes",
                        alias + "=com.securityexpert.nexus.ui2.FooTest"]) == 0
    assert seen["tasks"] == [real] and list(seen["test_filters"]) == [real]
    said = [line for line in capsys.readouterr().err.splitlines() if "is read as" in line]
    assert said == ["[hosta-test] %s is read as %s" % (alias, real)]


@pytest.mark.parametrize("flag,name,allowed", [("--tasks", ":service:unitTest", ":service:test"),
                                               ("--tasks", ":integration-tests:test", "--integration"),
                                               ("--compile", ":service:compile", ":service:testClasses")])
def test_an_unknown_task_name_is_named_with_the_allowed_names(capsys, flag, name, allowed):
    argv = ["--repo", str(ROOT), flag, name]
    if flag == "--compile":
        argv += ["--tasks", ":service:test"]
    assert driver.main(argv) == 2
    out = capsys.readouterr()
    answer = json.loads(out.out)
    assert (answer["status"], answer["reason"]) == ("ERROR", "empty_scope")
    assert "not understood: %s." % name in answer["detail"] and allowed in answer["detail"]
    assert answer["detail"] in out.err


# ------------------------------------------------------------------------------------------------ end to end

SSH_STUB = '''#!/usr/bin/env bash
while [ "$#" -gt 2 ]; do shift; done
exec bash -c "$2"
'''

KUBECTL_STUB = r'''#!/usr/bin/env python3
import io, json, os, sys, tarfile, time
state = os.environ["FAKE_KUBE_DIR"]
mode = os.environ.get("FAKE_KUBE_MODE", "ok")
args = sys.argv[1:]
log = lambda line: open(os.path.join(state, "log"), "a").write(line + "\n")
log(" ".join(a for a in args if not a.startswith("{")))
if args[:2] == ["get", "namespace"]:
    sys.exit(0 if mode != "no-namespace" else 1)
assert args[:2] == ["-n", "ui2-test"], args
args = args[2:]
ready = os.path.join(state, "workspace", "ready")
if args[:3] == ["create", "-f", "-"]:
    attempts = os.path.join(state, "create-attempts")
    open(attempts, "a").write("x")
    if mode == "quota" and len(open(attempts).read()) <= 2:
        sys.stderr.write('Error from server (Forbidden): jobs.batch "x" is forbidden: exceeded quota: ui2-test\n')
        sys.exit(1)
    if mode == "refused":
        sys.stderr.write("Error from server (Invalid): something else\n")
        sys.exit(1)
    text = sys.stdin.read()
    open(os.path.join(state, "job.json"), "w").write(text)
    open(os.path.join(state, "job-" + json.loads(text)["metadata"]["name"] + ".json"), "w").write(text)
    open(os.path.join(state, "created"), "w").write("")
elif args[:2] == ["get", "pods"]:
    if mode == "never":
        print(json.dumps({"items": []})); sys.exit()
    status = {"containerStatuses": [{"name": "runner", "state": {"running": {}}}]}
    if mode == "pull":
        status = {"containerStatuses": [{"name": "runner", "state": {"waiting": {"reason": "ImagePullBackOff"}}}]}
    if mode == "crash":
        status = {"initContainerStatuses": [{"name": "postgres", "state": {"waiting": {"reason": "CrashLoopBackOff"}}}],
                  "containerStatuses": [{"name": "runner", "state": {"waiting": {"reason": "PodInitializing"}}}]}
    print(json.dumps({"items": [{"metadata": {"name": "pod-1"}, "status": status}]}))
elif args[:1] == ["exec"]:
    command = args[args.index("--") + 1:]
    if command[0] == "tar":
        target = os.path.join(state, "workspace")
        os.makedirs(target, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(sys.stdin.buffer.read()), mode="r|") as archive:
            archive.extractall(target, filter="data")
    elif command[0] == "touch":
        open(ready, "w").write("")
elif args[:2] == ["get", "priorityclass"]:
    print("priorityclass/" + args[2])
elif args[:2] == ["get", "job"]:
    conditions = []
    if os.path.exists(ready) and mode != "hang":
        summary = json.loads(os.environ["FAKE_SUMMARY"][len("TESTRUN_SUMMARY "):])
        conditions = [{"type": "Complete" if summary["status"] == "PASS" else "Failed", "status": "True"}]
    print(json.dumps({"status": {"conditions": conditions}}))
elif args[:1] == ["logs"]:
    print("gradle noise that must never leave the pod")
    print(os.environ["FAKE_SUMMARY"])
    if mode == "double":
        print(os.environ["FAKE_SUMMARY"])
elif args[:2] == ["delete", "job"]:
    open(os.path.join(state, "deleted"), "a").write(args[2] + "\n")
else:
    sys.exit(3)
'''


def git_repo(tmp):
    repo = tmp / "lane"
    (repo / "ui2" / "worker").mkdir(parents=True)
    (repo / "ui2" / "worker" / "A.java").write_text("class A {}\n")
    (repo / "deploy" / "ui2").mkdir(parents=True)
    (repo / "deploy" / "ui2" / "10-configmap.yaml").write_text("kind: ConfigMap\n")
    (repo / "docs" / "operations" / "sql").mkdir(parents=True)
    (repo / "docs" / "operations" / "sql" / "x.sql").write_text("select 1;\n")
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull)
    for command in (["init", "-q"], ["add", "."],
                    ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "c"]):
        subprocess.run(["git", "-C", str(repo), *command], check=True, env=env, capture_output=True)
    commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return repo, commit


@pytest.fixture
def host(tmp_path):
    home, bindir, state, tmp = tmp_path / "home", tmp_path / "bin", tmp_path / "kube", tmp_path / "hosttmp"
    for d in (home / ".config" / "nexus", bindir, state, tmp):
        d.mkdir(parents=True)
    (home / ".config" / "nexus" / "test-runner-image").write_text(IMAGE + "\n")
    for name, text in (("ssh", SSH_STUB), ("kubectl", KUBECTL_STUB)):
        (bindir / name).write_text(text)
        (bindir / name).chmod(0o755)
    good = "TESTRUN_SUMMARY " + json.dumps({"status": "PASS", "reason": "none", "phases": [phase()]})
    env = dict(os.environ, HOME=str(home), PATH=str(bindir) + os.pathsep + os.environ["PATH"], NEXUS_HOST="synthetic-host",
               FAKE_KUBE_DIR=str(state), FAKE_SUMMARY=good, NEXUS_TEST_RUN_POLL_S="0.2", TMPDIR=str(tmp),
               GIT_CONFIG_GLOBAL=os.devnull)
    repo, commit = git_repo(tmp_path)
    return dict(env=env, state=state, home=home, repo=repo, commit=commit, tmp=tmp)


def run_driver(h, *extra, timeout=120, **env):
    command = [sys.executable, str(ROOT / "tools" / "delivery" / "hosta_test_run.py"), "--repo", str(h["repo"]),
               "--java", "full", "--integration", *extra]
    result = subprocess.run(command, env=dict(h["env"], **env), capture_output=True, text=True, timeout=timeout)
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 1, result.stdout
    return result.returncode, json.loads(lines[0])


def refs(h):
    return subprocess.run(["git", "-C", str(h["repo"]), "for-each-ref", "refs/test-run"], capture_output=True,
                          text=True).stdout


def test_pass_round_trip_ships_the_tree_runs_one_job_and_cleans_everything(host):
    code, result = run_driver(host)
    assert code == 0 and result["status"] == "PASS", result
    assert result["commit"] == host["commit"] and result["summary"]["phases"][0]["tests"] == 40
    assert result["scope"] == {"java": "full", "tasks": [], "integration": True, "vitest": False}
    job = json.loads((host["state"] / "job.json").read_text())
    assert job["metadata"]["name"] == result["run"]
    assert job["spec"]["template"]["spec"]["containers"][0]["image"] == IMAGE
    workspace = host["state"] / "workspace"
    assert (workspace / "ui2" / "worker" / "A.java").is_file()
    assert (workspace / "docs" / "operations" / "sql" / "x.sql").is_file()
    # DatabaseRoleGrantMatrixIntegrationTest reads the in-cluster hook SQL from here (2026-11-25: it failed without it)
    assert (workspace / "deploy" / "ui2" / "10-configmap.yaml").is_file()
    assert (workspace / ".runner" / "test_runner_pod.sh").read_text() == \
        (ROOT / "tools" / "delivery" / "test_runner_pod.sh").read_text()
    assert (host["state"] / "deleted").read_text().split() == [result["run"]]
    assert refs(host) == "" and list(host["tmp"].iterdir()) == []
    assert "noise" not in json.dumps(result)


def test_fail_reports_counts_and_failed_names_and_exits_1(host):
    failing = {"status": "FAIL", "reason": "none", "phases": [
        phase(), phase(name="integration", status="FAIL", exit_code=1, failures=2, tests=300, skipped=0,
                       failed=["AuditScreenTest.refuses", "SchemaTest.columns"])]}
    code, result = run_driver(host, FAKE_SUMMARY="TESTRUN_SUMMARY " + json.dumps(failing))
    assert code == 1 and result["status"] == "FAIL"
    assert result["summary"]["phases"][1]["failed"] == ["AuditScreenTest.refuses", "SchemaTest.columns"]


def test_stale_image_and_missing_setup_exit_3_so_the_caller_runs_on_the_mac(host):
    stale = {"status": "IMAGE_STALE", "reason": "dependency_files_changed", "phases": []}
    code, result = run_driver(host, FAKE_SUMMARY="TESTRUN_SUMMARY " + json.dumps(stale))
    assert code == 3 and result["status"] == "IMAGE_STALE"
    (host["home"] / ".config" / "nexus" / "test-runner-image").unlink()
    (host["state"] / "created").unlink()
    code, result = run_driver(host)
    assert code == 3 and result == dict(result, status="NOT_CONFIGURED", reason="no_test_runner_image")
    assert not (host["state"] / "created").exists()


def test_no_namespace_is_not_configured(host):
    code, result = run_driver(host, FAKE_KUBE_MODE="no-namespace")
    assert code == 3 and result["reason"] == "no_test_namespace"


@pytest.mark.parametrize("mode,reason", [("pull", "image_pull"), ("crash", "database"), ("double", "no_summary")])
def test_runner_errors_exit_2_and_still_delete_the_job(host, mode, reason):
    code, result = run_driver(host, FAKE_KUBE_MODE=mode)
    assert code == 2 and result["status"] == "ERROR" and result["reason"] == reason
    assert (host["state"] / "deleted").read_text().split() == [result["run"]]
    assert refs(host) == ""


def test_session_deadline_is_bounded_and_deletes_the_job(host, monkeypatch):
    monkeypatch.setattr(driver, "HOST_MARGIN_S", -120)  # the host side would wait longer than the session
    for key, value in dict(host["env"], FAKE_KUBE_MODE="hang").items():
        monkeypatch.setenv(key, value)
    out = io.StringIO()
    s = {"java": "full", "tasks": [], "integration": False, "vitest": False}
    started = time.monotonic()
    code = driver.run(host["repo"], host["commit"], s, 4, "synthetic-host", out=out)
    result = json.loads(out.getvalue())
    assert code == 2 and result["status"] == "TIMEOUT" and time.monotonic() - started < 60
    assert result["run"] in (host["state"] / "deleted").read_text().split()
    assert refs(host) == ""
    assert signal.getsignal(signal.SIGINT) is not signal.SIG_IGN, "the caller's handlers come back"


def test_sigterm_stops_the_session_deletes_the_job_and_the_ref(host):
    command = [sys.executable, str(ROOT / "tools" / "delivery" / "hosta_test_run.py"), "--repo", str(host["repo"]),
               "--java", "full"]
    process = subprocess.Popen(command, env=dict(host["env"], FAKE_KUBE_MODE="hang"), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 60
    while not (host["state"] / "workspace" / "ready").exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    process.send_signal(signal.SIGTERM)
    out, _ = process.communicate(timeout=90)
    assert process.returncode == 128 + signal.SIGTERM
    assert json.loads(out.strip().splitlines()[-1]) == {"status": "ERROR", "reason": "interrupted"}
    assert (host["state"] / "deleted").exists()
    assert refs(host) == ""


def test_a_job_the_quota_refuses_waits_for_room_and_another_refusal_is_an_error(host):
    code, result = run_driver(host, FAKE_KUBE_MODE="quota")
    assert code == 0 and result["status"] == "PASS", result
    assert (host["state"] / "create-attempts").read_text() == "xxx"
    (host["state"] / "create-attempts").unlink()
    code, result = run_driver(host, FAKE_KUBE_MODE="refused")
    assert code == 2 and (result["status"], result["reason"]) == ("ERROR", "host_side")
    assert refs(host) == ""


def sharded_repo(tmp):
    """A candidate with three Gradle modules, so a full run has something to split."""
    repo, _ = git_repo(tmp)
    for module in ("service", "worker-operations", "cli"):
        (repo / "ui2" / module).mkdir(parents=True, exist_ok=True)
        (repo / "ui2" / module / "build.gradle.kts").write_text("// " + module + "\n")
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull)
    for command in (["add", "."], ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "m"]):
        subprocess.run(["git", "-C", str(repo), *command], check=True, env=env, capture_output=True)
    return repo, subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
                                text=True).stdout.strip()


@pytest.mark.parametrize("origin,java_pods,priority", [(None, 1, "ui2-test"), ("harness", 1, "ui2-test"),
                                                        ("pretest", 3, "ui2-test-ship")])
def test_a_sharded_run_creates_one_job_per_shard_merges_their_summaries_and_cleans_everything(
        host, tmp_path, origin, java_pods, priority):
    repo, commit = sharded_repo(tmp_path / "sharded")
    durations = tmp_path / "durations.json"
    durations.write_text(json.dumps({"tasks": {":service:test": 300, ":worker-operations:test": 200, ":cli:test": 50,
                                               ":integration-tests:test": 250}}))
    command = [sys.executable, str(ROOT / "tools" / "delivery" / "hosta_test_run.py"), "--repo", str(repo),
               "--java", "full", "--integration", "--vitest"] + (["--origin", origin] if origin else [])
    env = dict(host["env"], NEXUS_TEST_SHARDS="3", NEXUS_TEST_VITEST_POD="1", NEXUS_TEST_SHARD_DURATIONS=str(durations))
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=180)
    lines = done.stdout.strip().splitlines()
    assert len(lines) == 1, done.stdout
    result = json.loads(lines[0])
    assert done.returncode == 0 and result["status"] == "PASS", result
    # pods: 6 in the quota: a pretest gets three java pods and the vitest pod whatever NEXUS_TEST_SHARDS asks
    # for; a lane or harness run is planned for two pods, so one java pod and the vitest pod
    assert result["shard_plan"]["java_pods"] == java_pods and result["shard_plan"]["vitest_pod"] is True
    assert result["origin"] == (origin or "lane")
    assert len(result["shards"]) == java_pods + 1
    assert result["shards"][-1]["scope"] == {"java": "none", "tasks": [], "integration": False, "vitest": True}
    java_scopes = [s["scope"] for s in result["shards"][:-1]]
    assert sum(1 for s in java_scopes if s["integration"]) == 1
    assert sorted(t for s in java_scopes for t in s["tasks"]) == [":cli:test", ":service:test", ":worker-operations:test"]
    assert result["scope"] == {"java": "full", "tasks": [], "integration": True, "vitest": True}
    jobs = sorted(host["state"].glob("job-ui2-test-run-*.json"))
    assert len(jobs) == java_pods + 1
    rendered = [json.loads(p.read_text()) for p in jobs]
    for job in rendered:
        assert job["metadata"]["labels"]["nexus-test/origin"] == (origin or "lane")
        assert job["spec"]["template"]["metadata"]["labels"]["nexus-test/origin"] == (origin or "lane")
        assert job["spec"]["template"]["spec"]["priorityClassName"] == priority
    with_db = [j for j in rendered if j["spec"]["template"]["spec"]["initContainers"]]
    assert len(with_db) == 1, "only the integration shard carries the database"
    deleted = (host["state"] / "deleted").read_text().split()
    assert sorted(deleted) == sorted(s["run"] for s in result["shards"])
    assert result["run"] == result["shards"][0]["run"]
    # every shard answered the fake one-phase java summary: 40 tests each, in one merged java phase
    assert [(p["name"], p["tests"]) for p in result["summary"]["phases"]] == [("java", 40 * (java_pods + 1))]
    assert subprocess.run(["git", "-C", str(repo), "for-each-ref", "refs/test-run"], capture_output=True,
                          text=True).stdout == ""


def test_one_job_settings_give_the_former_single_job_run(host, tmp_path):
    repo, _ = sharded_repo(tmp_path / "single")
    command = [sys.executable, str(ROOT / "tools" / "delivery" / "hosta_test_run.py"), "--repo", str(repo),
               "--java", "full", "--integration", "--vitest"]
    env = dict(host["env"], NEXUS_TEST_SHARDS="1", NEXUS_TEST_VITEST_POD="0")
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=180)
    result = json.loads(done.stdout.strip().splitlines()[-1])
    assert done.returncode == 0 and "shards" not in result
    assert len(list(host["state"].glob("job-ui2-test-run-*.json"))) == 1


def test_a_result_for_another_run_is_refused():
    line = "RESULT " + json.dumps({"status": "PASS", "reason": "none", "run": "ui2-test-run-ffffffffffff",
                                   "commit": "a" * 40, "tree": "b" * 40,
                                   "summary": {"status": "PASS", "reason": "none", "phases": [phase()]}})
    assert driver.parse_result([line], RUN_NAME, "a" * 40, "b" * 40)["reason"] == "invalid_host_result"
    assert driver.parse_result([line.replace("ffffffffffff", "0123456789ab")], RUN_NAME, "a" * 40, "b" * 40)["status"] == "PASS"
    assert driver.parse_result([], RUN_NAME, "a" * 40, "b" * 40)["reason"] == "no_host_result"


def test_remote_command_and_payload_fit_one_argument():
    s = {"java": "full", "tasks": [], "integration": True, "vitest": True}
    command = driver.remote_command(RUN_NAME, "a" * 40, "b" * 40, 2640, driver.payload(s))
    assert len(command) < 120_000  # Linux MAX_ARG_STRLEN is 128 KiB per argument
    data = json.loads(zlib.decompress(base64.b64decode(driver.payload(s))))
    assert set(data["files"]) == set(remote.RUNNER_FILES) and data["scope"] == s


def test_named_integration_classes_narrow_the_scope_the_job_env_and_the_shard():
    classes = ["com.securityexpert.nexus.ui2.service.policy.PolicyInsightCountsPostgresTest"]
    narrowed, _ = driver.build_scope(ROOT, "origin/main", "none", False, False, integration_tests=classes)
    assert narrowed["integration"] is True and narrowed["integration_tests"] == classes
    job = remote.render_job(template(), RUN_NAME, IMAGE, narrowed, 900)
    env = {e["name"]: e.get("value") for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["TEST_INTEGRATION_TESTS"] == classes[0]
    for bad in ({"integration_tests": []}, {"integration_tests": ["x; rm -rf /"]},
                {"integration_tests": classes, "integration": False, "vitest": True}):
        with pytest.raises(ValueError):
            remote.validate_scope(dict(narrowed, **bad))
    both = dict(narrowed, java="scoped", tasks=[":service:test"])
    plan = test_shards.plan(both, ["service"], {":service:test": 200, ":integration-tests:test": 300}, 60, 3,
                            test_shards.load_quota(), test_shards.load_pod_max(), test_shards.load_template())
    shard, = [s for s in plan["shards"] if s["integration"]]
    assert shard["integration_tests"] == classes and all("integration_tests" not in s for s in plan["shards"] if s is not shard)


# ------------------------------------------------------------------------------------------------ waiting and second tries

def waiting_limit():
    limit = driver.RunLimit(RUN_NAME, 2700, 0.0)
    assert limit.host_line("WAIT 3 0", 10.0)
    return limit


def test_the_time_limit_starts_with_the_job_however_long_the_wait_was():
    limit = waiting_limit()
    assert limit.left(4000.0) > 0, "a wait longer than the limit does not end the run"
    assert limit.host_line(remote.STARTED, 4000.0) and limit.left(4000.0) == 2700
    assert limit.host_line("WAIT 1 100", 5000.0)  # a second Job of the same run waits: the limit stands still
    assert limit.host_line(remote.STARTED, 5600.0)
    assert limit.left(5600.0) == 4000 + 2700 + 600 - 5600 and limit.reason() == "session_deadline"
    silent = driver.RunLimit(RUN_NAME, 2700, 0.0)  # nothing heard: bounded as before
    assert silent.left(2700.0) == 0 and silent.reason() == "session_deadline"
    assert not silent.host_line(".", 1.0) and not silent.host_line("WAIT x", 1.0) and not silent.host_line("RESULT {}", 1.0)


def test_the_wait_has_the_bound_of_the_host_side_and_each_shard_counts_its_own():
    limit = waiting_limit()
    end = 10.0 + remote.QUEUE_WAIT_MAX_S + driver.HOST_MARGIN_S
    assert limit.left(end - 1) == 1 and limit.left(end) == 0 and limit.reason() == "queue_timeout"
    running = driver.RunLimit("ui2-test-run-ffffffffffff", 2700, 0.0)
    running.host_line(remote.STARTED, 10.0)
    assert running.left(2710.0) == 0 and running.reason() == "session_deadline" and limit.left(2710.0) > 0


def test_a_waiting_run_says_its_place_at_once_and_at_least_every_minute():
    limit = driver.RunLimit(RUN_NAME, 2700, 0.0)
    assert limit.notice(5.0) is None
    limit.host_line("WAIT 3 0", 10.0)
    assert limit.notice(10.0) == "[hosta-test] %s waiting for a test pod: place 3 in line, 0 min waited" % RUN_NAME
    printed = []
    for now in range(11, 400):
        if now % 5 == 0:
            limit.host_line("WAIT 2 %d" % (now - 10), float(now))
        if limit.notice(float(now)):
            printed.append(now)
    assert printed and max(b - a for a, b in zip([10] + printed, printed)) <= 60
    assert limit.notice(1000.0).endswith("place 2 in line, 16 min waited")
    limit.host_line("WAIT 0 1200", 2000.0)
    assert limit.notice(2000.0).endswith("no free pod in the quota, 20 min waited")
    limit.host_line(remote.STARTED, 2001.0)
    assert limit.notice(3000.0) is None


def test_the_waiting_line_is_printed_on_stderr_and_stdout_keeps_its_one_line(host):
    command = [sys.executable, str(ROOT / "tools" / "delivery" / "hosta_test_run.py"), "--repo", str(host["repo"]),
               "--java", "full"]
    done = subprocess.run(command, env=dict(host["env"], FAKE_KUBE_MODE="quota"), capture_output=True, text=True,
                          timeout=120)
    result = json.loads(done.stdout)
    assert done.returncode == 0 and result["taken_over_s"] == 0 and len(done.stdout.strip().splitlines()) == 1
    assert "waiting for a test pod: place 1 in line, 0 min waited" in done.stderr
    assert "sending the candidate to HOST-A" in done.stderr


def shard_answer(scope_, status="PASS", tests=40, **extra):
    summary = {"status": status, "reason": "none", "phases": [phase(tests=tests)] if status == "PASS" else
               [phase(status=status, exit_code=1, failures=1, failed=["ATest.a"])]}
    return dict({"status": status, "reason": "none", "summary": summary, "run": RUN_NAME, "queued_s": 70, "host_s": 90}, **extra)


SHARDS = [{"java": "scoped", "tasks": [":%s:test" % name], "integration": False, "vitest": False} for name in ("a", "b")]


def try_shards(passed_file, answers, tree="b" * 40, now=lambda: 5000.0):
    ran = []

    def runner(repo, commit, tree_, scope_, timeout_s, host, cancel=None, clock=None):
        name = scope_["tasks"][0]
        ran.append(name)
        return answers[name]
    merged, reports = driver.run_shards(Path("."), "a" * 40, tree, SHARDS, 300, "h", runner=runner,
                                        passed=driver.PassedShards(passed_file, tree, now=now))
    return merged, reports, sorted(ran)


def test_a_passed_shard_is_not_run_again_on_the_second_try(tmp_path):
    passed = tmp_path / "passed.json"
    died = {"status": "ERROR", "reason": "preempted", "run": "ui2-test-run-ffffffffffff"}
    first = shard_answer(SHARDS[0], run="ui2-test-run-aaaaaaaaaaaa")
    # :a passes before :b dies
    driver.PassedShards(passed, "b" * 40, now=lambda: 5000.0).add(SHARDS[0], first)
    merged, reports, ran = try_shards(passed, {":a:test": died, ":b:test": shard_answer(SHARDS[1], tests=2)})
    assert ran == [":b:test"] and merged["status"] == "PASS" and merged["run"] == "ui2-test-run-aaaaaaaaaaaa"
    assert reports[0]["taken_over"] is True and reports[0]["run"] == "ui2-test-run-aaaaaaaaaaaa"
    assert merged["summary"]["phases"][0]["tests"] == 42 and merged["queued_s"] == 70


def test_the_shards_that_passed_are_written_and_a_failed_one_is_not(tmp_path):
    passed = tmp_path / "passed.json"
    _, _, ran = try_shards(passed, {":a:test": shard_answer(SHARDS[0]), ":b:test": shard_answer(SHARDS[1], "FAIL")})
    assert ran == [":a:test", ":b:test"]
    _, _, ran = try_shards(passed, {":a:test": shard_answer(SHARDS[0]), ":b:test": shard_answer(SHARDS[1])})
    assert ran == [":b:test"]


def test_another_tree_another_scope_an_old_result_or_an_unreadable_file_is_not_taken_over(tmp_path):
    passed = tmp_path / "passed.json"
    keep = driver.PassedShards(passed, "b" * 40, now=lambda: 5000.0)
    keep.add(SHARDS[0], shard_answer(SHARDS[0]))
    keep.add(SHARDS[1], shard_answer(SHARDS[1], "FAIL"))
    assert keep.find(SHARDS[0])["status"] == "PASS" and keep.find(SHARDS[1]) is None
    assert keep.find(dict(SHARDS[0], integration=True)) is None
    assert driver.PassedShards(passed, "c" * 40, now=lambda: 5000.0).find(SHARDS[0]) is None
    at_the_end = 5000.0 + driver.PASSED_MAX_AGE_S
    assert driver.PassedShards(passed, "b" * 40, now=lambda: at_the_end).find(SHARDS[0])
    assert driver.PassedShards(passed, "b" * 40, now=lambda: at_the_end + 1).find(SHARDS[0]) is None
    assert driver.PASSED_MAX_AGE_S == 7200
    record, = json.loads(passed.read_text())
    record["result"]["summary"]["phases"] = []  # not a summary the host could have answered
    passed.write_text(json.dumps([record]))
    assert keep.find(SHARDS[0]) is None
    for content in ("not json", "{}", "[1]"):
        passed.write_text(content)
        assert keep.find(SHARDS[0]) is None
    unwritable = driver.PassedShards(tmp_path / "no" / "such" / "file", "b" * 40)
    unwritable.add(SHARDS[0], shard_answer(SHARDS[0]))
    assert unwritable.find(SHARDS[0]) is None


def test_the_host_result_may_carry_the_waiting_time_taken_over():
    line = "RESULT " + json.dumps({"status": "TIMEOUT", "reason": "queue_timeout", "run": RUN_NAME, "commit": "a" * 40,
                                   "tree": "b" * 40, "queued_s": 5400, "taken_over_s": 1200})
    assert driver.parse_result([line], RUN_NAME, "a" * 40, "b" * 40)["taken_over_s"] == 1200
    bad = line.replace("1200", "-1")
    assert driver.parse_result([bad], RUN_NAME, "a" * 40, "b" * 40)["reason"] == "invalid_host_result"


# ------------------------------------------------------------------------------------------------ pod runner

JAVA = shutil.which("java")

FAKE_GRADLE = r'''#!/usr/bin/env bash
# Writes one JUnit report per selected module; FAKE_GRADLE_MODE=fail makes one test fail, compile gives no report.
# Every call appends "<phase> <cwd> <gradle user home> bundle=<yes|no>" to $FAKE_LOG; FAKE_GRADLE_MODE=meet makes each phase
# wait (bounded) for the other one's start marker, which only happens when the two phases overlap in time.
mode=${FAKE_GRADLE_MODE:-pass}
case " $* " in *" -x "*) phase=java other=integration ;; *" :integration-tests:test "*) phase=integration other=java ;;
               *) phase=java other=integration ;; esac
bundle=no; [ -f frontend/dist/index.html ] && bundle=yes
cpu=none; for a in "$@"; do case "$a" in -Pui2.test.cpuLimit=*) cpu=${a#*=} ;; esac; done
echo "$phase $PWD $GRADLE_USER_HOME bundle=$bundle cpu=$cpu" >> "$FAKE_LOG"
if [ "$mode" = meet ]; then
  touch "$FAKE_LOG.$phase"
  for _ in $(seq 1 100); do [ -f "$FAKE_LOG.$other" ] && break; sleep 0.1; done
  [ -f "$FAKE_LOG.$other" ] || exit 1
fi
if [ "$mode" = compile ]; then echo "> Execution failed for task ':worker:compileJava'"; exit 1; fi
if [ "$mode" = offline ]; then echo "No cached version of x:y:1 available for offline mode"; exit 1; fi
# One report per class, as Gradle writes them. A `--tests <class>` call is the pod's single re-run: it cleans the module's
# report directory (as Gradle does), logs "rerun <module> <class>" to $FAKE_LOG.rerun and passes only for a class listed in
# FAKE_RERUN_PASS (default none: a repeat failure). FAKE_FAIL_CLASSES names the classes failing in `fail` mode (default BetaTest).
rerun_class=""; prev=""
case " $* " in *" --continue "*) ;; *) for a in "$@"; do [ "$prev" = --tests ] && rerun_class=$a; prev=$a; done ;; esac
report() {  # module class failures
  printf '<testsuite name="%s" tests="1" failures="%s" errors="0" skipped="0"><testcase classname="%s" name="%s"%s</testsuite>\n' \
    "$2" "$3" "$2" "$([ "$3" = 0 ] && echo works\(\) || echo breaks\(\))" \
    "$([ "$3" = 0 ] && echo '/>' || echo '><failure message="10.0.0.1 secret" type="org.opentest4j.AssertionFailedError">trace</failure></testcase>')" \
    > "$1/build/test-results/test/TEST-$2.xml"
}
echo "$phase $*" >> "$FAKE_LOG.args"
if [ -n "$rerun_class" ] && [ "$phase" = java ]; then
  echo "rerun worker $rerun_class" >> "$FAKE_LOG.rerun"
  rm -f worker/build/test-results/test/*.xml
  mkdir -p worker/build/test-results/test
  case " ${FAKE_RERUN_PASS:-} " in
    *" ${rerun_class##*.} "*) report worker "$rerun_class" 0; exit 0 ;;
    *) report worker "$rerun_class" 1; echo "> Task :worker:test FAILED"; echo "Execution failed for task ':worker:test'."; exit 1 ;;
  esac
fi
for module in worker integration-tests; do
  case " $* " in *" :integration-tests:test "*) [ "$module" = integration-tests ] || continue ;;
                 *) [ "$module" = worker ] || continue ;; esac
  mkdir -p "$module/build/test-results/test"
  report "$module" com.example.AlphaTest 0
  if [ "$mode" = fail ] && [ "$module" = worker ]; then
    for cls in ${FAKE_FAIL_CLASSES:-BetaTest}; do report worker "com.example.$cls" 1; done
  fi
done
if [ "$mode" = fail ]; then echo "> Task :worker:test FAILED"; echo "Execution failed for task ':worker:test'."; exit 1; fi
exit 0
'''


FAKE_NPM = r'''#!/usr/bin/env bash
# `npm run build` in ui2/frontend: writes a dist/index.html, or fails when FAKE_NPM_MODE=fail. Anything else is a bug.
[ "$1 $2" = "run build" ] || exit 9
echo "npm $PWD" >> "$FAKE_LOG"
[ "${FAKE_NPM_MODE:-pass}" = fail ] && { echo "src/App.tsx(1,1): error TS2322 raw compiler text"; exit 1; }
mkdir -p dist && echo "<html></html>" > dist/index.html
'''


@pytest.fixture
def pod(tmp_path):
    workspace = tmp_path / "workspace"
    for module in ("worker", "integration-tests"):
        (workspace / "ui2" / module).mkdir(parents=True)
        (workspace / "ui2" / module / "build.gradle.kts").write_text("// " + module + "\n")
    (workspace / "ui2" / "frontend").mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "npm").write_text(FAKE_NPM)
    (bin_dir / "npm").chmod(0o755)
    (workspace / "ui2" / "settings.gradle.kts").write_text("include()\n")
    (workspace / ".runner").mkdir()
    shutil.copy(ROOT / "tools" / "delivery" / "TestRunSummary.java", workspace / ".runner")
    seed = tmp_path / "seed.sha256"
    seed.write_text(subprocess.run(["bash", str(ROOT / "tools" / "delivery" / "test_runner_pod.sh"), "--fingerprint",
                                    str(workspace)], capture_output=True, text=True, check=True).stdout)
    gradle = tmp_path / "gradle"
    gradle.write_text(FAKE_GRADLE)
    gradle.chmod(0o755)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    env = dict(os.environ, TEST_WORKSPACE=str(workspace), TEST_RUNNER_SEED=str(seed), TEST_SCRATCH=str(scratch),
               TEST_GRADLE_BIN=str(gradle), GRADLE_USER_HOME=str(tmp_path / "gh"), TEST_JAVA="scoped",
               TEST_GRADLE_TASKS=":worker:test", TEST_INTEGRATION="1", TEST_VITEST="0", FAKE_LOG=str(tmp_path / "calls"),
               PATH=str(bin_dir) + os.pathsep + os.environ["PATH"], TEST_NODE_MODULES=str(tmp_path / "no-node-modules"))
    return dict(workspace=workspace, env=env, seed=seed, calls=tmp_path / "calls")


def run_pod(p, **env):
    result = subprocess.run(["bash", str(ROOT / "tools" / "delivery" / "test_runner_pod.sh")],
                            env=dict(p["env"], **env), capture_output=True, text=True, timeout=180)
    return result.returncode, remote.summary_from_logs(result.stdout), result.stdout


def test_fingerprint_lists_the_dependency_files_and_detects_a_change(pod):
    text = pod["seed"].read_text()
    assert "ui2/worker/build.gradle.kts" in text and "ui2/settings.gradle.kts" in text
    (pod["workspace"] / "ui2" / "worker" / "gradle.lockfile").write_text("new=1\n")
    code, summary, _ = run_pod(pod)
    assert code == 3 and summary == {"status": "IMAGE_STALE", "reason": "dependency_files_changed", "phases": []}


@pytest.mark.parametrize("env", [dict(TEST_GRADLE_TASKS=":worker:test;id"), dict(TEST_GRADLE_TASKS=":integration-tests:test"),
                                 dict(TEST_JAVA="all"), dict(TEST_VITEST="yes")])
def test_pod_refuses_a_scope_outside_the_closed_form(pod, env):
    code, summary, _ = run_pod(pod, **env)
    assert code == 2 and summary["reason"] == "bad_scope"


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_pass_reports_java_and_integration_phases(pod):
    code, summary, stdout = run_pod(pod)
    assert code == 0, stdout
    assert summary["status"] == "PASS"
    assert [(p["name"], p["status"], p["tests"]) for p in summary["phases"]] == [("java", "PASS", 1), ("integration", "PASS", 1)]


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_runs_only_the_named_integration_classes(pod):
    code, summary, stdout = run_pod(pod, TEST_INTEGRATION_TESTS="com.securityexpert.ui2.ATest com.securityexpert.ui2.BTest")
    assert code == 0, stdout
    args = Path(str(pod["calls"]) + ".args").read_text().splitlines()
    integration, = [line for line in args if line.startswith("integration ")]
    assert integration.endswith(":integration-tests:test --tests com.securityexpert.ui2.ATest --tests com.securityexpert.ui2.BTest")
    assert all("--tests" not in line for line in args if line.startswith("java "))
    assert run_pod(pod, TEST_INTEGRATION_TESTS="--rerun-tasks")[0] == 2


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
@pytest.mark.parametrize("mode", ["include", "exclude"])
def test_pod_runs_one_part_of_the_integration_phase_through_class_file_patterns(pod, mode):
    code, summary, stdout = run_pod(pod, TEST_INTEGRATION_PART_MODE=mode,
                                    TEST_INTEGRATION_PART_CLASSES="com.securityexpert.it.ATest")
    assert code == 0, stdout
    args = Path(str(pod["calls"]) + ".args").read_text().splitlines()
    integration, = [line for line in args if line.startswith("integration ")]
    assert "--init-script" in integration and "--tests" not in integration
    assert all("--init-script" not in line for line in args if line.startswith("java "))
    scratch = Path(pod["env"]["TEST_SCRATCH"])
    assert (scratch / "integration-part.txt").read_text().splitlines() == [
        "com/securityexpert/it/ATest.class", "com/securityexpert/it/ATest$*.class"]
    assert "            %s(new File(" % mode in (scratch / "integration-part.gradle").read_text()
    assert run_pod(pod, TEST_INTEGRATION_PART_MODE="other", TEST_INTEGRATION_PART_CLASSES="com.securityexpert.it.ATest")[0] == 2
    assert run_pod(pod, TEST_INTEGRATION_PART_MODE=mode, TEST_INTEGRATION_PART_CLASSES="--rerun-tasks")[0] == 2


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_fail_names_the_test_and_never_its_message(pod):
    code, summary, stdout = run_pod(pod, FAKE_GRADLE_MODE="fail")
    assert code == 1 and summary["status"] == "FAIL"
    java_phase = summary["phases"][0]
    # the exception's simple class name rides along (a code identifier), never its message or trace
    assert java_phase["failed"] == ["BetaTest.breaks (AssertionFailedError)"] and java_phase["failures"] == 1
    assert "10.0.0.1" not in stdout and "secret" not in stdout and "trace" not in stdout


def rerun_calls(p):
    log = Path(str(p["calls"]) + ".rerun")
    return log.read_text().splitlines() if log.exists() else []


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_reruns_one_failed_class_once_and_counts_it_as_flaky_when_it_passes(pod):
    code, summary, stdout = run_pod(pod, FAKE_GRADLE_MODE="fail", FAKE_RERUN_PASS="BetaTest", TEST_INTEGRATION="0")
    assert code == 0 and summary["status"] == "PASS", stdout
    java_phase = summary["phases"][0]
    assert rerun_calls(pod) == ["rerun worker com.example.BetaTest"]
    assert (java_phase["status"], java_phase["exit_code"], java_phase["failures"], java_phase["failed"]) == ("PASS", 0, 0, [])
    assert java_phase["tests"] == 2 and java_phase["flaky"] == ["BetaTest.breaks (AssertionFailedError)"]
    assert "10.0.0.1" not in stdout and "secret" not in stdout and "trace" not in stdout
    remote.validate_summary(summary)


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_reruns_two_failed_classes_and_names_both_when_both_pass(pod):
    code, summary, stdout = run_pod(pod, FAKE_GRADLE_MODE="fail", FAKE_FAIL_CLASSES="BetaTest GammaTest",
                                    FAKE_RERUN_PASS="BetaTest GammaTest", TEST_INTEGRATION="0")
    assert code == 0, stdout
    assert sorted(rerun_calls(pod)) == ["rerun worker com.example.BetaTest", "rerun worker com.example.GammaTest"]
    assert summary["phases"][0]["flaky"] == ["BetaTest.breaks (AssertionFailedError)", "GammaTest.breaks (AssertionFailedError)"]


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_keeps_the_failure_when_the_rerun_fails_again(pod):
    code, summary, stdout = run_pod(pod, FAKE_GRADLE_MODE="fail", TEST_INTEGRATION="0")
    assert code == 1 and summary["status"] == "FAIL", stdout
    assert rerun_calls(pod) == ["rerun worker com.example.BetaTest"]
    java_phase = summary["phases"][0]
    assert java_phase["failed"] == ["BetaTest.breaks (AssertionFailedError)"] and "flaky" not in java_phase
    assert java_phase["exit_code"] == 1 and java_phase["tests"] == 2 and java_phase["failures"] == 1


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_keeps_the_failure_when_only_one_of_two_reruns_passes(pod):
    code, summary, stdout = run_pod(pod, FAKE_GRADLE_MODE="fail", FAKE_FAIL_CLASSES="BetaTest GammaTest",
                                    FAKE_RERUN_PASS="BetaTest", TEST_INTEGRATION="0")
    assert code == 1, stdout
    java_phase = summary["phases"][0]
    assert java_phase["failed"] == ["BetaTest.breaks (AssertionFailedError)", "GammaTest.breaks (AssertionFailedError)"]
    assert "flaky" not in java_phase and java_phase["failures"] == 2     # the first run's reports are back, none is replaced


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_does_not_rerun_more_than_two_failed_tests(pod):
    code, summary, stdout = run_pod(pod, FAKE_GRADLE_MODE="fail", FAKE_FAIL_CLASSES="BetaTest GammaTest DeltaTest",
                                    FAKE_RERUN_PASS="BetaTest GammaTest DeltaTest", TEST_INTEGRATION="0")
    assert code == 1 and rerun_calls(pod) == [], stdout
    assert len(summary["phases"][0]["failed"]) == 3 and "flaky" not in summary["phases"][0]


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_never_reruns_a_security_relevant_class_or_a_failure_that_gradle_blames_on_another_task(pod):
    code, summary, _ = run_pod(pod, FAKE_GRADLE_MODE="fail", FAKE_FAIL_CLASSES="AuthzPolicyTest",
                               FAKE_RERUN_PASS="AuthzPolicyTest", TEST_INTEGRATION="0")
    assert code == 1 and rerun_calls(pod) == []
    other = pod["workspace"].parent / "gradle-other"
    other.write_text(Path(pod["env"]["TEST_GRADLE_BIN"]).read_text().replace(":worker:test'.", ":worker:processResources'."))
    other.chmod(0o755)
    code, summary, _ = run_pod(pod, FAKE_GRADLE_MODE="fail", FAKE_RERUN_PASS="BetaTest", TEST_INTEGRATION="0",
                               TEST_GRADLE_BIN=str(other))
    assert code == 1 and rerun_calls(pod) == [] and "flaky" not in summary["phases"][0]


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
@pytest.mark.parametrize("mode", ["compile", "offline"])
def test_pod_never_reruns_a_compile_or_cache_failure(pod, mode):
    code, summary, _ = run_pod(pod, FAKE_GRADLE_MODE=mode, TEST_INTEGRATION="0")
    assert rerun_calls(pod) == [] and "flaky" not in summary["phases"][0]


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_summary_names_a_parameterized_or_dynamic_case_without_its_display_text(tmp_path):
    cases = [("com.example.AlphaTest", "[3] FW-TANGO-04 192.0.2.7"), ("com.example.BetaTest", "rejects FW-TANGO-04"),
             ("com.example.Outer$Inner", "breaks()"), ("com.example.GammaTest", "breaks(String)[2]"),
             ("not a class", "[1] x")]
    report = tmp_path / "TEST-x.xml"
    report.write_text('<testsuite tests="5" failures="5" errors="0" skipped="0">' + "".join(
        f'<testcase classname="{c}" name="{n}"><failure type="java.lang.AssertionError"/></testcase>' for c, n in cases)
        + "</testsuite>")
    out = subprocess.run([JAVA, str(ROOT / "tools" / "delivery" / "TestRunSummary.java"), f"java=1:2:none:{report}"],
                         capture_output=True, text=True, timeout=120).stdout
    failed = remote.summary_from_logs(out)["phases"][0]["failed"]
    assert sorted(failed) == sorted(f"{name} (AssertionError)" for name in (
        "AlphaTest.parameterized_3", "BetaTest.parameterized", "Outer$Inner.breaks", "GammaTest.breaks", "<unnamed>"))
    assert "FW-TANGO-04" not in out and "192.0.2.7" not in out


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_reruns_a_parameterized_case_and_keeps_its_flaky_name(pod):
    gradle = pod["workspace"].parent / "gradle-parameterized"
    gradle.write_text(Path(pod["env"]["TEST_GRADLE_BIN"]).read_text().replace(r"echo breaks\(\)", "echo '[1] 192.0.2.7'"))
    gradle.chmod(0o755)
    code, summary, stdout = run_pod(pod, TEST_GRADLE_BIN=str(gradle), FAKE_GRADLE_MODE="fail", FAKE_RERUN_PASS="BetaTest",
                                    TEST_INTEGRATION="0")
    assert code == 0, stdout
    assert summary["phases"][0]["flaky"] == ["BetaTest.parameterized_1 (AssertionFailedError)"]
    assert "192.0.2.7" not in stdout


def calls(p):
    return [line.split() for line in p["calls"].read_text().splitlines()] if p["calls"].exists() else []


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_builds_the_frontend_bundle_once_before_a_phase_that_packages_service(pod):
    # -PfrontendPrebuilt=true skips the npm tasks: without this step :service has no static/ (measured question 5).
    code, summary, stdout = run_pod(pod, TEST_GRADLE_TASKS=":service:test")
    assert code == 0, stdout
    seen = calls(pod)
    assert [c[0] for c in seen].count("npm") == 1 and seen[0][0] == "npm"
    assert seen[0][1].endswith("/ui2/frontend")
    assert {c[3] for c in seen if c[0] != "npm"} == {"bundle=yes"}
    assert "raw compiler text" not in stdout


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
@pytest.mark.parametrize("env", [dict(TEST_GRADLE_TASKS=":worker:test", TEST_INTEGRATION="0"),
                                 dict(TEST_JAVA="none", TEST_GRADLE_TASKS="", TEST_INTEGRATION="0", TEST_VITEST="1")])
def test_pod_skips_the_frontend_bundle_when_no_phase_packages_service(pod, env):
    code, _, stdout = run_pod(pod, **env)
    assert not any(c[0] == "npm" for c in calls(pod)), stdout


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
@pytest.mark.parametrize("env,expect", [(dict(TEST_JAVA="full", TEST_GRADLE_TASKS="", TEST_INTEGRATION="0"), "java"),
                                        (dict(TEST_GRADLE_TASKS=":worker:test", TEST_INTEGRATION="1"), "integration")])
def test_pod_builds_the_bundle_for_a_full_run_and_for_integration(pod, env, expect):
    run_pod(pod, **env)
    assert [c[0] for c in calls(pod)].count("npm") == 1 and expect in {c[0] for c in calls(pod)}


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_answers_error_without_running_gradle_when_the_bundle_does_not_build(pod):
    code, summary, stdout = run_pod(pod, FAKE_NPM_MODE="fail", TEST_GRADLE_TASKS=":service:test")
    assert code == 2 and summary == {"status": "ERROR", "reason": "frontend_build", "phases": []}
    assert [c[0] for c in calls(pod)] == ["npm"]
    assert "TS2322" not in stdout


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_runs_java_and_integration_side_by_side_in_separate_project_dirs_and_gradle_homes(pod):
    # FAKE_GRADLE_MODE=meet: each phase waits for the other's start marker, so a sequential run fails the java phase.
    code, summary, stdout = run_pod(pod, FAKE_GRADLE_MODE="meet")
    assert code == 0, stdout
    assert [(p["name"], p["status"]) for p in summary["phases"]] == [("java", "PASS"), ("integration", "PASS")]
    assert all(p["duration_s"] >= 0 for p in summary["phases"])
    by_phase = {c[0]: c for c in calls(pod) if c[0] != "npm"}
    assert by_phase["java"][1].endswith("/workspace/ui2") and by_phase["integration"][1].endswith("/workspace/ui2-it")
    assert by_phase["java"][2] != by_phase["integration"][2]
    assert by_phase["java"][2].startswith(os.environ.get("GRADLE_USER_HOME", "") or str(pod["env"]["GRADLE_USER_HOME"]))


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
@pytest.mark.parametrize("env,expect", [
    (dict(TEST_CPU_LIMIT="8"), {"java": "4", "integration": "4"}),                    # two Gradle phases share 8 CPUs
    (dict(TEST_CPU_LIMIT="8", TEST_INTEGRATION="0"), {"java": "8"}),                  # a java shard: one fork per CPU
    (dict(TEST_CPU_LIMIT="1"), {"java": "1", "integration": "1"}),                    # never below one
    (dict(TEST_CPU_LIMIT=""), {"java": "none", "integration": "none"}),               # unknown: Gradle's own rule
    (dict(TEST_CPU_LIMIT="8;id"), {"java": "none", "integration": "none"}),
])
def test_pod_gives_each_gradle_phase_its_share_of_the_cpu_limit(pod, env, expect):
    code, _, stdout = run_pod(pod, **env)
    assert code == 0, stdout
    seen = {c[0]: c[4] for c in calls(pod) if c[0] != "npm"}
    assert seen == {name: "cpu=" + value for name, value in expect.items()}


FAKE_VITEST = r'''#!/usr/bin/env bash
# Records the worker settings it was started with and writes one passing JUnit report.
echo "vitest workers=${UI2_VITEST_WORKERS:-none} pool=${UI2_VITEST_POOL:-none}" >> "$FAKE_LOG"
for a in "$@"; do case "$a" in --outputFile=*) out=${a#*=} ;; esac; done
printf '<testsuites><testsuite name="t" tests="1" failures="0" errors="0" skipped="0"><testcase classname="tests/A.test.tsx" name="renders"/></testsuite></testsuites>\n' > "$out"
'''


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
@pytest.mark.parametrize("env,expect", [
    (dict(TEST_CPU_LIMIT="8"), "workers=8 pool=none"),                                 # a vitest pod: every CPU
    (dict(TEST_CPU_LIMIT="8", TEST_VITEST_POOL="threads"), "workers=8 pool=threads"),
    (dict(TEST_CPU_LIMIT="8", TEST_JAVA="scoped", TEST_GRADLE_TASKS=":worker:test"), "workers=4 pool=none"),
    (dict(TEST_CPU_LIMIT=""), "workers=none pool=none"),
    (dict(TEST_CPU_LIMIT="8", TEST_VITEST_POOL="vmThreads"), "workers=8 pool=none"),
])
def test_pod_gives_vitest_its_share_of_the_cpu_limit(pod, tmp_path, env, expect):
    modules = tmp_path / "node_modules"
    (modules / ".bin").mkdir(parents=True)
    (modules / ".bin" / "vitest").write_text(FAKE_VITEST)
    (modules / ".bin" / "vitest").chmod(0o755)
    base = dict(TEST_JAVA="none", TEST_GRADLE_TASKS="", TEST_INTEGRATION="0", TEST_VITEST="1",
                TEST_NODE_MODULES=str(modules))
    code, summary, stdout = run_pod(pod, **dict(base, **env))
    assert code == 0, stdout
    assert [c[1:] for c in calls(pod) if c[0] == "vitest"] == [expect.split()]
    assert "vitest" in [p["name"] for p in summary["phases"]]


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_integration_alone_uses_the_one_project_dir(pod):
    code, summary, _ = run_pod(pod, TEST_JAVA="none", TEST_GRADLE_TASKS="")
    assert [p["name"] for p in summary["phases"]] == ["integration"]
    assert [c[1] for c in calls(pod) if c[0] == "integration"][0].endswith("/workspace/ui2")
    assert not (pod["workspace"] / "ui2-it").exists()


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
@pytest.mark.parametrize("mode,status,reason", [("compile", "FAIL", "compile"), ("offline", "ERROR", "offline_miss")])
def test_pod_tells_a_compile_failure_from_a_dependency_cache_miss(pod, mode, status, reason):
    code, summary, _ = run_pod(pod, FAKE_GRADLE_MODE=mode, TEST_INTEGRATION="0")
    assert summary["status"] == status and summary["phases"][0]["reason"] == reason
    assert code == {"FAIL": 1, "ERROR": 2}[status]


# --- The deploy's build context carries only ui2/, project/ and docs/ (2026-11-25 first image build failure) ---------

def _image_tool():
    sys.path.insert(0, str(ROOT / "tools" / "e2e"))
    import hosta_test_runner_image as image
    return image


def test_every_containerfile_copy_source_outside_the_loaded_context_is_streamed_by_the_image_tool():
    image = _image_tool()
    loaded = ("ui2/", "project/", "docs/")
    sources = []
    for line in (ROOT / "ui2" / "Containerfile.test-runner").read_text().splitlines():
        if line.startswith("COPY ") and "--from=" not in line:
            sources += line.split()[1:-1]
    outside = {s for s in sources if not s.startswith(loaded)}
    assert outside and outside <= set(image.RUNNER_FILES)


def test_runner_files_tar_keeps_repository_paths():
    import tarfile
    image = _image_tool()
    with tarfile.open(fileobj=io.BytesIO(image.runner_files_tar()), mode="r") as tar:
        assert sorted(tar.getnames()) == sorted(image.RUNNER_FILES)


def test_runner_files_are_loaded_only_from_a_checkout_at_the_context_commit(monkeypatch):
    image = _image_tool()
    monkeypatch.setattr(image, "checkout_commit", lambda root=None: "a" * 40)
    calls = []
    with pytest.raises(ValueError):
        image.load_runner_files("b" * 40, run=lambda *a, **k: calls.append(a))
    assert not calls
    image.load_runner_files("a" * 40, run=lambda *a, **k: calls.append(a) or subprocess.CompletedProcess(a, 0))
    verbs = [c[0][1] if c[0][1] != "-n" else c[0][3] for c in calls]
    assert verbs == ["apply", "wait", "exec", "delete"]


def test_the_loader_is_closed_even_when_loading_fails(monkeypatch):
    image = _image_tool()
    monkeypatch.setattr(image, "checkout_commit", lambda root=None: "a" * 40)
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1 if "exec" in argv else 0)
    with pytest.raises(RuntimeError):
        image.load_runner_files("a" * 40, run=run)
    assert calls[-1][:2] == ["kubectl", "delete"]
def test_runner_image_seeds_the_host_supplied_gradle_distribution_before_the_first_gradlew():
    text = (ROOT / "ui2" / "Containerfile.test-runner").read_text()
    assert text.index("cp -a /seed/ui2/.gradle-home/wrapper /seed/home/wrapper") < text.index("GRADLE_USER_HOME=/seed/home ./gradlew")


# --- HOST-A-only failures of 2026-11-25: small-icu Node (vitest stamps) and the aiview sweep's request timeout --------

def test_runner_image_installs_full_icu_and_proves_a_product_stamp_at_build():
    text = (ROOT / "ui2" / "Containerfile.test-runner").read_text()
    assert " nodejs nodejs-full-i18n npm " in text and "ENV NODE_ICU_DATA=/opt/node-icu" in text
    assert '"2026-10-18 06:49"' in text and 'supportedLocalesOf' in text


def test_job_pins_ci_zone_and_locale_and_scales_only_the_sweep_request_timeout():
    runner, = template()["spec"]["template"]["spec"]["containers"]
    env = {e["name"]: e.get("value") for e in runner["env"]}
    assert env["TZ"] == "UTC" and env["LANG"] == "C.UTF-8"
    assert 30 <= int(env["UI2_TEST_HTTP_TIMEOUT_S"]) <= 600
    sweep = next(ROOT.glob("ui2/integration-tests/src/test/java/**/AiviewRawVersusMaskedSweepTest.java")).read_text()
    assert 'System.getenv("UI2_TEST_HTTP_TIMEOUT_S")' in sweep and "Duration.ofSeconds(30))" not in sweep.replace(
        "return Duration.ofSeconds(30);", "")
    job = remote.render_job(template(), RUN_NAME, IMAGE, scope(integration=False), 1800)
    env = {e["name"] for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert "UI2_TEST_HTTP_TIMEOUT_S" not in env and {"TZ", "LANG"} <= env


# --- Class 28: merge commit shipping & post-deploy test-runner image rebuild hook (hosta_deploy.sh) -------------------

def test_hosta_test_run_ships_a_temporary_merge_commit_tree(host):
    repo = host["repo"]
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull)
    git_cmd = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, env=env, capture_output=True, text=True).stdout.strip()
    git_cmd("checkout", "-q", "-B", "main")
    (repo / "ui2" / "build.gradle.kts").write_text("// old\n")
    git_cmd("add", ".")
    git_cmd("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "base")
    git_cmd("checkout", "-q", "-b", "lane/x")
    (repo / "ui2" / "worker" / "B.java").write_text("class B {}\n")
    git_cmd("add", ".")
    git_cmd("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "lane")
    lane_head = git_cmd("rev-parse", "HEAD")
    git_cmd("checkout", "-q", "main")
    (repo / "ui2" / "build.gradle.kts").write_text("// updated on main\n")
    git_cmd("add", ".")
    git_cmd("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "main deps")
    main_sha = git_cmd("rev-parse", "HEAD")
    git_cmd("checkout", "-q", "lane/x")

    merge_tree = git_cmd("merge-tree", "--write-tree", "--no-messages", main_sha, lane_head)
    merge_sha = git_cmd("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", merge_tree,
                        "-p", main_sha, "-p", lane_head, "-m", "temp merge")
    code, result = run_driver(host, "--commit", merge_sha, "--base", main_sha)
    assert code == 0 and result["status"] == "PASS"
    assert result["commit"] == merge_sha and result["tree"] == merge_tree
    workspace = host["state"] / "workspace"
    assert (workspace / "ui2" / "build.gradle.kts").read_text() == "// updated on main\n"
    assert (workspace / "ui2" / "worker" / "B.java").read_text() == "class B {}\n"
    assert git_cmd("rev-parse", "HEAD") == lane_head and refs(host) == ""


def test_hosta_deploy_fingerprint_list_matches_test_runner_pod_sh():
    import re
    pod = (ROOT / "tools" / "delivery" / "test_runner_pod.sh").read_text(encoding="utf-8")
    block = re.search(r"fingerprint\(\)\s*\{(.*?)\n\}", pod, re.S)
    assert block
    for_line = re.search(r"for f in (.*?); do", block.group(1), re.S)
    assert for_line
    patterns = for_line.group(1).replace("\\\n", " ").split()
    assert len(patterns) == 11 and "requirements-dev.txt" in patterns
    deploy = (ROOT / "tools" / "delivery" / "hosta_deploy.sh").read_text(encoding="utf-8")
    match = re.search(r"^TEST_RUNNER_DEPENDENCY_RE='([^']+)'$", deploy, re.M)
    assert match
    regex = re.compile(match.group(1))
    samples = [p.replace("*", "worker") if "/*/" in p else p.replace("*", "build") for p in patterns]
    for sample in samples:
        assert regex.fullmatch(sample), sample
    # the image's own Containerfile is not fingerprinted, but a change of it rebuilds the image after a deploy
    assert regex.fullmatch("ui2/Containerfile.test-runner") and regex.fullmatch("requirements-dev.txt")
    for non_dep in ("ui2/worker/src/main/java/A.java", "ui2/frontend/src/App.tsx", "ui2/a/b/build.gradle.kts",
                    "ui2/a/b/gradle.lockfile", "docs/README.md", "tools/delivery/hosta_deploy.sh"):
        assert not regex.fullmatch(non_dep), non_dep


def test_hosta_deploy_hook_runs_only_when_fingerprint_file_changed(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git_env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull)
    g = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, env=git_env, capture_output=True, text=True).stdout.strip()
    g("init", "-q", "-b", "main")
    (repo / "ui2" / "worker" / "src").mkdir(parents=True)
    (repo / "ui2" / "frontend").mkdir(parents=True)
    (repo / "ui2" / "build.gradle.kts").write_text("// v1\n")
    (repo / "ui2" / "worker" / "src" / "A.java").write_text("class A {}\n")
    (repo / "ui2" / "frontend" / "package-lock.json").write_text("{}\n")
    g("add", ".")
    g("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "c1")
    c1 = g("rev-parse", "HEAD")

    (repo / "ui2" / "worker" / "src" / "A.java").write_text("class A { int x; }\n")
    g("add", ".")
    g("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "c2 code only")
    c2 = g("rev-parse", "HEAD")

    (repo / "ui2" / "build.gradle.kts").write_text("// v2\n")
    g("add", ".")
    g("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "c3 dep change")
    c3 = g("rev-parse", "HEAD")

    (repo / "ui2" / "frontend" / "package-lock.json").write_text('{"lockfileVersion":3}\n')
    g("add", ".")
    g("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "c4 frontend lock")
    c4 = g("rev-parse", "HEAD")

    calls_log = tmp_path / "calls.jsonl"
    stub = tmp_path / "fake_image_build.py"
    stub.write_text(
        "import json, os, sys, time\n"
        "with open(os.environ['CALLS_LOG'], 'a') as f:\n"
        "    f.write(json.dumps({'argv': sys.argv[1:], 'kubeconfig': os.environ.get('KUBECONFIG', '')}) + '\\n')\n"
        "if os.environ.get('FAKE_SLEEP'): time.sleep(float(os.environ['FAKE_SLEEP']))\n"
        "sys.exit(int(os.environ.get('FAKE_EXIT', '0')))\n"
    )
    home = tmp_path / "home"
    home.mkdir()
    deploy_sh = str(ROOT / "tools" / "delivery" / "hosta_deploy.sh")

    def run_hook(prev, deployed, **extra_env):
        env = dict(os.environ, HOME=str(home), CALLS_LOG=str(calls_log),
                   NEXUS_TEST_RUNNER_IMAGE_SCRIPT=str(stub), **extra_env)
        return subprocess.run(
            ["bash", "-c", 'source "$1" && maybe_rebuild_test_runner_image "$2" "$3" "$4"', "_",
             deploy_sh, str(repo), prev, deployed],
            env=env, capture_output=True, text=True, timeout=30)

    # Non-dependency diff: hook is a no-op.
    r = run_hook(c1, c2)
    assert r.returncode == 0 and not calls_log.exists()
    # Same commit or missing prev: no-op.
    assert run_hook(c3, c3).returncode == 0 and not calls_log.exists()
    assert run_hook("", c3).returncode == 0 and not calls_log.exists()
    # Dependency file touched: runs build --commit <deployed> --record with KUBECONFIG=$HOME/.kube/config.
    r = run_hook(c2, c3)
    assert r.returncode == 0
    seen = [json.loads(line) for line in calls_log.read_text().splitlines()]
    assert seen == [{"argv": ["build", "--commit", c3, "--record"], "kubeconfig": str(home / ".kube" / "config")}]
    # Image build failure is only logged, never fails the deploy.
    r = run_hook(c3, c4, FAKE_EXIT="2")
    assert r.returncode == 0 and "WARNING: test-runner image rebuild failed (exit 2)" in r.stderr
    # Timeout bound stops a hung build and still never fails the deploy.
    r = run_hook(c3, c4, FAKE_SLEEP="5", NEXUS_TEST_RUNNER_IMAGE_TIMEOUT_S="1")
    assert r.returncode == 0 and "WARNING: test-runner image rebuild failed (exit 124)" in r.stderr


def test_hosta_deploy_wires_post_deploy_hook_after_done():
    source = (ROOT / "tools" / "delivery" / "hosta_deploy.sh").read_text(encoding="utf-8")
    assert "NEXUS_TEST_RUNNER_IMAGE_TIMEOUT_S:-1200" in source
    assert "/opt/nexus/tools/delivery/hosta_test_runner_image.py" in source
    assert "declare -f diff_touches_test_runner_deps maybe_rebuild_test_runner_image" in source
    assert source.index("prev_sha=") < source.index("nohup bash ~/run_build.sh")
    assert source.index('if grep -q \'^Done\\.\' /tmp/nexus_build.log') < source.index("maybe_rebuild_test_runner_image /opt/nexus")


# --- tsc, pytest and governance on the pod (PO 2026-12-03: no heavy suite on the Mac) ----------------------------------

@pytest.mark.parametrize("extra", [dict(tsc=True), dict(pytest=True), dict(governance=True), dict(tsc=True, pytest=True, governance=True)])
def test_scope_accepts_the_optional_phases_and_a_scope_of_only_them(extra):
    remote.validate_scope(scope(**extra))
    remote.validate_scope(scope(java="none", tasks=[], integration=False, **extra))


@pytest.mark.parametrize("bad", [dict(tsc="yes"), dict(pytest=1), dict(governance=None), dict(lint=True)])
def test_scope_refuses_a_non_boolean_or_unknown_optional_phase(bad):
    with pytest.raises(ValueError):
        remote.validate_scope(scope(**bad))


def test_the_job_carries_each_optional_phase_as_its_own_env_entry_and_never_inherits_one():
    on = remote.render_job(template(), RUN_NAME, IMAGE, scope(tsc=True, pytest=True), 1800)
    off = remote.render_job(template(), RUN_NAME, IMAGE, scope(), 1800)
    for job, expect in ((on, {"TEST_TSC": "1", "TEST_PYTEST": "1", "TEST_GOVERNANCE": "0"}),
                        (off, {"TEST_TSC": "0", "TEST_PYTEST": "0", "TEST_GOVERNANCE": "0"})):
        runner, = job["spec"]["template"]["spec"]["containers"]
        env = [(e["name"], e.get("value")) for e in runner["env"]]
        assert {k: v for k, v in env if k in expect} == expect and len({k for k, _ in env}) == len(env)
    # a template that already names one is overridden, not trusted
    marked = json.loads(json.dumps(template()))
    marked["spec"]["template"]["spec"]["containers"][0]["env"].append({"name": "TEST_PYTEST", "value": "1"})
    job = remote.render_job(marked, RUN_NAME, IMAGE, scope(), 1800)
    assert ("TEST_PYTEST", "0") in [(e["name"], e.get("value")) for e in job["spec"]["template"]["spec"]["containers"][0]["env"]]


def test_summary_validation_accepts_the_new_phases_and_still_refuses_a_pass_without_tests():
    remote.validate_summary({"status": "FAIL", "reason": "none", "phases": [
        phase(name="tsc", tests=1), phase(name="pytest", tests=900), phase(name="governance", status="FAIL", exit_code=1,
                                                                            failures=1, failed=["tools.tests.test_x > test_y"])]})
    remote.validate_summary({"status": "FAIL", "reason": "none", "phases": [
        phase(name="tsc", status="FAIL", exit_code=2, failures=1, tests=1, failed=["src/App.tsx > TS2322"])]})
    with pytest.raises(ValueError):
        remote.validate_summary({"status": "PASS", "reason": "none", "phases": [phase(name="pytest", tests=0)]})


def test_build_scope_adds_the_optional_phases_only_when_asked_and_keeps_the_former_keys_otherwise():
    scoped = lambda repo, base: {"scope": "scoped", "gradle_tasks": [":worker:test"], "frontend": False, "why": "x"}
    plain, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False, scope_of=scoped)
    assert set(plain) == {"java", "tasks", "integration", "vitest"}
    asked, _ = driver.build_scope(ROOT, "origin/main", "scoped", False, False, scope_of=scoped, tsc=True, pytest_phase=True)
    assert asked["tsc"] is True and asked["pytest"] is True and "governance" not in asked
    only, _ = driver.build_scope(ROOT, "origin/main", "none", False, False, pytest_phase=True)
    assert only == {"java": "none", "tasks": [], "integration": False, "vitest": False, "pytest": True}
    explicit, why = driver.build_scope(ROOT, "origin/main", "scoped", False, False, tasks=[":worker:test"], tsc=True)
    assert explicit["tsc"] is True and why == "explicit tasks"


def _plan(scope_, shards=3):
    import test_shards
    template_ = test_shards.load_template()
    return test_shards.plan(scope_, [], {":a:test": 100, ":b:test": 90, ":c:test": 80}, 60, shards,
                            test_shards.load_quota(), test_shards.load_pod_max(), template_, True)


def test_the_extra_phases_ride_in_the_vitest_pod_or_the_first_java_pod_and_never_get_a_pod_of_their_own():
    base = {"java": "scoped", "tasks": [":a:test", ":b:test", ":c:test"], "integration": False, "vitest": False}
    planned = _plan(dict(base, tsc=True, pytest=True), shards=2)
    flagged = [s for s in planned["shards"] if s.get("tsc") or s.get("pytest")]
    assert len(flagged) == 1 and flagged[0].get("tsc") and flagged[0].get("pytest")
    assert sum(len(s["tasks"]) for s in planned["shards"]) == 3
    for shard in planned["shards"]:
        remote.validate_scope(shard)
    # with vitest in the run too, all of them share the one non-Java pod when the quota fits it
    together = _plan(dict(base, vitest=True, tsc=True, pytest=True, governance=True))
    extra_pods = [s for s in together["shards"] if s["java"] == "none"]
    if together["vitest_pod"]:
        assert len(extra_pods) == 1 and all(extra_pods[0].get(k) for k in ("vitest", "tsc", "pytest", "governance"))
    assert sum(1 for s in together["shards"] if s.get("pytest")) == 1


def test_a_run_of_only_the_extra_phases_is_one_job():
    planned = _plan({"java": "none", "tasks": [], "integration": False, "vitest": False, "pytest": True, "tsc": True})
    assert len(planned["shards"]) == 1 and planned["shards"][0]["pytest"] and planned["why"] == "vitest only"


def test_merged_summaries_keep_the_new_phases_in_their_order():
    import test_shards
    a = {"status": "PASS", "reason": "none", "phases": [phase(name="pytest", tests=7)]}
    b = {"status": "FAIL", "reason": "none", "phases": [phase(name="tsc", status="FAIL", exit_code=2, failures=1, tests=1,
                                                               failed=["a.ts > TS1"]), phase(name="java")]}
    merged = test_shards.merge_summaries([a, b])
    assert [p["name"] for p in merged["phases"]] == ["java", "tsc", "pytest"] and merged["status"] == "FAIL"
    remote.validate_summary(merged)


FAKE_TSC = r'''#!/usr/bin/env bash
# `tsc --noEmit --pretty false -p .`: FAKE_TSC_MODE=fail prints diagnostics (with message text that must never leave the pod),
# crash exits non-zero without a diagnostic line.
echo "tsc $PWD $*" >> "$FAKE_LOG"
case "${FAKE_TSC_MODE:-pass}" in
  fail) echo "src/App.tsx(3,5): error TS2322: Type 'secret 10.0.0.1' is not assignable"
        echo "src/App.tsx(9,1): error TS2322: again"
        echo "src/Other.tsx(1,1): error TS7006: Parameter implicitly has an any type"; exit 2 ;;
  crash) echo "FATAL ERROR: heap out of memory"; exit 134 ;;
esac
exit 0
'''

FAKE_PYTHON = r'''#!/usr/bin/env bash
# `python -m pytest ...`: records its arguments and writes a JUnit report; FAKE_PYTEST_MODE=fail adds one failing case whose
# parameters and message must never leave the pod, nojunit writes no report.
echo "python $PWD PYTHONDONTWRITEBYTECODE=${PYTHONDONTWRITEBYTECODE:-unset} $*" >> "$FAKE_LOG"
for a in "$@"; do case "$a" in --junitxml=*) out=${a#*=} ;; esac; done
[ "${FAKE_PYTEST_MODE:-pass}" = nojunit ] && exit 3
failures=0; body='<testcase classname="tools.tests.test_alpha" name="test_works[case-1]"/>'
if [ "${FAKE_PYTEST_MODE:-pass}" = fail ]; then
  failures=1
  body="$body"'<testcase classname="tools.tests.test_beta" name="test_breaks[10.0.0.1-secret]"><failure message="10.0.0.1 secret">trace</failure></testcase>'
fi
printf '<testsuites><testsuite name="pytest" tests="%s" failures="%s" errors="0" skipped="0">%s</testsuite></testsuites>\n' \
  "$((1 + failures))" "$failures" "$body" > "$out"
[ "$failures" = 0 ]
'''


def _tooling(tmp_path, pod, python=True, tsc=True):
    modules = tmp_path / "node_modules"
    (modules / ".bin").mkdir(parents=True, exist_ok=True)
    (modules / ".bin" / "tsc").write_text(FAKE_TSC)
    (modules / ".bin" / "tsc").chmod(0o755)
    interpreter = tmp_path / "python"
    interpreter.write_text(FAKE_PYTHON)
    interpreter.chmod(0o755)
    return dict(TEST_JAVA="none", TEST_GRADLE_TASKS="", TEST_INTEGRATION="0", TEST_VITEST="0",
                TEST_NODE_MODULES=str(modules), TEST_PYTHON=str(interpreter if python else tmp_path / "missing"))


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_runs_tsc_in_the_frontend_and_reports_one_clean_check(pod, tmp_path):
    code, summary, stdout = run_pod(pod, **dict(_tooling(tmp_path, pod), TEST_TSC="1"))
    assert code == 0, stdout
    only, = summary["phases"]
    assert (only["name"], only["status"], only["tests"], only["failures"]) == ("tsc", "PASS", 1, 0)
    seen = [c for c in calls(pod) if c[0] == "tsc"]
    assert len(seen) == 1 and seen[0][1].endswith("/ui2/frontend") and seen[0][2:] == ["--noEmit", "--pretty", "false", "-p", "."]
    assert not any(c[0] == "npm" for c in calls(pod)), "a type check needs no bundle"


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_names_each_type_error_as_file_and_code_and_never_its_message(pod, tmp_path):
    code, summary, stdout = run_pod(pod, **dict(_tooling(tmp_path, pod), TEST_TSC="1", FAKE_TSC_MODE="fail"))
    assert code == 1 and summary["status"] == "FAIL"
    only, = summary["phases"]
    assert only["failed"] == ["src/App.tsx > TS2322", "src/Other.tsx > TS7006"] and only["failures"] == 3
    assert "secret" not in stdout and "10.0.0.1" not in stdout and "implicitly" not in stdout


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_answers_error_not_fail_when_tsc_dies_without_a_diagnostic(pod, tmp_path):
    code, summary, _ = run_pod(pod, **dict(_tooling(tmp_path, pod), TEST_TSC="1", FAKE_TSC_MODE="crash"))
    assert code == 2 and summary["status"] == "ERROR" and summary["phases"][0]["name"] == "tsc"
    assert summary["phases"][0]["status"] == "ERROR" and not summary["phases"][0]["failed"]


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_runs_the_tooling_regression_without_the_governance_files_and_the_browser_test(pod, tmp_path):
    code, summary, stdout = run_pod(pod, **dict(_tooling(tmp_path, pod), TEST_PYTEST="1", TEST_CPU_LIMIT="8"))
    assert code == 0, stdout
    only, = summary["phases"]
    assert (only["name"], only["status"], only["tests"]) == ("pytest", "PASS", 1)
    call, = [c for c in calls(pod) if c[0] == "python"]
    assert call[1].endswith("/workspace") and call[2] == "PYTHONDONTWRITEBYTECODE=1"
    args = call[3:]
    assert args[:2] == ["-m", "pytest"] and "-p" in args and "no:cacheprovider" in args
    assert args[args.index("-n") + 1] == "8" and args[args.index("--dist") + 1] == "worksteal"
    for ignored in ("tools/tests/test_orchestrator_dashboard_browser.py", "tools/tests/test_live_project_governance.py",
                    "tools/tests/test_project_files_budget.py", "tools/tests/test_cold_start_budget.py"):
        assert "--ignore=" + ignored in args


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_runs_the_governance_files_alone_and_names_a_failure_without_parameters_or_message(pod, tmp_path):
    code, summary, stdout = run_pod(pod, **dict(_tooling(tmp_path, pod), TEST_GOVERNANCE="1", FAKE_PYTEST_MODE="fail"))
    assert code == 1
    only, = summary["phases"]
    assert only["name"] == "governance" and only["failed"] == ["tools.tests.test_beta > test_breaks"]
    assert "10.0.0.1" not in stdout and "secret" not in stdout and "trace" not in stdout
    call, = [c for c in calls(pod) if c[0] == "python"]
    assert "-n" not in call and call[-3:] == ["tools/tests/test_live_project_governance.py",
                                              "tools/tests/test_project_files_budget.py",
                                              "tools/tests/test_cold_start_budget.py"]


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_phases_run_side_by_side_and_each_reports_its_own_duration(pod, tmp_path):
    env = dict(_tooling(tmp_path, pod), TEST_TSC="1", TEST_PYTEST="1", TEST_GOVERNANCE="1", TEST_VITEST="0")
    code, summary, stdout = run_pod(pod, **env)
    assert code == 0, stdout
    assert [p["name"] for p in summary["phases"]] == ["tsc", "pytest", "governance"]
    remote.validate_summary(summary)


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_without_the_images_interpreter_or_a_report_is_an_error_never_a_pass(pod, tmp_path):
    code, summary, _ = run_pod(pod, **dict(_tooling(tmp_path, pod, python=False), TEST_PYTEST="1"))
    assert code == 2 and summary == {"status": "ERROR", "reason": "no_python", "phases": []}
    code, summary, _ = run_pod(pod, **dict(_tooling(tmp_path, pod), TEST_PYTEST="1", FAKE_PYTEST_MODE="nojunit"))
    assert code == 2 and summary["phases"][0]["name"] == "pytest" and summary["phases"][0]["status"] == "ERROR"


def test_pod_refuses_a_bad_flag_for_the_new_phases(pod):
    for name in ("TEST_TSC", "TEST_PYTEST", "TEST_GOVERNANCE"):
        code, summary, _ = run_pod(pod, **{name: "yes"})
        assert code == 2 and summary["reason"] == "bad_scope"


def test_a_change_of_the_python_dependency_list_makes_the_image_stale(pod):
    (pod["workspace"] / "requirements-dev.txt").write_text("pytest>=8\n")
    stale_seed = pod["seed"].read_text()
    assert "requirements-dev.txt" not in stale_seed
    code, summary, _ = run_pod(pod)
    assert code == 3 and summary["status"] == "IMAGE_STALE"
    pod["seed"].write_text(subprocess.run(["bash", str(ROOT / "tools" / "delivery" / "test_runner_pod.sh"), "--fingerprint",
                                           str(pod["workspace"])], capture_output=True, text=True, check=True).stdout)
    assert "requirements-dev.txt" in pod["seed"].read_text()


def test_the_image_installs_the_python_environment_through_a_script_streamed_from_the_checkout():
    image = _image_tool()
    assert {"requirements-dev.txt", "tools/delivery/test_runner_tooling.sh"} <= set(image.RUNNER_FILES)
    text = (ROOT / "ui2" / "Containerfile.test-runner").read_text()
    assert "test_runner_tooling.sh" in text and "/opt/test-runner/pyvenv" in text
    # the script and the pod agree on the interpreter path
    assert "/opt/test-runner/pyvenv/bin/python" in (ROOT / "tools" / "delivery" / "test_runner_pod.sh").read_text()
    script = (ROOT / "tools" / "delivery" / "test_runner_tooling.sh").read_text()
    assert "python3.12" in script and "import pytest, xdist, yaml" in script and "-r \"$requirements\"" in script
    # DIR-10 (Ui2ArchitectureTest): nothing under ui2/ may contain the scripting-language word, the Containerfile included
    assert ("pyth" + "on") not in text.lower()


def test_the_driver_sends_the_new_phases_in_the_scope_and_the_job(host):
    code, result = run_driver(host, "--tsc", "--pytest", "--governance")
    assert code == 0 and result["scope"]["tsc"] and result["scope"]["pytest"] and result["scope"]["governance"]
    job = json.loads((host["state"] / "job.json").read_text())
    env = {e["name"]: e.get("value") for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert (env["TEST_TSC"], env["TEST_PYTEST"], env["TEST_GOVERNANCE"]) == ("1", "1", "1")


def test_the_driver_accepts_a_run_of_only_the_new_phases(host):
    command = [sys.executable, str(ROOT / "tools" / "delivery" / "hosta_test_run.py"), "--repo", str(host["repo"]),
               "--java", "none", "--pytest"]
    result = subprocess.run(command, env=host["env"], capture_output=True, text=True, timeout=120)
    lines = result.stdout.strip().splitlines()
    assert result.returncode == 0 and len(lines) == 1
    assert json.loads(lines[0])["scope"] == {"java": "none", "tasks": [], "integration": False, "vitest": False, "pytest": True}


@pytest.mark.skipif(JAVA is None, reason="no JDK on this machine")
def test_pod_pytest_puts_venv_bin_on_path_and_sets_writable_home(pod, tmp_path):
    """Subprocesses spawning `python3` or `git` resolve venv python, get safe HOME/TMPDIR/git config, and do not inherit parent TEST_*/GRADLE_*/USER vars."""
    env = dict(_tooling(tmp_path, pod), TEST_PYTEST="1", HOME="/nonexistent",
               GRADLE_USER_HOME="/gradle-home", GRADLE_RO_DEP_CACHE="/opt/gradle-ro-cache",
               USER="default", LOGNAME="default", LNAME="default", USERNAME="default")
    bin_dir = tmp_path / "pybin"
    bin_dir.mkdir()
    interp = bin_dir / "python"
    interp.write_text(
        FAKE_PYTHON.replace(
            'echo "python $PWD',
            'echo "py_env PATH_HEAD=${PATH%%:*} HOME=$HOME TMPDIR=$TMPDIR GITCFG=${GIT_CONFIG_GLOBAL:-unset} LEAK_PYTEST=${TEST_PYTEST:-unset} LEAK_GRADLE=${GRADLE_USER_HOME:-unset} LEAK_RO=${GRADLE_RO_DEP_CACHE:-unset} LEAK_USER=${USER:-unset}:${LOGNAME:-unset}:${LNAME:-unset}:${USERNAME:-unset}" >> "$FAKE_LOG"\necho "python $PWD',
        )
    )
    interp.chmod(0o755)
    env["TEST_PYTHON"] = str(interp)
    code, summary, stdout = run_pod(pod, **env)
    assert code == 0, stdout
    assert summary["phases"][0]["status"] == "PASS"
    logged = [c for c in calls(pod) if c[0] == "py_env"]
    assert logged and logged[0][1] == f"PATH_HEAD={bin_dir}"
    assert logged[0][2].startswith("HOME=") and logged[0][2] != "HOME=/nonexistent"
    assert Path(logged[0][2].split("=", 1)[1]).is_dir()
    tmpdir = Path(logged[0][3].split("=", 1)[1])
    assert tmpdir.is_dir() and stat.S_IMODE(tmpdir.stat().st_mode) == 0o700
    gitcfg = Path(logged[0][4].split("=", 1)[1])
    assert gitcfg.is_file() and "directory = *" in gitcfg.read_text()
    assert logged[0][5] == "LEAK_PYTEST=unset"
    assert logged[0][6] == "LEAK_GRADLE=unset"
    assert logged[0][7] == "LEAK_RO=unset"
    assert logged[0][8] == "LEAK_USER=unset:unset:unset:unset"
