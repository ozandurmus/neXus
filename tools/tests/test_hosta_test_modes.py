"""Offline checks: all host/cluster commands are replaced with local test doubles."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_help_and_invalid_mode_never_contact_a_host(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("ssh", "scp", "kubectl"):
        path = bin_dir / name
        path.write_text("#!/bin/sh\necho unexpected-contact >&2\nexit 99\n")
        path.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    for script in ("hosta_e2e.sh", "hosta_integration.sh"):
        result = subprocess.run(["bash", str(ROOT / "tools" / ("e2e" if script == "hosta_e2e.sh" else "delivery") / script), "--help"], env=env, capture_output=True, text=True)
        assert result.returncode == 0
        assert "Usage:" in result.stdout
        assert "unexpected-contact" not in result.stderr
    result = subprocess.run(["bash", str(ROOT / "tools/e2e/hosta_e2e.sh")],
                            env={**env, "NEXUS_E2E_MODE": "typo"}, capture_output=True, text=True)
    assert result.returncode == 2
    assert "unexpected-contact" not in result.stderr


def test_nightly_full_and_ephemeral_isolation_manifests():
    job, cron = list(yaml.safe_load_all((ROOT / "deploy/ui2/70-e2e-job.yaml").read_text()))
    env = lambda spec: {v["name"]: v.get("value") for v in spec["containers"][0]["env"]}
    assert env(job["spec"]["template"]["spec"])["NEXUS_E2E_MODE"] == "quick"
    assert env(cron["spec"]["jobTemplate"]["spec"]["template"]["spec"])["NEXUS_E2E_MODE"] == "full"
    assert cron["spec"]["schedule"] == "0 2 * * *"
    database = yaml.safe_load((ROOT / "deploy/ui2-image-build/33-integration-postgres.yaml").read_text())
    spec = database["spec"]["template"]["spec"]
    assert "postgres:16@sha256:" in spec["initContainers"][0]["image"]
    assert not spec["automountServiceAccountToken"]
    # Only the dependency cache survives; database and checkout remain per-run.
    persistent = [v for v in spec["volumes"] if "persistentVolumeClaim" in v]
    assert persistent == [{"name": "gradle-cache", "persistentVolumeClaim": {
        "claimName": "ui2-integration-gradle-cache"}}]
    for name in ("data", "workspace", "socket", "tmp", "home", "gradle-home", "runner-tmp"):
        assert next(v for v in spec["volumes"] if v["name"] == name)["emptyDir"] == {}


@pytest.mark.parametrize("failure", ["", "setup", "apply", "archive", "gradle", "skipped", "missing", "duplicate", "inconsistent", "cleanup"])
def test_integration_cleanup_and_fail_closed_result(tmp_path, failure):
    checkout = tmp_path / "checkout"
    (checkout / "tools" / "delivery").mkdir(parents=True)
    for name in ("hosta_integration.sh", "hosta_integration_remote.py", "hosta_ssh.sh"):
        shutil.copyfile(ROOT / "tools" / "delivery" / name, checkout / "tools" / "delivery" / name)
    config = tmp_path / "home/.config/nexus"
    config.mkdir(parents=True)
    (config / "hosta").write_text("synthetic-host\n")
    remote = tmp_path / "remote home"
    (remote / "nexus/project").mkdir(parents=True)
    (remote / "nexus/project/deploy_info.json").write_text('{"commit":"synthetic-commit"}')
    build = {"spec": {"template": {"spec": {"containers": [{"env": [
        {"name": "HTTP_PROXY", "value": "http://192.0.2.10:8080"},
        {"name": "HTTPS_PROXY", "value": "http://192.0.2.10:8080"},
        {"name": "GRADLE_OPTS", "value": "-Dhttp.proxyHost=192.0.2.10 -Dhttp.proxyPort=8080"}]}]}}}}
    (remote / "build-job-proxy.yaml").write_text(yaml.safe_dump(build))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stubs = {
        "ssh": r'''#!/usr/bin/env python3
import os,sys
assert '-L' not in sys.argv and 'synthetic-host' in sys.argv
assert 'export KUBECONFIG=$HOME/.kube/config;' in sys.argv[-1]
os.execve('/bin/sh', ['sh','-c',sys.argv[-1]], {**os.environ, 'HOME':os.environ['TEST_REMOTE_HOME']})
''',
        "git": r'''#!/usr/bin/env python3
import os,sys
from pathlib import Path
if sys.argv[1]=='rev-parse': print('synthetic-commit')
elif sys.argv[1]=='show': print(Path(os.environ['TEST_MANIFEST']).read_text())
elif sys.argv[1]=='archive':
    assert sys.argv[2:] == ['synthetic-commit','ui2','docs/operations/sql','tools/delivery/integration_runner.sh','tools/delivery/IntegrationSummary.java']
    if os.environ['TEST_FAILURE']=='archive': sys.exit(1)
    print('synthetic archive')
else: sys.exit(99)
''',
        "kubectl": r'''#!/usr/bin/env python3
import json,os,sys
from pathlib import Path
import yaml
args=sys.argv[1:]; failure=os.environ['TEST_FAILURE']
assert os.environ['KUBECONFIG']==str(Path.home()/'.kube/config')
assert 'port-forward' not in args
with open(os.environ['TEST_CALLS'],'a') as f: f.write(' '.join(args)+'\n')
if 'create' in args and 'secret' in args:
    value=sys.stdin.read(); assert len(value)==48 and value not in ' '.join(args)
    if failure=='setup': sys.exit(1)
elif '--dry-run=client' in args:
    src=args[args.index('-f')+1]
    print(json.dumps(yaml.safe_load(sys.stdin.read() if src=='-' else Path(src).read_text())))
elif 'apply' in args:
    doc=json.load(sys.stdin)
    if doc['kind']=='NetworkPolicy':
        assert doc['spec']['ingress']==[]
        assert doc['spec']['egress'][0]['to']==[{'ipBlock':{'cidr':'192.0.2.10/32'}}]
        assert doc['spec']['egress'][-1]['ports']==[{'protocol':p,'port':53} for p in ('UDP','TCP')]
    else:
        assert any(e['name']=='GRADLE_OPTS' for e in doc['spec']['template']['spec']['containers'][0]['env'])
    if failure=='apply': sys.exit(1)
elif 'get' in args:
    if 'pods' in args: print(json.dumps({'items':[{'metadata':{'name':'synthetic-pod'},'status':{'containerStatuses':[{'name':'runner','state':{'running':{}}}]}}]}))
    else: print(json.dumps({'status':{'conditions':[{'type':'Failed' if failure in ('gradle','skipped','missing','inconsistent') else 'Complete','status':'True'}]}}))
elif 'exec' in args:
    if '-i' in args: assert sys.stdin.read()=='synthetic archive\n'
elif 'logs' in args:
    if failure=='missing': print('INTEGRATION: ERROR (missing reports)')
    elif failure in ('gradle','skipped'): print('INTEGRATION: FAIL (tests=3; failures=1; errors=0; skipped=0)\nFAILED SyntheticTest.example')
    else: print('INTEGRATION: PASS (tests=3; skipped=0)')
    if failure=='duplicate': print('INTEGRATION: PASS (tests=3; skipped=0)')
    print('raw diagnostics must never be shown')
elif 'delete' in args and failure=='cleanup': sys.exit(1)
'''}
    for name, text in stubs.items():
        path = bin_dir / name
        path.write_text(text)
        path.chmod(0o755)
    calls = tmp_path / "calls"
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "HOME": str(tmp_path / "home"),
           "TEST_REMOTE_HOME": str(remote), "NEXUS_HOST_TREE": str(remote / "nexus"), "TEST_CALLS": str(calls), "TEST_FAILURE": failure,
           "TEST_MANIFEST": str(ROOT / "deploy/ui2-image-build/33-integration-postgres.yaml")}
    result = subprocess.run(["bash", str(checkout / "tools/delivery/hosta_integration.sh")], env=env,
                            capture_output=True, text=True, timeout=180)
    assert result.returncode == (0 if not failure else 1 if failure in ("gradle", "skipped") else 2), result.stdout
    assert ("INTEGRATION: PASS" in result.stdout) == (failure == "")
    assert "raw diagnostics" not in result.stdout
    assert result.stderr == ""
    assert "delete job,networkpolicy,secret ui2-integration-" in calls.read_text()


def test_integration_runner_has_no_forwarding_or_local_gradle():
    source = (ROOT / "tools/delivery/hosta_integration.sh").read_text()
    assert "trap cleanup EXIT" in source
    for forbidden in ("-L", "port-forward", "mkfifo", "./gradlew"):
        assert forbidden not in source
    for line in source.splitlines():
        if " kubectl " in line or "python3 - $run" in line:
            assert "export KUBECONFIG=\\$HOME/.kube/config;" in line


@pytest.mark.parametrize("kind,expected", [("pass",0),("failure",1),("skipped",1),("missing",2),("malformed",2),("gradle",1)])
def test_junit_summary_is_bounded_and_sanitized(tmp_path, kind, expected):
    if kind != "missing":
        cases = ''.join(f'<testcase classname="example.SyntheticTest" name="test{i}()"><failure message="synthetic detail 192.0.2.10 synthetic.invalid&#10;withheld second line"/></testcase>' for i in range(45)) if kind == "failure" else ''
        xml = f'<testsuite tests="45" failures="{45 if kind == "failure" else 0}" errors="0" skipped="{1 if kind == "skipped" else 0}">{cases}</testsuite>'
        (tmp_path / "TEST-synthetic.xml").write_text('invalid' if kind == "malformed" else xml)
    result = subprocess.run(["java", str(ROOT / "tools/delivery/IntegrationSummary.java"), "1" if kind == "gradle" else "0", str(tmp_path)], capture_output=True, text=True)
    assert result.returncode == expected, result.stderr
    assert result.stdout.count("INTEGRATION:") == 1
    for raw in ("192.0.2.10", "synthetic.invalid", "withheld second line"):
        assert raw not in result.stdout
    if kind == "failure":
        assert "Exception: synthetic detail <ip> <host>" in result.stdout
    assert sum(line.startswith("FAILED ") for line in result.stdout.splitlines()) == (40 if kind == "failure" else 0)


@pytest.fixture(scope="module")
def synthetic_ca_store(tmp_path_factory):
    # macOS ships a /usr/bin/keytool stub that fails without an installed JDK; CI has one.
    probe = subprocess.run(["keytool", "-help"], capture_output=True) if shutil.which("keytool") else None
    if probe is None or probe.returncode != 0:
        pytest.skip("no usable JDK keytool on this machine")
    directory = tmp_path_factory.mktemp("synthetic-ca")
    for name in ("existing", "added"):
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(directory / f"{name}.key"),
            "-out", str(directory / f"{name}.pem"), "-days", "1",
            "-subj", f"/CN=synthetic-{name}.invalid",
        ], check=True, capture_output=True)
    subprocess.run([
        "keytool", "-importcert", "-noprompt", "-storetype", "JKS",
        "-keystore", str(directory / "cacerts"), "-storepass", "changeit",
        "-alias", "existing", "-file", str(directory / "existing.pem"),
    ], check=True, capture_output=True)
    return directory


@pytest.mark.parametrize("failure", ["", "unreadable", "empty", "malformed"])
def test_runner_ca_import_skips_duplicates_and_validates_store(tmp_path, synthetic_ca_store, failure):
    java_home = tmp_path / "jdk"
    store = java_home / "lib/security/cacerts"
    store.parent.mkdir(parents=True)
    shutil.copyfile(synthetic_ca_store / "cacerts", store)
    bundles = tmp_path / "corp-ca"
    bundles.mkdir()
    # A duplicate is first, with a new anchor later in a 150-certificate bundle.
    existing = (synthetic_ca_store / "existing.pem").read_text()
    added = (synthetic_ca_store / "added.pem").read_text()
    bundle = bundles / "bundle.crt"
    bundle.write_text(existing * 149 + added)
    if failure == "unreadable":
        store.write_text("invalid store")
    elif failure == "empty":
        subprocess.run([
            "keytool", "-delete", "-keystore", str(store), "-storepass", "changeit",
            "-alias", "existing",
        ], check=True, capture_output=True)
        bundle.unlink()
    elif failure == "malformed":
        bundle.write_text("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n")
    # Execute the real setup under its set -e/ERR trap, without reaching Gradle.
    setup = (ROOT / "tools/delivery/integration_runner.sh").read_text().split("export JAVA_TOOL_OPTIONS=", 1)[0]
    # Redirect /tmp/ first: pytest's tmp_path itself lives under /tmp/ on Linux, so a later
    # /tmp/ replacement would also rewrite the paths inserted for cd and the CA bundles.
    setup = setup.replace("/tmp/", f"{tmp_path}/")
    setup = setup.replace("cd /workspace/ui2", f'cd "{tmp_path}"').replace("/run/corp-ca", str(bundles))
    setup += ":\n"  # Keep bash from exec-optimizing the final command past the ERR trap.
    env = {**os.environ, "JAVA_HOME": str(java_home), "GRADLE_USER_HOME": str(tmp_path / "gradle")}
    result = subprocess.run(["bash", "-c", setup], env=env, capture_output=True, text=True, timeout=60)
    assert result.stderr == ""
    if failure:
        assert result.returncode == 2
        assert result.stdout == "INTEGRATION: ERROR (runner/setup failed; raw output withheld)\n"
    else:
        assert result.returncode == 0
        assert result.stdout == "CA import: imported=1; skipped=149\n"
        # Reuse the output as input: both original and added roots survive, all skip.
        shutil.copyfile(tmp_path / "cacerts", store)
        result = subprocess.run(["bash", "-c", setup], env=env, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0
        assert result.stdout == "CA import: imported=0; skipped=150\n"
        assert result.stderr == ""

def test_compatibility_entrypoints_preserve_arguments_exit_and_cwd(tmp_path):
    """Exercise only synthetic targets; no delivery/host operation is invoked."""
    import shutil
    import subprocess
    import sys

    wrappers = {
        "scripts/standalone_orchestrate.py": "tools/delivery/standalone_orchestrate.py",
        "scripts/repository_privacy_check.py": "tools/privacy/repository_privacy_check.py",
        "scripts/hosta_deploy.sh": "tools/delivery/hosta_deploy.sh",
        "scripts/hosta_e2e.sh": "tools/e2e/hosta_e2e.sh",
    }
    checkout = tmp_path / "synthetic checkout"
    elsewhere = tmp_path / "unrelated cwd"
    elsewhere.mkdir()
    for old, new in wrappers.items():
        source, target = checkout / old, checkout / new
        source.parent.mkdir(parents=True, exist_ok=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / old, source)
        if source.suffix == ".py":
            runner = sys.executable
            target.write_text("import sys\nprint('\\n'.join(sys.argv[1:]))\nprint('synthetic stderr', file=sys.stderr)\nsys.exit(23)\n")
        else:
            runner = "bash"
            target.write_text('printf "%s\\n" "$@"\nprintf "synthetic stderr\\n" >&2\nexit 23\n')
        for cwd in (checkout, elsewhere):
            result = subprocess.run([runner, str(source), "two words", "--flag=value"],
                                    cwd=cwd, capture_output=True, text=True, timeout=10)
            assert result.returncode == 23
            assert result.stdout == "two words\n--flag=value\n"
            assert result.stderr == "synthetic stderr\n"
