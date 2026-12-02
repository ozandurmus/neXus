#!/usr/bin/env python3
"""Host side of the per-lane security scan (tools/security/lane_diff_scan.sh; PO 2026-12-02 01:10).

  lane_scan_host.py --config ~/.config/nexus/security.json --rules ~/.config/nexus/security-rules --stdin-tar

stdin is a tar of the files one lane added or modified (plus its .gitleaks.toml and security/baseline.yaml). They are
scanned exactly as the deploy gate scans a source tree (security_scan.sh `semgrep` and `gitleaks` stages): the same
mirrored, digest-pinned scanner images from the host configuration, the same offline Semgrep rule packs, gitleaks with
the tree's own .gitleaks.toml, the tree's security/baseline.yaml acceptances, and the summary's blocking rule (an
unaccepted HIGH, CRITICAL or UNKNOWN finding). One short-lived pod in ui2-security runs both scanners, hardened like the
gate's Job (no service-account token, non-root, read-only root, no DNS); it is deleted on every way out.

Prints one JSON line {"status": "PASS"|"FAIL"|"ERROR", "files": n, "counts": {...}, "findings": [...]} and exits 0 PASS,
1 FAIL, 2 ERROR, 3 NOT_CONFIGURED. A finding is tool, rule id, severity and `path:line` -- never a source line, a match
or a secret value (gitleaks runs with --redact=100 and its report is projected before anything is printed)."""
from __future__ import annotations

import argparse
from datetime import date
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

import security_summary  # noqa: E402
from security_manifests import LABEL, NS, REGISTRY, SERVICE, container, settings  # noqa: E402

# The deploy gate's offline packs, in security_scan.sh's order (tools/tests/test_lane_harness_gate_list.py pins both).
RULE_PACKS = ("java", "typescript", "owasp-top-ten", "secrets")
BLOCKING = ("HIGH", "CRITICAL", "UNKNOWN")
POD_LABEL = "nexus.lane-scan"
DEADLINE_S = 1200
FINDINGS_CAP = 50


def semgrep_argv() -> list:
    argv = ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--json"]
    for pack in RULE_PACKS:
        argv += ["--config", "/work/rules/%s.yaml" % pack]
    return argv + ["."]


def gitleaks_argv() -> list:
    return ["gitleaks", "dir", "--redact=100", "--report-format=json", "--report-path=/work/gitleaks.json", "."]


def pod_manifest(config: dict, name: str) -> dict:
    """Two idle scanner containers sharing a memory-backed /work; the scans run through `kubectl exec`."""
    settings(config)
    containers = []
    for tool in ("semgrep", "gitleaks"):
        spec = container(config, tool, tool, ["sleep", str(DEADLINE_S)], "lane")
        spec["volumeMounts"] = [dict(name="work", mountPath="/work"), dict(name="tmp", mountPath="/tmp"),
                                dict(name="cache", mountPath="/cache")]
        containers.append(spec)
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": NS, "labels": dict(LABEL, **{POD_LABEL: "1"})},
            "spec": dict(serviceAccountName="security-scanner", automountServiceAccountToken=False,
                         nodeSelector={"kubernetes.io/hostname": config["node_name"]}, restartPolicy="Never",
                         activeDeadlineSeconds=DEADLINE_S,
                         securityContext={"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000, "fsGroup": 1000,
                                          "seccompProfile": {"type": "RuntimeDefault"}},
                         dnsPolicy="None", dnsConfig={"nameservers": ["127.0.0.1"]},
                         hostAliases=[dict(ip=config["registry_ip"], hostnames=[REGISTRY]),
                                      dict(ip=config["service_ip"], hostnames=[SERVICE])],
                         containers=containers,
                         volumes=[dict(name="work", emptyDir={"medium": "Memory", "sizeLimit": "2Gi"}),
                                  dict(name="tmp", emptyDir={"medium": "Memory", "sizeLimit": "1Gi"}),
                                  dict(name="cache", emptyDir={"sizeLimit": "5Gi"})])}


def project(semgrep_report: dict, gitleaks_report: list, accepted: list) -> tuple:
    """(blocking findings, counts). Semgrep through the gate's own projection; gitleaks keeps file, line and rule id only.
    Acceptance is matched the way the gate's summary matches it (tool, rule, location; gitleaks by file)."""
    rows = [(row, row) for row in security_summary.project("semgrep", semgrep_report)]
    if not isinstance(gitleaks_report, list):
        raise ValueError("invalid gitleaks scan")
    for item in gitleaks_report:
        gate_row = security_summary.finding("gitleaks", item["RuleID"], item["File"], "HIGH", item.get("Commit", ""))
        shown = dict(gate_row, location="%s:%s" % (gate_row["location"], int(item.get("StartLine") or 0)))
        rows.append((gate_row, shown))
    blocking = [shown for gate_row, shown in rows
                if gate_row["severity"] in BLOCKING and not security_summary.is_accepted(gate_row, accepted)]
    counts = {"semgrep": sum(1 for r, _ in rows if r["tool"] == "semgrep"),
              "gitleaks": sum(1 for r, _ in rows if r["tool"] == "gitleaks"), "blocking": len(blocking)}
    findings = [{k: row[k] for k in ("tool", "rule", "location", "severity")} for row in blocking]
    return sorted(findings, key=lambda f: (f["location"], f["rule"])), counts


def kubectl(*args: str, data: bytes | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    # The deploy account's own kubeconfig, as hosta_test_run_remote.py does: without it kubectl falls back to the
    # root-only /etc/rancher/k3s/k3s.yaml over ssh and every scan answered "scan pod not created" (2026-12-02, class 30).
    env = dict(os.environ)
    env.setdefault("KUBECONFIG", os.environ.get("NEXUS_SCAN_KUBECONFIG", str(Path.home() / ".kube" / "config")))
    return subprocess.run(["kubectl", "-n", NS, *args], input=data, capture_output=True, timeout=timeout, env=env)


def _checked(result: subprocess.CompletedProcess, what: str) -> bytes:
    if result.returncode != 0:
        raise RuntimeError(what)
    return result.stdout


def _context_tar(source: Path, rules: Path) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        tar.add(str(source), arcname="src")
        for pack in RULE_PACKS:
            tar.add(str(rules / (pack + ".yaml")), arcname="rules/%s.yaml" % pack)
    return buffer.getvalue()


def scan(config: dict, rules: Path, source: Path, kube=kubectl) -> tuple:
    """Run both scanners over `source` in one pod; (semgrep report, gitleaks report). The pod is always deleted."""
    for pack in RULE_PACKS:
        if not (rules / (pack + ".yaml")).is_file():
            raise ValueError("offline Semgrep rule pack missing")
    name = "lane-scan-" + secrets.token_hex(6)
    manifest = pod_manifest(config, name)
    kube("delete", "pod", "-l", POD_LABEL + "=1", "--field-selector=status.phase!=Running,status.phase!=Pending",
         "--ignore-not-found",
         timeout=60)
    try:
        _checked(kube("apply", "-f", "-", data=json.dumps(manifest).encode()), "scan pod not created")
        _checked(kube("wait", "--for=condition=Ready", "pod/" + name, "--timeout=180s", timeout=240), "scan pod not ready")
        _checked(kube("exec", "-i", name, "-c", "semgrep", "--", "sh", "-c",
                      "mkdir -p /work/home && tar --no-same-owner -xf - -C /work", data=_context_tar(source, rules)),
                 "source streaming failed")
        semgrep = kube("exec", name, "-c", "semgrep", "--", "sh", "-c",
                       'cd /work/src && HOME=/work/home XDG_CACHE_HOME=/cache/semgrep exec "$@"', "sh", *semgrep_argv(),
                       timeout=900)
        report = json.loads(_checked(semgrep, "semgrep failed").decode("utf-8"))
        leaks = kube("exec", name, "-c", "gitleaks", "--", "sh", "-c",
                     'cd /work/src && HOME=/work/home "$@" >/dev/null 2>&1; rc=$?; [ "$rc" -le 1 ] || exit 2; '
                     'cat /work/gitleaks.json', "sh", *gitleaks_argv(), timeout=600)
        leak_report = json.loads(_checked(leaks, "gitleaks failed").decode("utf-8") or "[]")
        return report, leak_report
    finally:
        kube("delete", "pod", name, "--ignore-not-found", "--wait=false", timeout=60)


def extract(stream, target: Path) -> int:
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        tar.extractall(target, filter="data")
    return sum(1 for p in target.rglob("*") if p.is_file())


def run(config_path: Path, rules: Path, stream, kube=kubectl, today=None) -> tuple:
    """(exit code, verdict dict)."""
    if not config_path.is_file():
        stream.read()
        return 3, {"status": "NOT_CONFIGURED", "reason": "no security configuration on the host"}
    work = Path(tempfile.mkdtemp(prefix="lane-scan-"))
    try:
        source = work / "src"
        source.mkdir()
        files = extract(stream, source)
        config = settings(json.loads(config_path.read_text()))
        baseline = source / "security" / "baseline.yaml"
        accepted = security_summary.load_baseline(baseline, today or date.today()) if baseline.is_file() else []
        semgrep, leaks = scan(config, rules, source, kube)
        findings, counts = project(semgrep, leaks, accepted)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, tarfile.TarError, subprocess.SubprocessError) as error:
        return 2, {"status": "ERROR", "reason": re.sub(r"[^A-Za-z0-9 ._-]", "_", type(error).__name__ + ": " +
                                                         str(error))[:120]}
    finally:
        shutil.rmtree(work, ignore_errors=True)
    verdict = {"status": "FAIL" if findings else "PASS", "files": files, "counts": counts,
               "findings": findings[:FINDINGS_CAP]}
    if len(findings) > FINDINGS_CAP:
        verdict["more"] = len(findings) - FINDINGS_CAP
    return (1 if findings else 0), verdict


def _terminate(signum, _frame):
    raise SystemExit(128 + signum)


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument("--stdin-tar", action="store_true", required=True)
    args = parser.parse_args(argv)
    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, _terminate)       # unwind through scan()'s finally: the pod is deleted
    code, verdict = run(args.config, args.rules, sys.stdin.buffer)
    print(json.dumps(verdict), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
