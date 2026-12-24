#!/usr/bin/env python3
"""Build the Packet Analysis engine image FROM the just-built main image; host-side only.

docs/design/PACKET_ANALYSIS_ENGINE_IMAGE.md. One Kaniko Job in ui2-build, from the deploy's own context claim and
the host's own build-job template (proxy, corporate CA, tolerations), building ui2/Containerfile.packet-analysis
with the main image's digest as its base. Pushed as nexus-ui2-service:<commit12>-pa; prints the pushed digest.

This module also holds what both side image builders share: a build Job that failed on a broken download is started
again (transfer_fault, await_build). standalone_orchestrate.py uses the same closed list for the main image.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e2e"))
import hosta_e2e_image as builds  # noqa: E402 -- same namespace, same Job/digest mechanics as the e2e runner

NAME = "ui2-packet-analysis-image-build"
REGISTRY = "registry.kube-system.svc.cluster.local"
REPOSITORY = REGISTRY + "/nexus-ui2-service"
CONTAINERFILE = "/workspace/ui2/Containerfile.packet-analysis"
TAG_SUFFIX = "-pa"
CACHE_REPO = REGISTRY + "/nexus-ui2-build-cache"
# The tshark compile is the long step (first build only; later builds reuse its cached layers). Kaniko holds the
# compiler, three parallel compile jobs and the snapshot, so the host template's 4 GiB is raised for this Job.
RESOURCES = {"requests": {"cpu": "500m", "memory": "2Gi"}, "limits": {"cpu": "3", "memory": "8Gi"}}
# How often the build Job is looked at (was 10 s: a finished build waited up to 10 s more, 2026-11-23). One read-only
# kubectl get per look.
BUILD_POLL_S = 3
DEADLINE_S = 5400
# Owned by this tool; any template value for them is replaced, never merged.
OWNED = ("--dockerfile=", "--destination=", "--digest-file=", "--cache=", "--cache-ttl=", "--target=",
         "--build-arg=", "--insecure-registry=", "--skip-tls-verify-registry=", "--image-download-retry=")


# A broken download is retried (2026-12-25: three side image builds stopped on one, and each rolled a finished release
# back): the Job is deleted and started again after these waits, inside the unchanged overall deadline.
RETRY_WAITS_S = (15, 45)
# The fixed word the failure text carries when a transfer fault outlasts the retries (shipq3.sh, ship-runner.sh).
TRANSFER_FAULT_WORD = "IMAGE_TRANSFER_FAULT"
# Only Kaniko's own closing error line is judged: the same words in the output of a RUN step are that step's failure.
FATAL_MARKS = ("error building image:", "error pushing image:", "error checking push permissions")
# The closed list; the first match names the reason. Anything else (a RUN step, a checksum, a bad digest) is no match.
TRANSFER_FAULTS = (
    ("UNEXPECTED_EOF", r"unexpected EOF"),
    ("CONNECTION_RESET", r"connection reset"),
    ("TLS_HANDSHAKE_TIMEOUT", r"TLS handshake timeout"),
    ("IO_TIMEOUT", r"i/o timeout"),
    ("REGISTRY_HTTP_STATUS", r"unexpected status code (?:429|5\d\d)\b|TOOMANYREQUESTS|\b429 Too Many Requests"
                             r"|\b50(?:0 Internal Server Error|2 Bad Gateway|3 Service Unavailable|4 Gateway Time-?out)"),
    ("REGISTRY_GET", r'error building image: Get "https://'),
)


class TransferFault(RuntimeError):
    """The build still failed on a broken download after its retries."""


def transfer_fault(log_text):
    """The closed reason word when a build log ends on a transfer fault, else None (also for an empty or unread log)."""
    fatal = [line for line in (log_text or "").splitlines() if any(mark in line for mark in FATAL_MARKS)]
    if any("failed to execute command" in line for line in fatal):
        return None
    for reason, pattern in TRANSFER_FAULTS:
        if any(re.search(pattern, line) for line in fatal):
            return reason
    return None


def job_log(name):
    """The end of the failed Job's own log, for transfer_fault only: held in memory, never printed or stored."""
    try:
        return builds.kubectl("logs", "job/" + name, "--tail=40")
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return ""


def await_build(name, image, label, start_build, is_same, poll_s, timeout, sleep, monotonic):
    """Reuse or start the Job `name` and wait for its digest; a transfer fault starts it again (RETRY_WAITS_S)."""
    current = json.loads(builds.kubectl("get", "job", name, "--ignore-not-found", "-o", "json") or "{}")
    if not is_same(current) or "Failed" in builds.conditions(current):
        start_build()
    deadline = monotonic() + timeout
    retries = 0
    while monotonic() < deadline:
        current = json.loads(builds.kubectl("get", "job", name, "-o", "json"))
        if not is_same(current):
            raise RuntimeError(label + " failed or was replaced")
        if "Failed" in builds.conditions(current):
            reason = transfer_fault(job_log(name))
            if reason is None:
                raise RuntimeError(label + " failed or was replaced")
            if retries == len(RETRY_WAITS_S) or monotonic() + RETRY_WAITS_S[retries] >= deadline:
                raise TransferFault(TRANSFER_FAULT_WORD)
            print("IMAGE BUILD RETRY %s %d %s" % (image, retries + 1, reason), file=sys.stderr, flush=True)
            sleep(RETRY_WAITS_S[retries])
            retries += 1
            start_build()  # deletes the failed Job and waits for it to be gone, then creates it again
            continue
        if "Complete" in builds.conditions(current):
            digest = builds.job_digest(current, name)
            if digest:
                return digest
            # Job completion can precede the pod termination message becoming visible.
        sleep(poll_s)
    raise RuntimeError(label + " timed out")


def service_image(value):
    if not re.fullmatch(re.escape(REPOSITORY) + r"@sha256:[a-f0-9]{64}", value or ""):
        raise ValueError("the base must be the main image by digest")
    return value


def builder_args(template_args, commit, base):
    args = [a for a in template_args if not a.startswith(OWNED)]
    if not any(a.startswith("--cache-repo=") for a in args):
        args.append("--cache-repo=" + CACHE_REPO)
    return args + [
        "--dockerfile=" + CONTAINERFILE,
        "--destination=" + REPOSITORY + ":" + commit[:12] + TAG_SUFFIX,
        "--build-arg=SERVICE_IMAGE=" + base,
        # Kaniko RUN steps (dnf, curl) see the build proxy only through the predefined proxy build args; the template's
        # own --build-arg values are dropped above. Without them the build went direct and failed once direct HTTPS
        # egress from HOST-A stopped verifying (2026-12-13; D20261214-02/-03/-08 rolled back).
        "--build-arg=HTTP_PROXY", "--build-arg=HTTPS_PROXY", "--build-arg=NO_PROXY",
        # The base is pulled from the in-cluster registry (plain HTTP), as the push already is.
        "--insecure-registry=" + REGISTRY,
        "--skip-tls-verify-registry=" + REGISTRY,
        # Pinned inputs only, so cached layers stay valid; the tshark stage is rebuilt only when it changes.
        "--cache=true",
        "--cache-ttl=2160h",
        "--image-download-retry=5",
        "--digest-file=/dev/termination-log",
    ]


def start(commit, repo, base):
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("invalid commit")
    service_image(base)
    context = json.loads(builds.kubectl("get", "configmap", "ui2-build-config", "-o", "json"))["data"]
    if context.get("commit") != commit:
        raise ValueError("build context does not match the deploy")
    # Inherit the actual host proxy and corp-ca setup; no private literals in generated source.
    job = json.loads(builds.kubectl("create", "--dry-run=client", "-f", str(Path.home() / "build-job-proxy.yaml"),
                                    "-o", "json"))
    job["metadata"] = dict(name=NAME, namespace="ui2-build",
                           annotations={"nexus/commit": commit, "nexus/service-image": base})
    job["spec"]["activeDeadlineSeconds"] = DEADLINE_S
    job["spec"]["backoffLimit"] = 0
    pod = job["spec"]["template"]
    pod["metadata"] = dict(labels={"app.kubernetes.io/part-of": "nexus-ui2",
                                   "app.kubernetes.io/component": "packet-analysis-image-build"})
    builder = pod["spec"]["containers"][0]
    builder["args"] = builder_args(builder.get("args", []), commit, base)
    builder["resources"] = RESOURCES
    builder["terminationMessagePath"] = "/dev/termination-log"
    builder["terminationMessagePolicy"] = "File"
    # Freeze the tag too: a later ConfigMap update cannot retag this build.
    builder["env"] = [e for e in builder.get("env", []) if e["name"] != "UI2_IMAGE_TAG"] + [
        dict(name="UI2_IMAGE_TAG", value=commit[:12])]
    builds.kubectl("delete", "job", NAME, "--ignore-not-found", "--wait=true")
    builds.kubectl("create", "-f", "-", input=json.dumps(job))


def same_build(job, commit, base):
    return builds.matching(job, commit) and job["metadata"].get("annotations", {}).get("nexus/service-image") == base


def build(commit, repo, base, timeout=DEADLINE_S, sleep=time.sleep, monotonic=time.monotonic):
    """Reuse a fresh successful build of exactly this commit and base, else build; return the pushed digest."""
    service_image(base)
    return await_build(NAME, "packet-analysis", "packet analysis image build",
                       lambda: start(commit, repo, base), lambda job: same_build(job, commit, base),
                       BUILD_POLL_S, timeout, sleep, monotonic)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("action", choices=("build",))
    p.add_argument("--commit", required=True)
    p.add_argument("--service-image", required=True, help="the main image, " + REPOSITORY + "@sha256:<digest>")
    p.add_argument("--repo", type=Path, default=Path("/opt/nexus"))
    args = p.parse_args()
    try:
        print(REPOSITORY + "@" + build(args.commit, args.repo, args.service_image))
    except TransferFault:
        sys.exit("PACKET ANALYSIS IMAGE: build failed (" + TRANSFER_FAULT_WORD + "); details withheld "
                 "(kubectl -n ui2-build logs job/" + NAME + ")")
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        sys.exit("PACKET ANALYSIS IMAGE: build failed or unavailable; details withheld "
                 "(kubectl -n ui2-build logs job/" + NAME + ")")
