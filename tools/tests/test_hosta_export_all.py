"""hosta_export_all.sh exports the ui2 Secrets and ConfigMaps, and from ui2-build only a NAMED list of Secrets."""
import os, re, stat, subprocess, textwrap
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "hosta_export_all.sh"

STUB = textwrap.dedent("""\
    #!/bin/sh
    echo "$*" >> "$STUB_LOG"
    case "$*" in
      *"-n ui2 get pods"*) ;;
      *"pg_restore --list"*) echo "1; TABLE DATA public t u" ;;
      *"-n ui2-build get secrets"*) printf 'build-reg\nbuild-tok\nbuild-named\n' ;;
      *"-n ui2-build get secret build-missing"*) exit 1 ;;
      *"-n ui2 get secrets"*) printf 'ui2-main\n' ;;
      *"get secret "*) echo "data: {k: SECRETVALUE}" ;;
      *"get configmaps"*) echo "items: []" ;;
    esac
""")


def remote_part_until_step3(build_secrets=None):
    text = SCRIPT.read_text()
    body = text.split("<<'REMOTE'\n", 1)[1].split("\nREMOTE", 1)[0]
    body = body.split('echo "3/6', 1)[0]
    if build_secrets is not None:
        assert "\nBUILD_SECRETS=()\n" in body, "the named list is one assignment line"
        body = body.replace("\nBUILD_SECRETS=()\n", "\nBUILD_SECRETS=(" + " ".join(build_secrets) + ")\n")
    return body


def run(tmp_path, build_secrets=None):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    k = bindir / "kubectl"
    k.write_text(STUB)
    k.chmod(0o755)
    log = tmp_path / "calls.log"
    dest = tmp_path / "out"
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_LOG": str(log), "DIR": str(dest)}
    r = subprocess.run(["bash", "-c", remote_part_until_step3(build_secrets)], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r, log.read_text(), dest


def test_the_shipped_list_is_empty_and_no_build_secret_is_listed_or_exported(tmp_path):
    r, calls, dest = run(tmp_path)
    assert "-n ui2-build get secret" not in calls, "the namespace's Secrets are never listed or read"
    assert not list((dest / "secrets/build").iterdir())
    assert (dest / "secrets/ui2-main.yaml").is_file()
    assert stat.S_IMODE((dest / "secrets/ui2-main.yaml").stat().st_mode) == 0o600
    assert "-n ui2-build get configmaps" in calls
    assert (dest / "configmaps-build.yaml").is_file()
    assert stat.S_IMODE((dest / "secrets/build").stat().st_mode) == 0o700
    assert "SECRETVALUE" not in r.stdout + r.stderr
    assert re.search(r"1 secrets \(\s*0 from ui2-build\)", r.stdout)


def test_only_the_named_build_secrets_are_exported_and_a_missing_one_only_warns(tmp_path):
    r, calls, dest = run(tmp_path, ["build-named", "build-missing"])
    assert "-n ui2-build get secrets" not in calls, "no listing: others are never read"
    assert "-n ui2-build get secret build-named" in calls
    assert sorted(p.name for p in (dest / "secrets/build").iterdir()) == ["build-named.yaml"]
    assert stat.S_IMODE((dest / "secrets/build/build-named.yaml").stat().st_mode) == 0o600
    assert "WARNING: ui2-build Secret 'build-missing'" in r.stdout
    assert "build-reg" not in calls and "build-tok" not in calls
    assert "SECRETVALUE" not in r.stdout + r.stderr
    assert re.search(r"2 secrets \(\s*1 from ui2-build\)", r.stdout)


# --- platform backup script, recovery design step S1 (section 7.1) ---
PB_SCRIPT = Path(__file__).resolve().parents[2] / "deploy" / "hosta" / "nexus-platform-backup.sh"
PB_TEXT = PB_SCRIPT.read_text(encoding="utf-8")
PB_SECRETS = ["ui2-db", "ui2-credential-store-key", "ui2-role-binding-key", "ui2-artefact-store-key",
              "ui2-hostname-fingerprint-key", "ui2-privacy-hmac-key"]


def test_pb_script_is_valid_bash():
    subprocess.run(["bash", "-n", str(PB_SCRIPT)], check=True)


def test_pb_fail_closed_and_private_work_dir():
    assert "set -euo pipefail" in PB_TEXT and "umask 077" in PB_TEXT
    assert "trap 'rm -rf \"$W\"' EXIT" in PB_TEXT


def test_pb_globals_dump_included():
    assert "pg_dumpall" in PB_TEXT and "--globals-only" in PB_TEXT


def test_pb_dump_verified_before_encryption():
    assert PB_TEXT.index("pg_restore --list") < PB_TEXT.index("age -R")
    assert "TABLE DATA" in PB_TEXT and "exit 1" in PB_TEXT


def test_pb_all_six_secrets_exported_inside_the_archive():
    for name in PB_SECRETS:
        assert name in PB_TEXT
    assert '"$W/secrets' in PB_TEXT


def test_pb_ssh_host_keys_and_k3s_manifests_included():
    assert "/etc/ssh/ssh_host_" in PB_TEXT
    assert '"$K3S/manifests"' in PB_TEXT


def test_pb_only_recipients_file_never_an_identity_and_no_secret_echo():
    assert "/etc/nexus/backup/age-recipient.txt" in PB_TEXT
    assert not re.search(r"age\s+(-d|--decrypt)|-i\s+\S*identity|age-identity", PB_TEXT)
    for line in PB_TEXT.splitlines():
        if line.lstrip().startswith("echo") and "backup aborted" not in line:
            assert "secret" not in line.lower() or "$S" not in line


# --- platform backup script run end to end with stubs: the dump, its check, the archive ---
PB_KUBECTL = textwrap.dedent("""\
    #!/bin/bash
    echo "$*" >> "$STUB_LOG"
    case "$*" in
      *pg_dumpall*) echo "CREATE ROLE synthetic;" ;;
      *"pg_restore --list"*) exec sh -c "${@: -1}" ;;
      *"exec ui2-db-0"*pg_dump*) exec sh -c "${@: -1}" ;;
      *"get secret "*) echo "data: {}" ;;
    esac
""")
PB_PG_DUMP = textwrap.dedent("""\
    #!/bin/bash
    case "$DUMP_MODE" in
      good) printf 'PGDMP-toc\\n'; head -c 70000000 /dev/zero ;;
      empty) ;;
      junk) echo "not a dump" ;;
      nodata) echo "PGDMP-schema-only" ;;
      fail) printf 'PGDMP-toc\\n'; echo "pg_dump: error: synthetic" >&2; exit 1 ;;
    esac
""")
# Reads only the first line, like the real one reads only the table of contents.
PB_PG_RESTORE = textwrap.dedent("""\
    #!/bin/bash
    read -r first
    case "$first" in
      PGDMP-toc) echo "1; 0 1 TABLE DATA public t u" ;;
      PGDMP-schema-only) echo "1; 0 1 TABLE public t u" ;;
      *) echo "pg_restore: error: input file does not appear to be a valid archive" >&2; exit 1 ;;
    esac
""")


def run_pb(tmp_path, mode):
    bindir, out, k3s = tmp_path / "bin", tmp_path / "out", tmp_path / "k3s"
    for d in (bindir, out, k3s):
        d.mkdir()
    stubs = {
        "kubectl": PB_KUBECTL, "pg_dump": PB_PG_DUMP, "pg_restore": PB_PG_RESTORE,
        "age": "#!/bin/sh\ncat\n",
        "tar": "#!/bin/sh\necho \"tar $*\" >> \"$STUB_LOG\"\necho archive\n",
        "sqlite3": "#!/bin/sh\n", "cp": "#!/bin/sh\n", "cpio": "#!/bin/sh\ncat >/dev/null\n",
    }
    for name, body in stubs.items():
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    # Only the fixed host paths are redirected; every command line stays as shipped.
    text = PB_TEXT.replace("OUT=/var/backups/nexus; K3S=/var/lib/rancher/k3s/server", f"OUT={out}; K3S={k3s}")
    text = text.replace("cd /etc/nexus &&", f"cd {k3s} &&")
    assert str(out) in text and f"cd {k3s} &&" in text
    log = tmp_path / "calls.log"
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_LOG": str(log), "DUMP_MODE": mode}
    r = subprocess.run(["bash", "-c", text], env=env, capture_output=True, text=True, timeout=120)
    return r, log.read_text(), sorted(p.name for p in out.iterdir())


def test_pb_good_dump_writes_one_archive_without_any_error(tmp_path):
    r, calls, files = run_pb(tmp_path, "good")
    assert r.returncode == 0, r.stderr
    assert r.stderr == ""
    assert len(files) == 1 and re.fullmatch(r"nexus-platform-\d{8}T\d{6}Z\.tar\.gz\.age", files[0])
    assert "-Fc -Z zstd:3" in calls
    assert re.search(r"^tar -C \S+ -cf - \.$", calls, re.M), "tar does not compress; gzip -1 does"


@pytest.mark.parametrize("mode,reason", [
    ("empty", "empty database dump"),
    ("junk", "not readable by pg_restore"),
    ("nodata", "lists no table data"),
    ("fail", "pg_dump: error"),
])
def test_pb_bad_dump_fails_the_run_and_leaves_no_archive(tmp_path, mode, reason):
    r, _, files = run_pb(tmp_path, mode)
    assert r.returncode != 0
    assert reason in r.stderr
    assert files == [], "no archive and the work dir is removed"
