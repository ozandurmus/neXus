#!/usr/bin/env python3
"""Create the rule change module's database login on HOST-A; host-side only.

docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md section 2 and deploy/ui2/62-change-deployment.yaml.

  db-login  creates the database role ui2_change (NOLOGIN first if absent), gives it LOGIN with a new random password
            sent only as a SCRAM-SHA-256 verifier (the clear password never reaches PostgreSQL, its logs or any command
            line), applies V462's grants if V462 has already run (ui2_apply_change_role_grants, guarded by
            to_regprocedure), and writes Secret ui2-db-change (keys user, password). Run as postgres on the database
            pod's local socket. Re-running rotates the password; restart ui2-change afterwards.

Order: either way round with the first release that carries V462. Without the Secret, module_deploy.py applies the
ServiceAccount and NetworkPolicy only and defers the Deployment; release `change` again after this tool ran.

Every secret value travels on stdin (kubectl apply -f -, psql reading SQL from stdin); nothing is printed but the
names of what was written. External database: the DBA runs the SQL of `db-login --print-sql` (verifier only).
"""
import argparse
import base64
import json
import secrets
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from script_runner_db_login import NAMESPACE, run, scram_verifier  # noqa: E402

ROLE = "ui2_change"
DB_LOGIN_OBJECT = "ui2-db-change"


def role_sql(verifier):
    if not verifier.startswith("SCRAM-SHA-256$") or "'" in verifier:
        raise ValueError("not a SCRAM verifier")
    return (
        "DO $do$ BEGIN\n"
        "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + ROLE + "') THEN\n"
        "    CREATE ROLE " + ROLE + " NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;\n"
        "  END IF;\n"
        "END $do$;\n"
        "ALTER ROLE " + ROLE + " LOGIN PASSWORD '" + verifier + "';\n"
        "SELECT CASE WHEN to_regprocedure('ui2_apply_change_role_grants(text)') IS NOT NULL\n"
        "            THEN ui2_apply_change_role_grants() END;\n")


def secret_document(name, values):
    return json.dumps({
        "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
        "metadata": {"name": name, "namespace": NAMESPACE,
                     "labels": {"app.kubernetes.io/part-of": "nexus-ui2", "app.kubernetes.io/component": "change"}},
        "data": {k: base64.b64encode(v.encode("utf-8")).decode("ascii") for k, v in values.items()},
    })


def db_login(runner=subprocess.run, password=None):
    password = password or secrets.token_urlsafe(32)
    run(("kubectl", "-n", NAMESPACE, "exec", "-i", "ui2-db-0", "--", "psql", "-v", "ON_ERROR_STOP=1", "-X", "-q",
         "-U", "postgres", "-d", "ui2"), role_sql(scram_verifier(password)), runner)
    run(("kubectl", "-n", NAMESPACE, "apply", "-f", "-"), secret_document(DB_LOGIN_OBJECT, {"user": ROLE, "password": password}),
        runner)
    return [DB_LOGIN_OBJECT, "role " + ROLE]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("db-login",))
    parser.add_argument("--print-sql", action="store_true",
                        help="print the SQL (with a fresh verifier) for an external DBA; writes nothing")
    args = parser.parse_args()
    try:
        if args.print_sql:
            pw = secrets.token_urlsafe(32)
            sys.stdout.write(role_sql(scram_verifier(pw)))
            sys.stderr.write("password for Secret %s (shown once): %s\n" % (DB_LOGIN_OBJECT, pw))
        else:
            print("written: " + ", ".join(db_login()))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit("CHANGE DATABASE LOGIN: " + str(error))
