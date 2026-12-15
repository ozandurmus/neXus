#!/usr/bin/env python3
"""Create the Packet Analysis pod's own database login on HOST-A; host-side only.

PO 2026-12-15 (Mythos M-02), docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md section 4.2 Step 2 and
deploy/ui2/README-packet-analysis-db-login.md. The role's table, sequence and function grants already exist (V242, V261,
V363: ui2_apply_module_role_grants); this tool only gives the role a way to log in and hands the credential to the pod.

  db-login  creates the database role ui2_packet_analysis (NOLOGIN first if absent), gives it LOGIN with a new random
            password sent only as a SCRAM-SHA-256 verifier (the clear password never reaches PostgreSQL, its logs or any
            command line) and a connection limit, applies the module grants (ui2_apply_module_role_grants, guarded by
            to_regprocedure), and writes Secret ui2-db-packet-analysis (keys user, password). Run as postgres on the
            database pod's local socket, because ui2_migrate has NOCREATEROLE on production clusters. Re-running rotates
            the password; restart ui2-packet-analysis afterwards (design section 3.3: one rollout restart).

Every secret value travels on stdin (kubectl apply -f -, psql reading SQL from stdin); nothing is printed but the names
of what was written. External database: the DBA runs the SQL of `db-login --print-sql` (verifier only) and the Secret is
created from the printed password by hand.

Order: create the login BEFORE the release that ships the manifest. module_deploy.py leaves ui2-packet-analysis on its
running manifest while Secret ui2-db-packet-analysis is absent, so a release that comes first only postpones the cutover.
"""
import argparse
import base64
import json
import secrets
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from script_runner_db_login import run, scram_verifier  # noqa: E402  (the shared SCRAM and subprocess helpers)

ROLE = "ui2_packet_analysis"
DB_SECRET = "ui2-db-packet-analysis"
NAMESPACE = "ui2"
# The pod's Hikari pool is capped at 4 (58-packet-analysis-deployment.yaml, ui2.db.pool.maximum-pool-size) and the pod
# runs as a single Recreate replica, so a rollout never overlaps two pools. Twice the pool leaves room for the drain.
CONNECTION_LIMIT = 8


def role_sql(verifier):
    if not verifier.startswith("SCRAM-SHA-256$") or "'" in verifier:
        raise ValueError("not a SCRAM verifier")
    return (
        "DO $do$ BEGIN\n"
        "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + ROLE + "') THEN\n"
        "    CREATE ROLE " + ROLE + " NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;\n"
        "  END IF;\n"
        "END $do$;\n"
        "ALTER ROLE " + ROLE + " LOGIN PASSWORD '" + verifier + "' CONNECTION LIMIT " + str(CONNECTION_LIMIT) + ";\n"
        "SELECT CASE WHEN to_regprocedure('ui2_apply_module_role_grants(text)') IS NOT NULL\n"
        "            THEN ui2_apply_module_role_grants() END;\n")


def secret_document(values):
    return json.dumps({
        "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
        "metadata": {"name": DB_SECRET, "namespace": NAMESPACE,
                     "labels": {"app.kubernetes.io/part-of": "nexus-ui2", "app.kubernetes.io/component": "packet-analysis"}},
        "data": {k: base64.b64encode(v.encode("utf-8")).decode("ascii") for k, v in values.items()},
    })


def db_login(runner=subprocess.run, password=None):
    password = password or secrets.token_urlsafe(32)
    run(("kubectl", "-n", NAMESPACE, "exec", "-i", "ui2-db-0", "--", "psql", "-v", "ON_ERROR_STOP=1", "-X", "-q",
         "-U", "postgres", "-d", "ui2"), role_sql(scram_verifier(password)), runner)
    run(("kubectl", "-n", NAMESPACE, "apply", "-f", "-"), secret_document({"user": ROLE, "password": password}), runner)
    return [DB_SECRET, "role " + ROLE]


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
            sys.stderr.write("password for Secret %s (shown once): %s\n" % (DB_SECRET, pw))
        else:
            print("written: " + ", ".join(db_login()))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit("PACKET ANALYSIS CREDENTIALS: " + str(error))
