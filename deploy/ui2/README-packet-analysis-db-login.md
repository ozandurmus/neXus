# Packet Analysis: its own database login (`ui2_packet_analysis`)

PO 2026-12-15 (Mythos M-02); design: `docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md` §3.1, §4.2 Step 2, §6.4.

`58-packet-analysis-deployment.yaml` mounts Secret `ui2-db-packet-analysis` (keys `user`, `password`, projected to
`app-user` / `app-password`). It no longer mounts `ui2-db` (`ui2_app`, `ui2_migrate`). The role's grants are the
`ui2_packet_analysis` column of `V242`/`V261`/`V363` (`ui2_apply_module_role_grants`); the role cannot read `sessions`,
`local_credentials`, `credentials`, device tables or `audit_log`, and owns or creates nothing. No password is ever
committed: the login and the Secret are made by hand on HOST-A, once, with the steps below.

## Order (create the login BEFORE the release that ships the manifest)

`module_deploy.py` checks for the Secret before it touches `ui2-packet-analysis`. While the Secret is absent the release
leaves the running pod and its manifest alone (`packet-analysis: Secret ui2-db-packet-analysis not present yet ...`, the
module result is reported as unchanged) and every other module rolls as usual. Nothing breaks if the release comes first;
the cutover just waits for the next release of `packet-analysis`.

## Steps on HOST-A (in-cluster database)

1. Create the login and the Secret (as the host's deploy account, from the checked-out tree):

   ```
   python3 tools/delivery/packet_analysis_db_login.py db-login
   ```

   It runs, as `postgres` on the database pod's local socket, `CREATE ROLE ui2_packet_analysis NOLOGIN ...` when the
   role is absent, then `ALTER ROLE ui2_packet_analysis LOGIN PASSWORD '<SCRAM-SHA-256 verifier>' CONNECTION LIMIT 8`
   (the clear password never reaches PostgreSQL, its log or a command line) and `SELECT ui2_apply_module_role_grants()`
   (grants only; a role that does not exist yet is skipped). Then it applies Secret `ui2-db-packet-analysis` in namespace
   `ui2` (`user=ui2_packet_analysis`, `password=<random 32 bytes, url-safe>`). It prints only `written: ui2-db-packet-analysis, role ui2_packet_analysis`.
   The other ten module roles are not touched (they stay `NOLOGIN`, or absent until the next database start creates them).

2. Roll the pod. Either wait for the next ship that includes `packet-analysis` or run the module release by hand
   (`module_deploy.py --targets packet-analysis --image <service digest> --packet-analysis-image <engine digest> --snapshot <dir>`).
   The Deployment strategy is `Recreate`: the module drains, the old pod stops, the new pod starts with the new login.

3. Verify (counts only, no values):

   ```
   kubectl -n ui2 get pod -l app.kubernetes.io/component=packet-analysis      # 1/1 Running
   q() { kubectl -n ui2 exec ui2-db-0 -- sh -c "psql -U \"\${POSTGRES_USER:-\$POSTGRESQL_USER}\" -d ui2 -Atc \"$1\""; }
   q "select count(*) from pg_stat_activity where usename = 'ui2_packet_analysis'"                      # > 0
   q "select count(*) from module_runtime_control where module = 'packet_analysis' and owner_heartbeat_at > now() - interval '60 seconds'"   # 1
   ```

   Run one synthetic Packet Analysis case as `aiview` (create a case, upload a capture, request an analysis) and a retention
   prune; the database log must hold no `42501` (`insufficient_privilege`) line for `ui2_packet_analysis`. Finally confirm
   every `ui2` pod is `1/1`.

4. Rollback: point `secretName` in `58-packet-analysis-deployment.yaml` back to `ui2-db` (keys `app-user`, `app-password`) and release
   `packet-analysis`; or restore the previous image with `module_deploy.py --rollback` (the image only; the manifest is not re-applied).

Rotation (design §3.3): run step 1 again (new password, same role), then restart the pod (`kubectl -n ui2 rollout restart deployment/ui2-packet-analysis`).

## External database

The DBA runs the SQL printed by `python3 tools/delivery/packet_analysis_db_login.py db-login --print-sql` (a verifier only; the
matching clear password is printed once on stderr) and `SELECT ui2_apply_module_role_grants();` as the schema owner. Create
Secret `ui2-db-packet-analysis` by hand from that password with `kubectl -n ui2 create secret generic ui2-db-packet-analysis
--from-literal=user=ui2_packet_analysis --from-file=password=/dev/stdin`. The database ingress policy below does not apply
to an external database (`external-db/README.md`).

# Database ingress policy (`46-database-networkpolicy.yaml`) is applied by the deploy

`run_build.sh` passes `--database-policy` to `module_deploy.py`, which applies `ui2-db-ingress` before any module changes
(only when `statefulset/ui2-db` exists; idempotent). Before it applies, it reads the live pods of `ui2` and refuses
(`BLOCKED: database ingress policy not applied: pods with a database URL are not on its allow list: ...`) when a pod
with a PostgreSQL URL is not admitted, because the policy is allow-only and would cut that pod's database.

Admitted (component label, `app.kubernetes.io/part-of: nexus-ui2`): `service`, `worker`, `backup`, `policy`,
`packet-analysis`, `script-runner`, `migration` (the Flyway bootstrap Job). `configuration`, `compliance`, the advisory
fetch, the e2e Job and the script execution pods hold no database URL and stay out. Other namespaces (`ui2-test`,
`ui2-build`, the preview namespaces) run their own PostgreSQL and are not selected. `kubectl exec ... psql` into
`ui2-db-0` and the pod's own probes never cross the policy.

Rollback: `kubectl -n ui2 delete networkpolicy ui2-db-ingress` (the database is reachable as before at once). A new
database client (a new module pod with a PostgreSQL URL) must be added to the component list in the same change; the
manifest test `test_database_ingress_policy_admits_exactly_the_workloads_with_a_jdbc_url` fails otherwise.
