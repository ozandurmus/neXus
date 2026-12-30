# Read-only API account, lane 5: reachable from outside, still switched off

## Status

Delivery note, 2026-12-30. Not an authority. It delivers lane 5 of section 10 of `READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md`
(`FROZEN`). **The product switch "API access" stays off**: every key is refused. It may be switched on only after the three
measurements below are recorded here with the expected answers. This lane measured nothing and did not touch HOST-A.

## What changed

The API port is **8087**.

| File | Change | Who applies it |
|---|---|---|
| `deploy/ui2/50-service-deployment.yaml` | container port `read-api` 8087, `UI2_READ_API_PORT=8087` | the deploy of the service |
| `deploy/ui2/55-service-service.yaml` | Service port `read-api` 8087 on `ui2-service` | **the seat, by hand** |
| `deploy/ui2/56-service-internal.yaml` | 8087 leaves the range open to every pod; only Traefik in `kube-system` may reach it | **the seat, by hand** |
| `deploy/ui2/60-ingress.yaml` | path `/read-api/v1` to that port, under both host rules | **the seat, by hand** |
| `deploy/hosta/traefik-config.yaml` | `externalTrafficPolicy: Local` | **the seat, by hand, only if measurement 1 needs it** |
| `deploy/ui2/openshift/60-route.yaml` | second Route `ui2-read-api`, HTTPS only | nobody now; the corporate platform |

`tools/delivery/module_deploy.py` applies the service's Deployment and not the files 55, 56 and 60, so the ship alone opens
nothing to the outside. Address on HOST-A: `https://<Overwatch name>/read-api/v1/...`.

**For people nothing changes**: the path `/` keeps its rule, port, certificate and redirect. One side effect of `Local`: the sign-in
limit of 10 attempts a minute for each address then counts each person's own address, where today all may share the proxy's.

**Traefik and forwarded headers.** Traefik believes no forwarded header from outside unless `forwardedHeaders.insecure` or
`trustedIPs` is set. Neither is set, and a test keeps it so.

## Steps for the seat, in this order

Run in a checkout of the shipped commit, with `kubectl` on HOST-A. `kubectl diff` first: when it shows more than this lane's change,
stop and look, because these files are applied by hand and the cluster may differ.

```sh
# 1. The policy first: it closes 8087 to the other pods. Best before the ship; harmless while nothing listens there.
kubectl diff -f deploy/ui2/56-service-internal.yaml; kubectl apply -f deploy/ui2/56-service-internal.yaml
# 2. The ship deploys 50-service-deployment.yaml.
# 3. The Service port, then the path.
kubectl diff -f deploy/ui2/55-service-service.yaml; kubectl apply -f deploy/ui2/55-service-service.yaml
kubectl diff -f deploy/ui2/60-ingress.yaml; kubectl apply -f deploy/ui2/60-ingress.yaml
# 4. The checks and measurement 1 below. Only if it answers CLUSTER_ADDRESS: the Traefik file. The copy of the old file must not
#    lie in the manifests directory, k3s applies every file there.
M=/var/lib/rancher/k3s/server/manifests/traefik-config.yaml
sudo cp -p "$M" /root/traefik-config.before-read-api.yaml
sudo diff "$M" deploy/hosta/traefik-config.yaml
sudo cp deploy/hosta/traefik-config.yaml "$M"
kubectl -n kube-system get service traefik -o jsonpath='{.spec.externalTrafficPolicy}{"\n"}'   # Local, after about a minute
```

If the ship ran before step 1, any pod of the cluster could reach 8087 until step 1. It gets no data (switch off); do step 1 at once.

**Step 1 is done** (seat, 2026-12-30 22:22), for port 8087 only. The live policy also lacked this file's older rule that lets the
script runner reach 8086; it does not belong to this lane and was left out, so `kubectl diff` still shows it.

### Checks before the measurements (read-only)

```sh
kubectl -n ui2 get service ui2-service -o jsonpath='{range .spec.ports[*]}{.name}={.port} {end}{"\n"}'
#   expected: http=8080 read-api=8087
kubectl -n ui2 get networkpolicy ui2-service-machine-port \
  -o jsonpath='{range .spec.ingress[0].ports[*]}{.protocol}:{.port}-{.endPort} {end}{"\n"}'
#   expected: TCP:1-8085 TCP:8088-65535 UDP:1-65535
kubectl -n kube-system get pods -l app.kubernetes.io/name=traefik --field-selector=status.phase=Running -o name | wc -l
#   expected: 1. With 0 the policy admits nobody and the API answers 502 or 504: read Traefik's pod labels and report.
kubectl get nodes -o jsonpath='{.items[*].spec.podCIDR}{"\n"}'
#   expected: inside the pod network of k3s (a built-in value of UI2_READ_API_PROXY_NETWORKS), never accepted as a caller
kubectl -n ui2 exec deploy/ui2-worker -- bash -c \
  'for p in 8080 8087; do timeout 3 bash -c "</dev/tcp/ui2-service/$p" 2>/dev/null && echo $p open || echo $p closed; done'
#   expected: 8080 open, 8087 closed: another pod does not reach the API port
echo "SELECT enabled FROM api_access_setting;" | kubectl -n ui2 exec -i ui2-db-0 -- psql -U postgres -d ui2 -At
#   expected: f, the product switch is off
```

People's screens, from a workstation, before step 3 and again after each step; the answers must be the same each time:

```sh
OW='https://<Overwatch name>'      # typed by hand, never written into the repository
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' "$OW/"                       # note it, 200 is usual
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://${OW#https://}/"     # a redirect, 301 or 308
```

## The three measurements of section 4

They need no account and no key: with the switch off the API refuses every request and records the address it saw. Each request
changes nothing but its own row in `api_account_usage`. The marker in `description` finds that row. No address is printed: the
database compares, only the relation comes back. `curl` tells the sender's own address (`%{local_ip}`).

Define once on each sending machine (bash or zsh; `curl` must trust the certificate, never use `-k`):

```sh
OW='https://<Overwatch name>'
ask() { n=$1; shift; curl -sS --noproxy '*' -o /dev/null -w '%{http_code} %{local_ip}\n' "$@" \
  "$OW/read-api/v1/api/v2/ipam/networks?description=measure-$n"; }
```

Read the answer where `kubectl` works; `OWN` is the address that machine printed, typed in and not kept:

```sh
OWN='<address printed by the sending machine>'; N=1
PODS=$(kubectl get nodes -o jsonpath='{.items[0].spec.podCIDR}')   # one node; the proxy's address lies in it
kubectl -n ui2 exec -i ui2-db-0 -- psql -U postgres -d ui2 -At <<SQL
SELECT result, status, CASE
         WHEN client_address IS NULL THEN 'MISSING'
         WHEN client_address <<= '$PODS' THEN 'CLUSTER_ADDRESS'
         WHEN host(client_address) = '$OWN' THEN 'MATCH' ELSE 'MISMATCH' END
FROM api_account_usage WHERE parameters->>'description' = 'measure-$N' ORDER BY occurred_at DESC LIMIT 1;
SQL
```

| | Send | Printed code | Expected row |
|---|---|---|---|
| **1. The allowed server shows its own address** | on the server that will use the API: `ask 1` | `401` | `ACCESS_OFF\|401\|MATCH` |
| **2. Another machine shows that one** | on a second machine with another address: `ask 2`, then the query with its `OWN` and `N=2` | `401` | `ACCESS_OFF\|401\|MATCH` |
| **3. A forged header still shows the sender** | on either machine: `ask 3 -H 'X-Forwarded-For: 203.0.113.77' -H 'X-Real-Ip: 203.0.113.77' -H 'Forwarded: for=203.0.113.77'` | `401` | `ACCESS_OFF\|401\|MATCH` |

Until the Product Owner names the allowed server, measurement 1 can be done from the seat's workstation. That is enough to decide about
the Traefik file. **It must be repeated from the allowed server before the switch is turned on.** After installing the Traefik file,
all three are done again.

What another answer means; the switch stays off in each case:

| Answer | Meaning and next step |
|---|---|
| `CLUSTER_ADDRESS` | The node hides the sender. Install the Traefik file (step 4) and measure again. If it stays so, `Local` does not work on this k3s: roll it back and report; nobody could be let in, and nobody is let in wrongly. |
| `MISMATCH` in 1 or 2 | A device on the way translates addresses (VPN, NAT, a further proxy). The account's list would need that address, and everyone behind it would share it: the Product Owner decides. |
| `MISMATCH` in 3 | The forged address was believed. **Do not switch on**; remove the path (rollback, first line) and report. |
| `MISSING` | No proxy wrote a header: the request did not come through Traefik. |
| no row, printed `401` | The path went to the console, not to the API port: check step 3. |
| printed `429` | More than 10 refusals from that address in 5 minutes. The row is still written and valid. |
| printed `502`, `503`, `504` | The port is not reached, or the request could not be recorded: see the checks above. |

If measurement 1 answers `MATCH` without the Traefik file, that file is not installed, and the `service:` block should leave the
repository with the next change, so that the file and the host say the same.

### Record

| Measurement | Date | Answer |
|---|---|---|
| 1, 2, 3 | not done yet | -- |

## Rolling back

`271b3c53fb` is the commit before this lane.

```sh
# Anything about the API: take the path away. People's rule stays.
git show 271b3c53fb:deploy/ui2/60-ingress.yaml | kubectl apply -f -

# People reach the screens badly after the Traefik step. The first line works at once; without the second k3s may set Local again.
kubectl -n kube-system patch service traefik -p '{"spec":{"externalTrafficPolicy":"Cluster"}}'
sudo cp /root/traefik-config.before-read-api.yaml /var/lib/rancher/k3s/server/manifests/traefik-config.yaml

# The API port itself must close. This RESTARTS the service; the next deploy opens the port again unless the file says "0" too.
kubectl -n ui2 set env deployment/ui2-service UI2_READ_API_PORT=0
```

File 56 stays as it is while the port is open: the old one opens 8087 to every pod. File 55 may stay; without the path nobody uses
it. A release rollback puts back the image and not these files, and the snapshot of a release holds no Ingress and nothing of Traefik.

## OpenShift: prepared, not working yet

The Route alone reaches nothing, because the policy admits k3s's Traefik only. Before use there, three things are read on the platform:

1. The router's namespace: `oc get namespace -l policy-group.network.openshift.io/ingress -o name`. It joins the rule for 8087 in file
   56. If the router uses the host network (`oc -n openshift-ingress-operator get ingresscontroller default -o
   jsonpath='{.status.endpointPublishingStrategy.type}'` answers `HostNetwork`), check in the documentation of that version that a
   namespace rule matches it.
2. The cluster networks: `oc get network.config cluster -o jsonpath='{.status.clusterNetwork[*].cidr} {.status.serviceNetwork[*]}'`.
   They go into `UI2_READ_API_PROXY_NETWORKS`; the built-in values are those of k3s.
3. The three measurements, with these networks in the query. A load balancer in front of the router may hide the sender.

## Tests

`tools/tests/test_ui2_deployment_manifests.py`: one port number from process to Service; exactly one policy rule opens 8087, to Traefik
only, and no other policy selects the service; every other port as open as before; both host rules carry both paths; the console Route
unchanged, the API Route HTTPS only; no trusted forwarded header in Traefik, people's entry unchanged. They prove the files, not the cluster.

## Open points

1. **UNKNOWN until measured**: which address Traefik sees, and whether `Local` is enough on this k3s. Reports of k3s users differ. The
   Traefik pod label is taken from the Helm chart, the version on HOST-A was not read.
2. The host itself can always reach a pod, whatever a policy says (Kubernetes). Who is root on HOST-A can forge an address.
3. Plain HTTP is redirected, but a caller that sends its key over `http://` has already sent it in clear. Its instructions must say `https://`.
4. Idea, not done: the deploy could apply files 55, 56 and 60 itself, as it does with the database policy. It needs a change in
   `tools/delivery/`, outside this lane.

## Sources

Read 2026-12-30: <https://doc.traefik.io/traefik/routing/entrypoints/>, <https://doc.traefik.io/traefik/routing/routers/> (the longer
rule wins), <https://github.com/traefik/traefik-helm-chart> (`_service.tpl`, `_helpers.tpl`),
<https://docs.k3s.io/networking/networking-services>, <https://kubernetes.io/docs/tutorials/services/source-ip/>. The Red Hat pages
could not be opened; the OpenShift facts (`append`, path Routes, the namespace label) come from search summaries.
