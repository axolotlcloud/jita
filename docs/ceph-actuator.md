# jita-ceph-actuator: read-only Ceph status

`jita-ceph-actuator` gives jita's Talos provider an authoritative, read-only view of Ceph for node maintenance gates: health checks, flags at every scope, OSD state and CRUSH topology, monitor quorum, the mgr map, per-pool PG states, and the balancer's runtime state. It replaces Prometheus-only views of those facts. It is phase 1b-ceph (Part A) of the node maintenance design.

It is read-only by construction. Its CephX user has command caps for seven read commands on the monitors and nothing else, it has no route to an mgr, and nothing in it can send a Ceph write: no `noout`, no balancer change, no `mgr fail`. It never execs into Pods and never falls back to the toolbox.

- [What it serves](#what-it-serves)
- [The CephX user](#the-cephx-user)
- [API and caller authentication](#api-and-caller-authentication)
- [The provider's side](#the-providers-side)
- [How the maintenance check uses it](#how-the-maintenance-check-uses-it)
- [Deploying](#deploying)
- [Admission and read access](#admission-and-read-access)
- [Tests](#tests)
- [Residual risks](#residual-risks)
- [Where this differs from the design](#where-this-differs-from-the-design)

## What it serves

One polling loop runs the fixed command list at most every 5 seconds, in one authenticated librados session, and keeps the latest result. Requests never start Ceph commands.

| Component | Commands | Served | Consistency |
| --- | --- | --- | --- |
| `health` | `health` with `detail` | Status; each check's code, severity, summary, count, muted flag, and up to 32 detail lines | |
| `monitors` | `status` | Monmap epoch, monitor count, quorum names, election epoch, quorum age, the OSDMap epoch `status` saw | |
| `osdMap` | `osd dump`, then `osd tree` at the dump's epoch | Cluster flags; flags per CRUSH bucket and per device class; each OSD's up/in state and state set (per-OSD flags); CRUSH buckets with children; pools with `pg_num`, size, and min size | The tree is read at exactly the dump's epoch, so both describe one OSDMap |
| `mgrMap` | `mgr dump` | Epoch, availability, active name and GID, standbys. No addresses, modules, or services | |
| `pgs` | `pg dump` | PG map version and stamp, oldest reported epoch, and per-pool PG counts by state string | Served only if `pg_ready` is true and the mgr map read just before and just after is the same map with the same available active mgr |
| `balancer` | `balancer status` | `active`, mode, last optimize start and duration (as Ceph reports them), plan count | Same mgr-map bracket as `pgs`. An observation only |

Every component carries its own `startedAt` and `observedAt` (when its command returned). A component either parsed and validated completely or carries an `error` and no data: missing fields, inconsistent state (an OSD whose `up` disagrees with its state set, a tree that names an unknown child, quorum names that exceed the monmap), duplicate entries, malformed names, output over the size limits, and trailing data all fail the component. There is no fallback to older data or to another source. Components older than 30 seconds lose their data at serving time.

The whole cycle fails, and every component carries an error, if the session's fsid isn't the configured one (see below), if the observer's output is malformed or out of order, or if any command's own timestamps fall outside the observer process's lifetime.

**fsid.** The configured fsid (`--ceph-fsid`) is never given to Ceph. librados bootstraps the monmap from a monitor that passed CephX mutual authentication and takes the session fsid from it, so the session fsid is evidence of which cluster answered. The actuator requires that fsid, the one `status` reports, and the one `osd dump` reports to all equal the configured fsid. In Squid's client the fsid from `ceph.conf` is overwritten by the first monmap received (`MonClient::handle_monmap`), so pinning it there would prove nothing.

**Monitor endpoints** come from `rook-ceph/rook-ceph-mon-endpoints`, read by name each cycle. Only literal IP addresses are accepted, every monitor is dialed on its msgr2 port (3300) in secure mode, and the addresses are locators only: a monitor that can't complete CephX mutual authentication gets no session, and one from another cluster fails the fsid check.

**Bounds.** Connecting and each command are bounded by `--command-timeout` (10s), the observer process by a cycle deadline, its stdout by 64 MiB (larger output fails the cycle, it is never cut), and each served list by fixed limits (`pkg/cephstatus/types.go`). Free text is cleaned of control characters and cut to 512 bytes.

## The CephX user

`client.jita-observe` is declared as a Rook `CephClient` in [`deploy/ceph-actuator/cephclient/cephclient.yaml`](../deploy/ceph-actuator/cephclient/cephclient.yaml):

```
mon: allow command "status",
     allow command "health" with detail=detail,
     allow command "osd dump",
     allow command "osd tree",
     allow command "mgr dump",
     allow command "pg dump",
     allow command "balancer status"
```

- **Command caps only, monitors only.** No `mgr` or `osd` caps. `MonCap` matches the command prefix exactly, so `balancer status detail`, `osd tree-from`, and every write are refused.
- **`health` is the prefix.** Squid's `MonCommands.h` declares `health` with `detail` as a typed argument; a cap for `"health detail"` would match nothing. The grant requires `detail=detail`, so even plain `health` is refused.
- **No mgr session.** The monitors check the caller's caps on `pg dump` and `balancer status` and proxy them to the active mgr themselves. Sending them to the mgr directly would need the `mgrmap` subscription, which Squid's `Monitor::handle_subscribe` grants only with `mon` service read (`allow service mon r`), and that also allows `config dump`, `log last`, `report`, and `sessions`. So the user never connects to an mgr, the Pod needs no egress to mgr Pods, and the mgr's session-cap residual doesn't apply to it.
- **No `config get`.** Nothing in the read-only service uses the balancer's sleep interval.
- **Rook keeps the caps exact.** On every reconcile Rook runs `ceph auth caps` with the declared caps, which replaces all of the user's caps.
- **No key in `rook-ceph`.** `removeSecret: true` keeps Rook from ever writing the key to a Secret. The key is read once by a supervised `client.admin` step and sealed into the actuator's namespace (see [Deploying](#deploying)).

**Rotation.** Declare a second CephClient (for example `jita-observe-2`), seal its key, switch `--ceph-user` and the SealedSecret in one change (the Recreate strategy replaces the Pod), then delete the old CephClient; Rook runs `ceph auth del`. Sessions opened with the old key keep working until they reconnect; for a read-only user that is an accepted residual. A proven session-revocation procedure is required before any write user exists (design §B7).

## API and caller authentication

`GET /v1/status` on port 8443 is the only route; anything else is 404 or 405. TLS 1.3 with a certificate for `jita-ceph-actuator.jita-ceph-actuator.svc` from a dedicated cert-manager CA (`deploy/ceph-actuator/certificates.yaml`); the actuator rereads it when cert-manager renews it. Probes use a separate plaintext port (8081) that serves only `/healthz` and `/readyz` and carries no data.

**Read rule.** A request is served only if all of these hold, checked uncached on every request, with no Lease or claim consulted:

1. A bearer token, sent to TokenReview with exactly the audience `jita-ceph-actuator`; the review must come back authenticated, with no error and exactly that audience.
2. The user is `system:serviceaccount:jita-system:jita-talos-provider`, and `status.user.uid` (where TokenReview carries the ServiceAccount UID) equals the live ServiceAccount's UID.
3. The token is bound to a Pod: the `authentication.kubernetes.io/pod-name` and `pod-uid` extras each hold exactly one value, naming a live, non-deleting, Running Pod with that UID that runs as that ServiceAccount.
4. The Pod's controller is a ReplicaSet whose UID matches the owner reference, which is controlled by the Deployment `jita-talos-provider` with the UID pinned in `--caller-deployment-uid`, and that Deployment is live with that UID.

A token the API server doesn't accept is 401; a valid token for anything else, or any API error while checking the workload, is 403. Requests are rate-limited (5/s, burst 10) and capped at 4 in flight before any TokenReview is sent, so callers can't amplify load on the API server. Tokens are never logged. Responses are capped at 8 MiB and sent with `Cache-Control: no-store`.

Set the API server's audit policy to log `tokenreviews` at `Metadata` level, so review requests are attributed without recording the token:

```yaml
- level: Metadata
  resources:
    - group: authentication.k8s.io
      resources: ["tokenreviews"]
```

## The provider's side

Authentication runs in both directions.

- **The provider proves itself** with a projected token whose audience is `jita-ceph-actuator`, bound to its Pod and rotated by the kubelet. The [`deploy/providers/talos/ceph-status`](../deploy/providers/talos/ceph-status) component adds it, and the client rereads it for every request.
- **The provider confirms the actuator** without trusting anything the response says about itself. [`cephstatus.Client`](../pkg/cephstatus/client.go):
  - dials only `https://`, trusts only the dedicated CA from its own config (`/etc/jita-ceph-actuator/ca.crt`, from the `jita-ceph-actuator-ca` ConfigMap in `jita-system`), checks the certificate names `jita-ceph-actuator.jita-ceph-actuator.svc`, requires TLS 1.3, uses no proxy, and refuses redirects;
  - before and after the request, reads the actuator Deployment and requires its pinned UID, the pinned image digest, one replica with the Recreate strategy, a status no older than its spec, and exactly one Ready, available, updated Pod;
  - decodes strictly (unknown fields fail), requires the schema `jita.axolotl.cloud/ceph-status/v1`, the configured (or plan-frozen) fsid, and a `servedAt` within 30 seconds of its own clock.

Any error means the provider has no evidence, and every gate fed by the actuator is Unknown.

```go
c, err := cephstatus.NewClient(cephstatus.ClientConfig{
	FSID:          frozenFSID,         // from config or the approved plan
	DeploymentUID: actuatorDeploymentUID,
	Image:         "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:…",
}, uncachedReader)
st, err := c.Fetch(ctx)
```

The provider's RBAC (in the component) is `get` on the `jita-ceph-actuator` Deployment by name and `get` on `rook-ceph/rook-ceph-pdbstatemap` by name, which the write phases need.

## How the maintenance check uses it

The read-only maintenance check from #41 is not on `main` yet; it takes these evaluations from [`pkg/cephstatus/evaluate.go`](../pkg/cephstatus/evaluate.go) as a source next to Prometheus. Each takes the consumer's freshness limits, so #41's per-gate limits apply to every component's `observedAt`.

| #41 gate | Evaluation | Rule |
| --- | --- | --- |
| `ceph-noout-scope` (window) | `EvaluateNoout(st, targetHost, true, lim)` | Passes for no `noout`, or `noout` only on the target's CRUSH host bucket. Checks all four places Squid keeps `noout`: cluster flags, every bucket, every device class, and each OSD's state. Fails on any other scope, including a parent bucket of the target or one of the target's own OSDs. Unknown if the target isn't a host bucket in the tree at that epoch, or flags name a bucket or class the tree doesn't have |
| `ceph-flags` (pre-disruption, restored) | `EvaluateNoout(st, targetHost, false, lim)` plus the flag lists | Only `None` passes |
| `ceph-pgs-active`, `ceph-pgs-clean` | `EvaluatePGs(st, wantClean, lim)` | Pools in the PG map must be exactly the pools in the OSD map, each with exactly `pg_num` PGs; otherwise Unknown. A PG counts as active or clean only if every token in its state is on an allowlist, so `stale`, `laggy`, `inconsistent`, and any state a later Ceph adds fail closed. Unknown if the mgr's PG map stamp lags the dump by more than 30 seconds. Cross-check with Prometheus: both must pass, and disagreement is Unknown |
| `ceph-mons` | `EvaluateQuorum(st, lim)` | Every monitor in the monmap is in quorum |
| `ceph-balancer` | `ObserveBalancer(st, lim)` | Stays a manual gate. `active` is added to the gate's message as an observation; it is not proof that no balancer pass is executing or will start, so it never passes the gate (review round 5, Part A §3) |

Nothing in deploying, testing, or using the actuator depends on the balancer being off, on `mgr fail`, or on an attested off window.

## Deploying

`deploy/ceph-actuator` is not part of the base in `deploy/`. An overlay adds the following, in this order.

1. **Admission first.** The two policies in `validatingadmissionpolicy.yaml` carry Argo CD sync wave `-20`. Before anything else syncs, verify them on every API server with an attributed probe, for example for each control-plane endpoint:

   ```sh
   kubectl --server "https://$cp:6443" create namespace jita-ceph-actuator --dry-run=server
   # want: ... ValidatingAdmissionPolicy 'jita-ceph-actuator-writers' ... denied request
   ```

2. **The CephX user.** Apply `deploy/ceph-actuator/cephclient` where Rook is managed. Then, supervised, with `client.admin` (the toolbox or `ceph-toolbox` grant), write the keyring and seal it without it touching disk outside a private temporary file:

   ```sh
   umask 077
   printf '[client.jita-observe]\n\tkey = %s\n' "$(ceph auth get-key client.jita-observe)" > keyring
   kubectl create secret generic jita-ceph-actuator-keyring -n jita-ceph-actuator \
     --from-file=keyring --dry-run=client -o yaml | kubeseal -o yaml > keyring.sealedsecret.yaml
   shred -u keyring
   ```

   Commit only the SealedSecret.

3. **Pins.** The base holds placeholders that fail closed (a zero image digest, a zero fsid, a zero UID). Pin all three:

   ```yaml
   images:
     - name: ghcr.io/axolotlcloud/jita-ceph-actuator
       digest: sha256:…            # from the release notes
   patches:
     - target: {kind: ValidatingAdmissionPolicy, name: jita-ceph-actuator-template}
       patch: |
         - op: replace
           path: /spec/variables/0/expression
           value: "'ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:…'"
     - target: {kind: Deployment, name: jita-ceph-actuator}
       patch: |
         - op: replace
           path: /spec/template/spec/containers/0/args
           value:
             - --ceph-fsid=…          # ceph fsid
             - --caller-deployment-uid=…  # kubectl get deploy -n jita-system jita-talos-provider -o jsonpath='{.metadata.uid}'
   ```

   The image digest must be the same in both places, or no Pod is admitted.

4. **API server egress.** The NetworkPolicy allows ingress only from the provider's Pods on 8443 and egress only to `app=rook-ceph-mon` Pods on 3300. Add API server egress for your CNI: with Cilium, the `deploy/ceph-actuator/cilium` component.

5. **The provider.** Once cert-manager has issued the CA, copy its certificate (not the key) into the provider's own config, and add the `deploy/providers/talos/ceph-status` component to the provider overlay:

   ```sh
   kubectl get secret -n jita-ceph-actuator jita-ceph-actuator-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
   kubectl create configmap jita-ceph-actuator-ca -n jita-system --from-file=ca.crt --dry-run=client -o yaml
   ```

   Rotating the CA means updating that ConfigMap.

6. **Keep the namespace out of meshes and policy engines** that write to Pods: don't enroll it in Istio ambient, and exclude it from Kyverno mutation and generation. The policies would refuse their writes.

7. **The read audit**, below, recorded before approval.

## Admission and read access

`jita-ceph-actuator-writers` allows each write and CONNECT in the namespace only from the identity that legitimately makes it, and denies everything else for everyone, including every `exec`, `attach`, `portforward`, `proxy`, `ephemeralcontainers`, and `resize` request and `services/proxy`. It is scoped by the immutable `kubernetes.io/metadata.name` label, so it never applies elsewhere, and it covers the Namespace object itself so its labels can't be dropped.

| Objects | Writers |
| --- | --- |
| Namespace, Deployment, Service, NetworkPolicy, CiliumNetworkPolicy, the `jita-ceph-actuator` ServiceAccount, Roles and RoleBindings, Issuers and Certificates, SealedSecrets | Argo CD's application controller |
| ReplicaSets | Deployment controller (create, update, delete); ReplicaSet controller (update) |
| Pods | ReplicaSet controller (create, update); Deployment controller (update); anyone may delete or evict |
| `pods/binding` | Scheduler |
| `pods/status` | Kubelets (`system:nodes`), scheduler, pod GC, node and disruption controllers |
| `deployments/status`, `replicasets/status` | Deployment and ReplicaSet controllers |
| `serviceaccounts/token` | Kubelets only |
| EndpointSlices, Endpoints | EndpointSlice and endpoints controllers |
| CiliumEndpoints | Cilium agent; operator may delete |
| Secret `jita-ceph-actuator-keyring` (Opaque) | sealed-secrets controller |
| Secrets `jita-ceph-actuator-ca`, `-tls`, and their temporary keys (Opaque or TLS) | cert-manager |
| CertificateRequests, cert-manager status | cert-manager |
| ConfigMap `kube-root-ca.crt` | Root CA publisher |
| ServiceAccount `default` | ServiceAccount controller |
| Ownership metadata only (finalizers, owner references) | Garbage collector |
| Deletion | Garbage collector, namespace controller |
| Events, LocalSubjectAccessReviews | Anyone |

`jita-ceph-actuator-template` pins what those writers create: the Deployment is `jita-ceph-actuator` with one replica and Recreate; a ReplicaSet has at most one replica and the Deployment as controller; a Pod is created by such a ReplicaSet. Every Pod template runs exactly one container, `actuator`, with the pinned image and its own entrypoint; as the `jita-ceph-actuator` ServiceAccount with no automounted token; non-root, RuntimeDefault seccomp, all capabilities dropped, read-only root filesystem, no privilege escalation; no host namespaces, init or ephemeral containers, runtime class, or resource claims; no environment from Secrets or ConfigMaps; no exec probes or lifecycle hooks; and exactly three volumes, mounted read-only at fixed paths without `subPath`: the keyring Secret, the serving certificate Secret, and a projected API token with the API server's own audience plus `kube-root-ca.crt` and the namespace. In particular the CA key Secret can never be mounted.

The controller identities match the axolotlcloud cluster (Argo CD in `argocd`, cert-manager's chart defaults, sealed-secrets and Cilium in `kube-system`, kube-controller-manager with per-controller ServiceAccounts). Patch them in an overlay if yours differ.

**Reads.** Admission can't deny reads. Before approval, run [`hack/ceph-actuator/rbac-read-audit.sh`](../hack/ceph-actuator/rbac-read-audit.sh), which lists every subject whose RBAC reaches the namespace with `get`, `list`, or `watch` on Secrets or Pods (wildcards and aggregated rules included) or with `impersonate`, and record the result with the approval. Rerun it on every RBAC change.

- **Raw Secret readers** must be trusted: cluster-admin (`system:masters`), Argo CD's application controller, sealed-secrets, cert-manager (it must read the CA and serving Secrets), and kubelets through the Node authorizer for the Secrets their own Pods mount.
- **Pod metadata readers** (the EndpointSlice and endpoints controllers, the scheduler, kube-state-metrics, CNI agents) see the Pod spec, which holds no secret material.
- No jita catalog grant reaches the namespace (it is labelled `jita.axolotl.cloud/protected`), and no non-trusted ClusterRoleBinding to `admin`, `edit`, or `view` may exist. The label is a catalog rule; it doesn't stop standing RBAC, and it can't exclude cluster-scoped `cluster-admin`.

## Tests

| What | Where | Against |
| --- | --- | --- |
| Caps harness: the user created with exactly the declared caps; positive controls through the actuator's own observer, compared with `client.admin`'s `ceph -s`, `osd dump`, and `osd tree` at the same epoch on three runs; EACCES for 40 commands outside the caps (config and config-key, auth, flags at every scope, OSD state, pools, `mgr fail`, `mgr module`, balancer on/off/mode/optimize, `pg repair`, health mutes, `log last`, `report`, plain `health`), each attributed in the monitor's audit log; nothing changed afterwards; a wrong fsid; `noout` at all four scopes; an mgr failover; a hung monitor making results stale and gates Unknown; a down OSD | `TestRealCeph`, `hack/ceph-harness/run.sh` | A real Ceph v19.2.3 cluster (monitor, mgr, three memstore OSDs on three hosts). CI runs it inside the actuator's own base image, `quay.io/ceph/ceph:v19.2.3` pinned by digest, on that image's Python and rados; locally, `nix develop .#ceph-harness -c hack/ceph-harness/run.sh` runs it on nixpkgs' build of the same upstream commit |
| Caller authentication with real TokenReview: the provider Pod without any Lease; the API audience; another audience only; an unbound token; another ServiceAccount; a Pod outside the Deployment, without a controller, with a spoofed owner UID, Pending, deleting, or deleted; a pinned Deployment UID that isn't live; a token from the ServiceAccount's previous UID | `TestCallerAuthentication` | envtest, Kubernetes 1.33 and 1.37 |
| End to end over TLS with the provider client: success; wrong CA; wrong SAN; a URL host other than the pinned name; plaintext URL and plaintext server; redirects; wrong fsid; another Deployment UID or image; an unpinned image; no Ready Pod; 401 for the API audience and 403 for another ServiceAccount through the real server; only `GET /v1/status`; malformed credentials; rate limiting before TokenReview; bounded response with no secret fields | `TestStatusOverAuthenticatedTLS` | envtest, both versions |
| Admission with the shipped manifests: a clean install, certificate renewal, a Recreate roll, garbage collection, and eviction all succeed with the policies active; every other writer is refused; 26 template violations are refused with Pod Security lifted; exec, attach, port-forward, pod and service proxy, and ephemeral containers are refused for an admin, Argo CD, and a kubelet; other namespaces and cluster-scoped writes are untouched | `TestAdmissionPolicies` | envtest, both versions |
| Parsing real Squid output and every fail-closed path; staleness; endpoint parsing; the runner's bounds (timeout, output limit, isolated Python, minimal environment); the observer's commands equal the declared caps | unit tests | Captured v19.2.3 output in `internal/cephactuator/testdata` |

**Not covered by automated tests**, and part of the 1b-ceph exit on the live cluster:

- the image itself running in a Pod with the shipped security context and read-only root filesystem against Rook's monitors (CI runs the harness in the same image, but as root with a writable `/tmp` and a loopback cluster);
- the real kube-controller-manager, Argo CD, cert-manager, and sealed-secrets under the policies (envtest impersonates their identities): a clean install, a real renewal, and a Recreate roll with no overlap of old and new Pods;
- NetworkPolicy enforcement and the Cilium API server rule;
- verifying the policies on each API server with attributed probes;
- status agreeing with `ceph -s`, `osd dump`, and `osd tree` on the production cluster on three runs;
- the `tokenreviews` audit level and the recorded RBAC read audit.

## Residual risks

- **Read access to the key.** Anyone who can read Secrets in `jita-ceph-actuator`, or run code on the actuator's node with kubelet credentials or Talos `os:admin`, can read the read-only key, and with it everything the caps allow. That is the reason for the read audit and the trust list.
- **Sessions outlive rotation.** A session opened with an old key keeps its caps until it reconnects. Accepted for a read-only user.
- **Central config.** librados applies this user's options from the monitors' config database. Every option the observer depends on is set at override level, so central config can't replace it; only `client.admin` can write central config.
- **Kubernetes state used for identity is a snapshot.** The provider's Deployment check brackets the request but isn't atomic with it, and a replacement Pod could start between the two reads only by a Deployment change that the second read catches.

## Where this differs from the design

These follow from Ceph v19.2.3's behavior and the round 5 review, and from this change's instructions.

- **No mgr caps; the monitors proxy the two mgr commands.** The design's mgr caps with direct mgr commands can't work without `allow service mon r` (for the `mgrmap` subscription), which allows `config dump`. The harness shows the monitor path enforces the exact command caps.
- **A Rook `CephClient` with `removeSecret: true`** declares the user and its caps instead of a supervised `ceph auth get-or-create`. The key still never appears in a Secret in `rook-ceph`, and reading it stays a supervised `client.admin` step.
- **The fsid is a flag, verified against the live session,** rather than a `ceph.conf` value, which Squid's client overwrites from the first monmap.
- **The provider confirms the actuator from its Deployment's status** (one `get`), not by reading Pods: exactly one updated, Ready, available replica of the pinned Deployment and image.
- **Anyone may delete or evict the actuator Pod.** It costs availability only, and blocking it would block node drains.
