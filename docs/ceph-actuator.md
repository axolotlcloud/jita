# jita-ceph-actuator: read-only Ceph status

`jita-ceph-actuator` gives jita's Talos provider an authoritative, read-only view of Ceph for node maintenance gates: health checks, flags at every scope, OSD state and CRUSH topology, monitor quorum, the mgr map, per-pool PG states, per-host `osd ok-to-stop` availability, and the balancer's runtime state. It replaces Prometheus-only views of those facts. It is phase 1b-ceph (Part A) of the node maintenance design.

> **Not deployable to production yet.** Design requirement A2 doesn't hold on the cluster today: subjects outside the trust list can read Secrets in the actuator's namespace, which hold both the CephX key and the TLS CA and serving keys. Until A2 holds, or the maintainer explicitly revises it, keep the live overlay unarmed and every gate fed by the actuator Unknown. Running it is also gated on the [rollout gates](#rollout-gates) below.

It is read-only by construction. Its CephX user has command caps for eight read commands on the monitors and nothing else, it has no route to an mgr, and nothing in it can send a Ceph write: no `noout`, no balancer change, no `mgr fail`. It never execs into Pods and never falls back to the toolbox.

- [What it serves](#what-it-serves)
- [The CephX user](#the-cephx-user)
- [API and caller authentication](#api-and-caller-authentication)
- [The provider's side](#the-providers-side)
- [How the maintenance check uses it](#how-the-maintenance-check-uses-it)
- [Guards and revocation](#guards-and-revocation)
- [Deploying](#deploying)
- [Rollout gates](#rollout-gates)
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
| `pgs` | `pg dump` | PG map version and stamp; per pool, PG counts by state string and by acting set, with each acting set's oldest reported epoch | Served only if `pg_ready` is true and the mgr map read just before and just after is the same map with the same available active mgr. Consumers tie each row to the OSDMap (below) |
| `balancer` | `balancer status` | `active`, mode, last optimize start and duration (as Ceph reports them), plan count | Same mgr-map bracket as `pgs`. An observation only |
| `okToStop` | `osd ok-to-stop <host osds>` for each CRUSH host bucket, followed by `osd dump` (`osd-dump-after`) | Per host: observation interval (`startedAt`, `observedAt`), evaluated OSD IDs, Ceph's `ok_to_stop` verdict, OK and not-OK PG counts, up to 32 affected PG IDs, or a per-host error | Same mgr-map bracket as `pgs`, plus `osd-dump-after` requiring the OSDMap epoch to match `osd dump`'s epoch; OSD IDs come from `osd tree` at `osd dump`'s epoch and are strictly validated as non-negative integers; Ceph's echoed OSD list must match exactly |

Every component carries its own `startedAt` and `observedAt` (when its command returned). A component either parsed and validated completely or carries an `error` and no data: missing fields, inconsistent state (an OSD whose `up` disagrees with its state set, a tree that names an unknown child, quorum names that exceed the monmap), duplicate entries, malformed names, output over the size limits, and trailing data all fail the component. There is no fallback to older data or to another source. Components older than 30 seconds lose their data at serving time.

A component without an error carries every one of its fields: empty lists and maps are sent as `[]` and `{}`, never omitted, and the actuator validates the status it built before serving it. The client applies the same validation to every response, so an omitted pool list or flag map is refused, not read as "none".

**PG rows are tied to the OSDMap.** Squid's mgr leaves `pg_map.last_osdmap_epoch` at 0 and refreshes the PG map stamp without refreshing every row, so a fresh stamp can still carry rows from before an OSD went down. The actuator groups rows by acting set and keeps each group's oldest and newest reported epoch. `EvaluatePGs` uses the rows only if every group's oldest and newest row were both reported at exactly the OSDMap's epoch (so each acting set is that map's) and every OSD in the acting set exists and is up in that map. One row from before any map change (including a placement change with every OSD up and pool counts unchanged) or from a newer map makes the result Unknown. On Squid 19.2.3 idle primaries re-report at a new epoch within about ten seconds of an OSDMap change, so this costs a short Unknown after each change; the harness measures it.

The whole cycle fails, and every component carries an error, if the guards don't verify (below), if the session's fsid isn't the configured one (see below), if the observer's output is malformed or out of order, or if any command's own timestamps fall outside the observer process's lifetime.

**fsid.** The configured fsid (`--ceph-fsid`) is never given to Ceph. librados bootstraps the monmap from a monitor that passed CephX mutual authentication and takes the session fsid from it, so the session fsid is evidence of which cluster answered. The actuator requires that fsid, the one `status` reports, and the one `osd dump` reports to all equal the configured fsid. In Squid's client the fsid from `ceph.conf` is overwritten by the first monmap received (`MonClient::handle_monmap`), so pinning it there would prove nothing.

**Monitor endpoints** come from `rook-ceph/rook-ceph-mon-endpoints`, read by name each cycle. Only literal IP addresses are accepted, every monitor is dialed on its msgr2 port (3300) in secure mode, and the addresses are locators only: a monitor that can't complete CephX mutual authentication gets no session, and one from another cluster fails the fsid check.

**Bounds.** Connecting and each command are bounded by 10s, the observer process by a cycle deadline, its stdout by 64 MiB (larger output fails the cycle, it is never cut), and each served list by fixed limits (`pkg/cephstatus/types.go`). Free text is cleaned of control characters and cut to 512 bytes. Each `osd ok-to-stop` call walks the mgr's `pg_stat` while holding the mgr's `cluster_state` lock, so per-host polling is capped at `MaxHosts = 64` CRUSH hosts and the ok-to-stop loop has its own overall deadline (20s in `jita-ceph-actuator`): if that deadline passes, remaining hosts are marked errored rather than failing the whole observation cycle.

## The CephX user

`client.jita-observe` is declared as a Rook `CephClient` in [`deploy/ceph-actuator/cephclient/cephclient.yaml`](../deploy/ceph-actuator/cephclient/cephclient.yaml):

```
mon: allow command "status",
     allow command "health" with detail=detail,
     allow command "osd dump",
     allow command "osd tree",
     allow command "mgr dump",
     allow command "pg dump",
     allow command "balancer status",
     allow command "osd ok-to-stop"
```

- **Command caps only, monitors only.** No `mgr` or `osd` caps. `MonCap` matches the command prefix exactly, so `balancer status detail`, `osd tree-from`, `osd safe-to-destroy`, `mon ok-to-stop`, `mds ok-to-stop`, and every write are refused.
- **`health` is the prefix.** Squid's `MonCommands.h` declares `health` with `detail` as a typed argument; a cap for `"health detail"` would match nothing. The grant requires `detail=detail`, so even plain `health` is refused.
- **No mgr session.** The monitors check the caller's caps on `pg dump`, `balancer status`, and `osd ok-to-stop` and proxy them to the active mgr themselves. Sending them to the mgr directly would need the `mgrmap` subscription, which Squid's `Monitor::handle_subscribe` grants only with `mon` service read (`allow service mon r`), and that also allows `config dump`, `log last`, `report`, and `sessions`. So the user never connects to an mgr, the Pod needs no egress to mgr Pods, and the mgr's session-cap residual doesn't apply to it.
- **No `config get`.** Nothing in the read-only service uses the balancer's sleep interval.
- **Rook keeps the caps exact.** On every reconcile Rook runs `ceph auth caps` with the declared caps, which replaces all of the user's caps.
- **No key in `rook-ceph`.** `removeSecret: true` keeps Rook from ever writing the key to a Secret. The key is read once by a supervised `client.admin` step and sealed into the actuator's namespace (see [Deploying](#deploying)).

**Rotation.** Declare a second CephClient (for example `jita-observe-2`) and add its name to the actuator's and the provider's `cephclients` Roles, seal its key, switch `--ceph-user` (and the provider's `CephUser`) and the SealedSecret in one change, then delete the old CephClient; Rook runs `ceph auth del`. Sessions opened with the old key keep working until they reconnect; for a read-only user that is an accepted residual. A proven session-revocation procedure is required before any write user exists (design §B7).

## API and caller authentication

`GET /v1/status` on port 8443 is the only route; anything else is 404 or 405. TLS 1.3 with a certificate for `jita-ceph-actuator.jita-ceph-actuator.svc` from a dedicated cert-manager CA (`deploy/ceph-actuator/certificates.yaml`); the actuator rereads it when cert-manager renews it. Probes use a separate plaintext port (8081) that serves only `/healthz` and `/readyz` and carries no data.

**Read rule.** A request is served only if all of these hold, checked uncached on every request, with no Lease or claim consulted:

1. A bearer token, sent to TokenReview with exactly the audience `jita-ceph-actuator`; the review must come back authenticated, with no error and exactly that audience. TokenReview returns only the intersection of audiences, so the actuator also requires the token's own `aud` claim to be that audience alone: a token minted for several audiences is refused.
2. The user is `system:serviceaccount:jita-system:jita-talos-provider`, and `status.user.uid` (where TokenReview carries the ServiceAccount UID) equals the live ServiceAccount's UID.
3. The token is bound to a Pod: the `authentication.kubernetes.io/pod-name` and `pod-uid` extras each hold exactly one value, naming a live, non-deleting, Running Pod with that UID that runs as that ServiceAccount.
4. The Pod's controller is a ReplicaSet whose UID matches the owner reference, which is controlled by the Deployment `jita-talos-provider` with the UID pinned in `--caller-deployment-uid`, and that Deployment is live with that UID.

A token the API server doesn't accept is 401; a valid token for anything else, or any API error while checking the workload, is 403. Requests are rate-limited (5/s, burst 10) and capped at 4 in flight before any TokenReview is sent, so callers can't amplify load on the API server. Tokens are never logged. Responses are capped at 8 MiB and sent with `Cache-Control: no-store`.

Nothing that decides what the actuator trusts or exposes is configurable: the listen ports, file paths, interpreter, monitor endpoint source, audience, caller identity, poll interval, and the 30-second serving age are fixed in the binary. It takes only `--ceph-fsid`, `--caller-deployment-uid`, `--ceph-user` (`jita-observe` or `jita-observe-N`), and `--log-level`, and the template policy admits no other argument and no environment.

Set the API server's audit policy to log `tokenreviews` at `Metadata` level, so review requests are attributed without recording the token (a [rollout gate](#rollout-gates)):

```yaml
- level: Metadata
  resources:
    - group: authentication.k8s.io
      resources: ["tokenreviews"]
```

## The provider's side

Authentication runs in both directions.

- **The provider proves itself** with a projected token whose audience is only `jita-ceph-actuator`, bound to its Pod and rotated by the kubelet. The [`deploy/providers/talos/ceph-status`](../deploy/providers/talos/ceph-status) component adds it, and the client rereads it for every request.
- **The provider confirms the actuator** from its own config and Kubernetes state, never from anything the response says about itself. [`cephstatus.Client.Fetch`](../pkg/cephstatus/client.go):
  1. verifies the [guards](#guards-and-revocation), requiring the template policy to pin exactly the provider's configured image;
  2. identifies the one Pod it will talk to: the pinned Deployment (UID, image, one replica, Recreate, status no older than its spec), its current ReplicaSet (by revision, running the pinned image), and exactly one live Pod of the Deployment, of that ReplicaSet, Running, Ready, not being deleted, with its one container ready and running the pinned digest. That Pod must be the Service's only ready endpoint, by target UID and address;
  3. dials that Pod's IP, not the Service, over TLS 1.3, trusting only the dedicated CA from its own config (`/etc/jita-ceph-actuator/ca.crt`, from the `jita-ceph-actuator-ca` ConfigMap in `jita-system`) and requiring the certificate to name `jita-ceph-actuator.jita-ceph-actuator.svc`. No proxy, no redirects;
  4. identifies the Pod again and verifies the guards again, refusing any change of Pod, ReplicaSet, or Deployment generation during the request;
  5. decodes strictly (unknown fields fail), requires the schema `jita.axolotl.cloud/ceph-status/v1`, the configured (or plan-frozen) fsid, a `servedAt` within 30 seconds of its own clock, a maximum age of at most 30 seconds, and [complete components](#what-it-serves).

Any error means the provider has no evidence, and every gate fed by the actuator is Unknown. There is no fallback.

```go
c, err := cephstatus.NewClient(cephstatus.ClientConfig{
	FSID:          frozenFSID,         // from config or the approved plan
	DeploymentUID: actuatorDeploymentUID,
	Image:         "ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:…",
}, uncachedReader)
st, err := c.Fetch(ctx)
```

The provider's RBAC (in the component): `get` on the `jita-ceph-actuator` Deployment by name, `list` on ReplicaSets, Pods, and EndpointSlices in `jita-ceph-actuator` (Pod specs there hold no secret material), `get` on the three admission policies and bindings and the CephClient by name, and `get` on `rook-ceph/rook-ceph-pdbstatemap` by name, which the write phases need. No Secret access.

A Pod can be replaced without any Deployment change (deletion, eviction, a node failure), and the Recreate strategy serializes template rollouts only, not those replacements. The client therefore identifies the Pod on both sides of every request. That makes each fetch consistent; it is not a singleton fence.

## How the maintenance check uses it

`ceph-pools` (`PreDisruption`) is wired to the actuator through `maintenance.Sources.CephStatus` (configured via `--ceph-actuator-fsid`, `--ceph-actuator-deployment-uid`, and `--ceph-actuator-image` on `jita-controller`; left unarmed by default until A2 holds). The other evaluations in [`pkg/cephstatus/evaluate.go`](../pkg/cephstatus/evaluate.go) remain ready to wire into their gates; none replaces #41's checks. The check fetches once per snapshot through an uncached reader, carries the oldest `observedAt` it used into its own expiry, and treats a missing source, a failed fetch, or disagreement between sources as Unknown:

| #41 gate | Evaluation | Rule |
| --- | --- | --- |
| `ceph-pools` (pre-disruption) | `EvaluatePools(st, targetHost, pools, poolSize, lim)` | Runs after Rook desired-spec validation and Prometheus `ceph_pool_metadata` inventory cross-check (without requiring `size`, `min_size`, or `failure_domain` labels on `ceph_pool_metadata`). Requires `st.FSID` to equal the grant's `CephCluster` `status.ceph.fsid`, `osd dump`'s pool inventory to match `ceph.pools` and `ceph_pool_metadata` (id and name), every pool (including `.mgr` and `default.rgw.*` which have no Rook CR) to satisfy `size == poolSize` and `2 <= min_size < size` (or `1 <= min_size < size` when `size == 2`), `targetHost` (the Kubernetes Node name, assumed equal to the CRUSH host bucket name) to be a CRUSH host bucket with non-empty OSDs matching both `ceph.osds[targetHost]` and the `ceph-osd-id` labels of non-terminating `rook-ceph-osd` Pods on that Node, and Ceph's `osd ok-to-stop` (fresh per target host's own `observedAt`, which also caps `validUntil`) to return `ok_to_stop: true` for all OSDs on `targetHost`. Ties `ok-to-stop` to the validated `pg dump` from the same active-mgr and OSDMap-epoch bracket (`osd-dump-after` epoch == `osd dump` epoch): exact pool coverage (`Total == pg_num` for every pool in `osd dump`), every PG row reported at `osd dump`'s epoch, every pool's PGs clean, and `NumOKPGs + NumNotOKPGs` equal to the count of PGs whose acting set intersects `targetHost`'s OSDs. Fails on any pool invariant violation or `ok-to-stop` refusal (`-EBUSY`); fails closed (`Unknown`) on any error, timeout, missing actuator, FSID mismatch, unknown host, zero OSDs, Pod/CRUSH/config OSD mismatch, `-EAGAIN` (`unknown_pgs`), non-clean PGs, PG coverage/count mismatch, or stale PG rows. **What this proves and does not prove:** `ok-to-stop` proves that stopping all OSDs on `targetHost` right now leaves every PG at or above its pool's `min_size`; it does not verify live CRUSH failure domain for pools without a Rook CR (`.mgr`, `default.rgw.*`) or out-of-band CRUSH rule changes (accepted residual below). Note also that `ok-to-stop` passes trivially for a host whose OSDs are already down because its PGs have already re-peered away from them; `ceph-osds` and `ceph-pgs-clean` block the run in that case (and `EvaluatePools` returns `Unknown` while any pool has non-clean PGs) |
| `ceph-noout-scope` (window) | `EvaluateNoout(st, targetHost, true, lim)` | Passes for no `noout`, or `noout` only on the target's CRUSH host bucket. Checks all four places Squid keeps `noout`: cluster flags, every bucket, every device class, and each OSD's state. Fails on any other scope, including a parent bucket of the target or one of the target's own OSDs. Unknown if the target isn't a host bucket in the tree at that epoch, flags name a bucket or class the tree doesn't have, or any flag data is missing |
| `ceph-flags` (pre-disruption, restored) | `EvaluateNoout(st, targetHost, false, lim)` as an extra condition | Only `None` passes. #41's broader flag checks stay: `noout` scope alone doesn't exclude other unsafe flags |
| `ceph-pgs-active`, `ceph-pgs-clean` | `EvaluatePGs(st, wantClean, lim)` | Pools in the PG map must be exactly the pools in the OSD map (an empty inventory is Unknown), each with exactly `pg_num` PGs, and every row tied to the OSDMap as above; otherwise Unknown. A PG counts as active or clean only if every token in its state is on an allowlist, so `stale`, `laggy`, `inconsistent`, and any state a later Ceph adds fail closed. Unknown if the mgr's PG map stamp lags the dump by more than 30 seconds. Requires fresh, agreeing Prometheus evidence as well; absence or disagreement is Unknown, never the older Prometheus-only path |
| `ceph-mons`, `ceph-mons-window` | `EvaluateQuorum(st, lim)` as an extra condition | "Every monitor in the monmap is in quorum" is not #41's `checkMons`: keep #41's expected monitor identities, placement, and majority and target-aware window logic |
| `ceph-balancer` | `ObserveBalancer(st, lim)` | Stays a manual gate. `active` can be added to the gate's message as an observation; it is not proof that no balancer pass is executing or will start, so it never passes the gate |

Nothing in deploying, testing, or using the actuator depends on the balancer being off, on `mgr fail`, or on an attested off window. Part A authorizes no Ceph write, including the manual balancer procedure in the design.

## Guards and revocation

An admission policy binds only while it and its binding exist; `failurePolicy: Fail` covers errors of a matched policy, not a policy that is gone. So the guard state is checked live, independently, on both sides ([`pkg/cephstatus/guard.go`](../pkg/cephstatus/guard.go)):

- the three admission policies (`-writers`, `-template`, `-certificates`) and their bindings exist, aren't being deleted, and match the specs built into the binary exactly, except the template policy's pinned image, which must be a released digest (and, for the provider, exactly its configured image);
- the CephClient for the user in use exists, isn't being deleted, is Ready, has `removeSecret: true`, and declares exactly the shipped caps.

The actuator checks before every cycle, again before publishing the cycle's result (so a guard lost during the poll withdraws it), and on every request (a failure is a 503 with no data). While the check fails it opens no Ceph session at all. The provider checks before and after every fetch, and requires the Pod it verified to run as the CephX user whose CephClient it checked, so a split rotation is refused. A Ready phase counts only once Rook's `status.observedGeneration` equals the CephClient's generation; a Ready from before reverted drift doesn't vouch for caps Rook hasn't reapplied. Reading the CephClient is not reading the monitors' auth database: verify the live caps through the trusted provisioning path as well.

What remains is an in-flight window: a guard removed after the actuator's request-time check is still answered once, and a provider that already passed its first check refuses only at its second. Removal is noticed within one request or cycle, not prevented. Because the controller identities in the writers policy are compared too, an overlay can't patch them; a cluster with different identities needs a code change.

The policies and bindings carry `argocd.argoproj.io/sync-options: Delete=false,Prune=false`, so a removal from git doesn't delete them. That protects only against Argo CD; anyone with cluster-admin can delete them, and the live check is what notices.

**Revocation** is not deleting the keyring Secret: the kubelet can keep a mounted Secret's bytes in place after the Secret is gone, and the actuator has (and gets) no Secret access to notice. To revoke:

- **The Ceph identity:** delete the CephClient. The actuator refuses requests from its next request-time guard check and opens no further sessions, and Rook runs `ceph auth del`, so no later session could authenticate anyway. The observer opens one session per cycle, so none outlives the cycle in progress.
- **TLS trust:** remove the CA from the provider's `jita-ceph-actuator-ca` ConfigMap, then rotate the CA and serving keys (delete their Secrets so cert-manager issues new ones from a new self-signed root) and install the new CA in the provider. The actuator stops serving if its certificate files can't be loaded or the certificate has expired; it does not keep the last key pair. Graceful renewal is different: the kubelet swaps the files atomically and the actuator picks up the new pair.

## Deploying

`deploy/ceph-actuator` is not part of the base in `deploy/`. Don't arm a production overlay until A2 holds (see the top of this page). The order matters: nothing private is created until the read audit is resolved and the guards are proven.

1. **The read audit and the A2 decision.** Run [`hack/ceph-actuator/rbac-read-audit.sh`](../hack/ceph-actuator/rbac-read-audit.sh), resolve what it finds (or record the maintainer's explicit decision), and record it with the approval. This comes before any key or certificate exists, since both are Secrets that standing readers could take.

2. **Stage 1: the scaffolding, alone.** Pin the image in the template policy (the first patch in step 4), then apply only `deploy/ceph-actuator/scaffolding`: the policies (sync wave `-20`, never pruned), the namespace with Restricted Pod Security enforced, the ServiceAccount, RBAC, Service, and NetworkPolicy. None of it holds a credential. Then prove all three policies on every API server:

   ```sh
   hack/ceph-actuator/probe-admission.sh --image ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:… \
     https://$cp1:6443 https://$cp2:6443 https://$cp3:6443
   ```

   For each policy it sends a dry-run request only that policy should refuse, and an otherwise identical request that must be admitted: a valid Restricted Pod from the ReplicaSet controller (admitted) and the same Pod with another image (refused by the template policy) or from your own user (refused by the writers policy), a ConfigMap from your user, and the shipped and an unshipped Issuer from Argo CD. Every line must say `ok`. A sync wave is ordering, not proof. Only then go on to stage 2: steps 3 to 6.

3. **Stage 2, the CephX user.** Apply `deploy/ceph-actuator/cephclient` where Rook is managed. Then, supervised, with `client.admin` (the toolbox or `ceph-toolbox` grant), write the keyring and seal it without it touching disk outside a private temporary file:

   ```sh
   umask 077
   printf '[client.jita-observe]\n\tkey = %s\n' "$(ceph auth get-key client.jita-observe)" > keyring
   kubectl create secret generic jita-ceph-actuator-keyring -n jita-ceph-actuator \
     --from-file=keyring --dry-run=client -o yaml | kubeseal -o yaml > keyring.sealedsecret.yaml
   shred -u keyring
   ```

   Commit only the SealedSecret.

4. **Pins.** The base holds placeholders that fail closed (a zero image digest, a zero fsid, a zero UID). Pin all three:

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

   The image digest must be the same in both places, or no Pod is admitted. Change nothing else in the policies; the guard check compares them with the shipped specs.

5. **API server egress.** The NetworkPolicy allows ingress only from the provider's Pods on 8443 and egress only to `app=rook-ceph-mon` Pods on 3300. Add API server egress for your CNI: with Cilium, the `deploy/ceph-actuator/cilium` component.

6. **The provider.** Once cert-manager has issued the CA, copy its certificate (not the key) into the provider's own config, and add the `deploy/providers/talos/ceph-status` component to the provider overlay:

   ```sh
   kubectl get secret -n jita-ceph-actuator jita-ceph-actuator-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
   kubectl create configmap jita-ceph-actuator-ca -n jita-system --from-file=ca.crt --dry-run=client -o yaml
   ```

   That ConfigMap and the provider's Deployment are trust config: their write paths in `jita-system` must be protected too (a [rollout gate](#rollout-gates)).

7. **Keep the namespace out of meshes and policy engines** that write to Pods: don't enroll it in Istio ambient, and exclude it from Kyverno mutation and generation. The policies would refuse their writes.

**Upgrading caps and image.** Because `VerifyGuards` requires the live `CephClient` caps to match the embedded manifest exactly, a jita image with updated caps running against the older `CephClient` (or vice versa) withdraws all actuator evidence. Roll out a caps change in this order:

1. Bump the jita image (still unarmed) and update the `CephClient` caps in the same infra PR.
2. Wait for Rook to reconcile the `CephClient` (`Ready` with `status.observedGeneration == metadata.generation`).
3. Verify the live caps on the monitors with `ceph auth get client.jita-observe` from a supervised step before arming or relying on actuator-backed gates.

## Rollout gates

Before the actuator's evidence may feed any gate:

- A2 holds, or the maintainer has explicitly revised it (step 1).
- The three policies are proven on every API server (step 2), and the guard check passes on both sides.
- The API server audits `tokenreviews` at `Metadata` level.
- In `jita-system`, the writers of the provider's Deployment, ReplicaSets, and Pods, owner-reference changes, token minting for `jita-talos-provider`, exec into its Pods, and writes to its CA ConfigMap are audited and limited to trusted controllers. The actuator's caller check validates the live owner chain by UID, but not which controller created those objects; that is only as strong as these controls.
- The live exit tests in [Tests](#tests) pass.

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
| Secrets `jita-ceph-actuator-ca` and `-tls` (TLS) | cert-manager |
| cert-manager's temporary keys for those (Opaque, its `next-private-key` label, controlled by the matching Certificate) | cert-manager |
| CertificateRequests, cert-manager status | cert-manager |
| ConfigMap `kube-root-ca.crt` | Root CA publisher |
| ServiceAccount `default` | ServiceAccount controller |
| Ownership metadata only (finalizers, owner references) on Deployments, ReplicaSets, Pods, Services, Certificates, CertificateRequests, and SealedSecrets | Garbage collector |
| Deletion | Garbage collector, namespace controller |
| Events, LocalSubjectAccessReviews | Anyone |

`jita-ceph-actuator-certificates` pins what can be issued: exactly the two shipped Issuers (a self-signed root, and the CA Issuer backed by `jita-ceph-actuator-ca`); exactly the two shipped Certificates, each from its own Issuer into a Secret of its own name, the CA with no names, the serving certificate for `jita-ceph-actuator.jita-ceph-actuator.svc` alone with server-auth usage, no IP, URI, or email SANs, no secret template or keystores; and CertificateRequests only for those Certificates, from the right Issuer, with the right CA flag, controlled by their Certificate. The CSR inside a CertificateRequest can't be inspected by admission; only cert-manager may create one.

`jita-ceph-actuator-template` pins what those writers create: the Deployment is `jita-ceph-actuator` with one replica and Recreate; a ReplicaSet has at most one replica and the Deployment as controller; a Pod is created by such a ReplicaSet. Every Pod template runs exactly one container, `actuator`, with the pinned image and its own entrypoint; as the `jita-ceph-actuator` ServiceAccount with no automounted token; non-root, RuntimeDefault seccomp, all capabilities dropped, read-only root filesystem, no privilege escalation; no host namespaces, init or ephemeral containers, runtime class, or resource claims; no environment at all and only the four allowed arguments; user and group 65532 with no extra groups and no SELinux or Windows options; no host aliases or preset node; no exec probes or lifecycle hooks; and exactly three volumes, each projecting exactly its files, mounted read-only at fixed paths without `subPath`: the keyring Secret, the serving certificate Secret, and a projected API token with the API server's own audience plus `kube-root-ca.crt` and the namespace. In particular the CA key Secret can never be mounted.

The controller identities match the axolotlcloud cluster (Argo CD in `argocd`, cert-manager's chart defaults, sealed-secrets and Cilium in `kube-system`, kube-controller-manager with per-controller ServiceAccounts). They are part of the guarded spec, so they can't be patched in an overlay.

Envtest shows these writers' requests are admitted and everyone else's refused; it impersonates the controllers' usernames with full RBAC, so it does not prove the real controllers' RBAC, readiness, or routing (see [Tests](#tests)).

**Reads.** Admission can't deny reads. Before approval, run [`hack/ceph-actuator/rbac-read-audit.sh`](../hack/ceph-actuator/rbac-read-audit.sh), which lists every subject whose RBAC reaches the namespace with `get`, `list`, or `watch` on Secrets or Pods (wildcards and aggregated rules included) or with `impersonate`, and record the result with the approval. Rerun it on every RBAC change.

- **Raw Secret readers** must be trusted: cluster-admin (`system:masters`), Argo CD's application controller, sealed-secrets, cert-manager (it must read the CA and serving Secrets), and kubelets through the Node authorizer for the Secrets their own Pods mount. These Secrets hold the CephX key **and** the TLS CA and serving private keys; a reader of the CA key can impersonate the actuator to a provider whose network path it controls.
- **Pod metadata readers** (the EndpointSlice and endpoints controllers, the scheduler, kube-state-metrics, CNI agents) see the Pod spec, which holds no secret material.
- No jita catalog grant reaches the namespace (it is labelled `jita.axolotl.cloud/protected`), and no non-trusted ClusterRoleBinding to `admin`, `edit`, or `view` may exist. The label is a catalog rule; it doesn't stop standing RBAC, and it can't exclude cluster-scoped `cluster-admin`.

## Tests

| What | Where | Against |
| --- | --- | --- |
| Caps harness: the user created with exactly the declared caps; positive controls through the actuator's own observer, compared with `client.admin`'s `ceph -s`, `osd dump`, and `osd tree` at the same epoch on three runs (with size-3, `min_size`-2 pools where stopping one host passes `osd ok-to-stop` and stopping two OSDs from different hosts fails with `-EBUSY` and `bad_become_inactive`); EACCES for 43 commands outside the caps (config and config-key, auth, flags at every scope, OSD state, pools, `mgr fail`, `mgr module`, balancer on/off/mode/optimize, `pg repair`, health mutes, `log last`, `report`, plain `health`, `osd safe-to-destroy`, `mon ok-to-stop`, `mds ok-to-stop`), each attributed in the monitor's audit log; nothing changed afterwards; a wrong fsid; `noout` at all four scopes; an mgr failover between cycles and one forced inside the observer's mgr-map bracket; deleting the CephX user failing the next cycle; a hung monitor making results stale and gates Unknown; a killed and down OSD, where no cycle passes a PG gate (rows that predate the change are Unknown) until the clean gate fails and both surviving hosts fail `osd ok-to-stop` with `-EBUSY` and non-empty `bad_become_inactive` while the down host still evaluates; a CRUSH reweight with every OSD up, where rows from before the placement change are never used | `TestRealCeph`, `hack/ceph-harness/run.sh` | A real Ceph v19.2.3 cluster (monitor, mgr, three memstore OSDs on three hosts, size-3 / `min_size`-2 pools). CI runs it inside the actuator's own base image, `quay.io/ceph/ceph:v19.2.3` pinned by digest, on that image's Python and rados; locally, `nix develop .#ceph-harness -c hack/ceph-harness/run.sh` runs it on nixpkgs' build of the same upstream commit |
| The stage-1 probe script itself, run against a cluster holding only the scaffolding with Restricted Pod Security enforced: all six probes pass, and the script fails once the template binding is gone | `TestAdmissionProbeScript` | envtest, both versions |
| Caller authentication with real TokenReview: the provider Pod without any Lease; the API audience; another audience only; a token minted for another audience as well; an unbound token; another ServiceAccount; a Pod outside the Deployment, without a controller, with a spoofed owner UID, Pending, deleting, or deleted; a pinned Deployment UID that isn't live; a token from the ServiceAccount's previous UID | `TestCallerAuthentication` | envtest, Kubernetes 1.33 and 1.37 |
| End to end over TLS with the provider client, with the shipped policies and a CephClient live: success from the verified Pod; wrong CA; wrong SAN; a plaintext server; redirects; wrong fsid; another Deployment UID or pinned image; an unpinned image; Ready counters without a Ready Pod; a running image other than the pinned digest; an endpoint that isn't the verified Pod; two live Pods; a replacement during the request; losing, or editing, each policy and binding; CephClient caps changed, `removeSecret` off, not Ready, Ready from an older generation, or deleted; the actuator opening no Ceph session while a guard is missing, withdrawing a result when a guard is lost during the poll, and refusing requests while a guard is missing; a Pod running as another CephX user than the provider checks; 401 for the API audience and 403 for another ServiceAccount through the real server; only `GET /v1/status`; malformed credentials; rate limiting before TokenReview; bounded response with no secret fields | `TestStatusOverAuthenticatedTLS` | envtest, both versions |
| Admission with the shipped manifests: a clean install, certificate renewal, a Recreate roll, garbage collection, and eviction all succeed with the policies active; every other writer is refused; 37 template violations (including extra arguments, environment, identities, host aliases, preset nodes, and volume items) are refused with Pod Security lifted; Issuer, Certificate, CertificateRequest, and temporary-key violations are refused; exec, attach, port-forward, pod and service proxy, and ephemeral containers are refused for an admin, Argo CD, and a kubelet; other namespaces and cluster-scoped writes are untouched | `TestAdmissionPolicies` | envtest, both versions |
| Parsing real Squid output and every fail-closed path; staleness; wire decoding with omitted or nulled required data refused; PG rows tied to the OSDMap, including mixed epochs within one acting set; endpoint parsing; the runner's bounds (timeout, output limit, isolated Python, minimal environment); the observer's commands equal the declared caps | unit tests | Captured v19.2.3 output in `internal/cephactuator/testdata` |

**Not covered by automated tests**, and part of the 1b-ceph exit on the live cluster:

- the image itself running in a Pod with the shipped security context and read-only root filesystem against Rook's monitors (CI runs the harness in the same image, but as root with a writable `/tmp` and a loopback cluster);
- the real kube-controller-manager, Argo CD, cert-manager, sealed-secrets, and Cilium under the policies (envtest impersonates their identities with full RBAC): a clean install, a real issue and renewal, projected volumes, Ready endpoints, and a template roll with no overlap of old and new Pods;
- losing a guard while a real Pod is Ready (envtest covers the same checks against real API objects);
- NetworkPolicy enforcement and the Cilium API server rule;
- verifying the policies on each API server with attributed probes;
- status agreeing with `ceph -s`, `osd dump`, and `osd tree` on the production cluster on three runs;
- the `tokenreviews` audit level and the recorded RBAC read audit.

## Residual risks

- **Read access to the keys (A2).** Anyone who can read Secrets in `jita-ceph-actuator`, or run code on the actuator's node with kubelet credentials or Talos `os:admin`, can read the CephX key (and with it the raw output of the eight commands: topology, addresses, pool and PG metadata, ok-to-stop status, health) and the TLS CA and serving keys (and with those, impersonate the actuator to a provider on a network path they control). That is why A2 must hold before production.
- **Sessions outlive rotation.** A session opened with an old key keeps its caps until it reconnects. Accepted for a read-only user.
- **Central config.** librados applies this user's options from the monitors' config database. Every option the observer depends on is set at override level, so central config can't replace it; only `client.admin` can write central config.
- **Kubernetes state used for identity is a snapshot.** The provider identifies the Pod before and after the request and refuses a change, but neither read is atomic with the request. Combined with the TLS key, that leaves the A2 exposure above; without the key, a peer can't answer as the actuator.
- **A guard can be removed between checks.** The actuator checks before each cycle and the provider before and after each fetch, so a removal is noticed within one cycle or fetch, not prevented.
- **Live CRUSH failure domain on pools without a Rook CR (or edited out of band).** `jita-ceph-actuator` intentionally does not request `osd crush rule dump`. `EvaluatePools` verifies live `size` and `min_size` on every pool in `osd dump` (including `.mgr` and `default.rgw.*`) and uses `osd ok-to-stop` to prove that stopping all OSDs on the target host right now leaves every PG at or above its pool's `min_size`. However, the live CRUSH rule's failure domain (`host`) is not directly verified for pools without a Rook CR or for a Rook pool whose CRUSH rule was changed out of band; that is an accepted residual.

## Where this differs from the design

These follow from Ceph v19.2.3's behavior and the round 5 review, and from this change's instructions.

- **No mgr caps; the monitors proxy the two mgr commands.** The design's mgr caps with direct mgr commands can't work without `allow service mon r` (for the `mgrmap` subscription), which allows `config dump`. The harness shows the monitor path enforces the exact command caps.
- **A Rook `CephClient` with `removeSecret: true`** declares the user and its caps instead of a supervised `ceph auth get-or-create`. The key still never appears in a Secret in `rook-ceph`, and reading it stays a supervised `client.admin` step.
- **The fsid is a flag, verified against the live session,** rather than a `ceph.conf` value, which Squid's client overwrites from the first monmap.
- **The provider dials the verified Pod's IP** with the Service DNS name as the TLS identity, rather than the Service, so the Service's routing can't pick a different peer than the one it verified.
- **Live guard verification and the certificates policy** are additions the round 5 review on #45 asked for.
- **Anyone may delete or evict the actuator Pod.** It costs availability only, and blocking it would block node drains.
