# Providers and identity sources

jita uses a multi-provider external-reconciler architecture. Multiple in-tree or out-of-tree provider controllers can coexist on the same cluster, each reconciling only the `AccessRequest` objects whose grant names its provider.

## Cluster layout and deployment

jita separates its control plane from request objects across two namespaces:

- `jita-system`: control-plane `Deployment` objects, controller `ServiceAccount` objects, leader-election `Lease` objects, and any provider credentials or secrets.
- `jita`: `AccessRequest` objects and the requester `Role` and `RoleBinding`.

The Kustomize base in `deploy/` installs jita itself, without samples:

| Directory | Contents |
| --- | --- |
| `deploy/namespaces/` | The `jita` and `jita-system` namespaces. |
| `deploy/crd/` | `AccessRequest`, `AccessCatalog`, `AccessProvider`, and `IdentitySource` CRDs (`jita.axolotl.cloud/v1alpha1`). |
| `deploy/policy/` | The provider-agnostic `jita-accessrequest` and `jita-accesscatalog-status` `ValidatingAdmissionPolicy` objects and bindings. |
| `deploy/rbac/` | Controller RBAC, the requester and approver roles (without bindings), plus the `jita-secrets-reader`, `jita-pod-operator`, and `jita-pod-exec` `ClusterRole` objects used by the sample catalog. |
| `deploy/controller/` | Hardened `jita-controller` `Deployment` in `jita-system` and the `kubernetes` `AccessProvider` registration. |

In your cluster overlay, configure each requester `ServiceAccount` in two places:

- `spec.subjects` in your `AccessCatalog` (read by provider controllers and the admission policy).
- A `RoleBinding` to the `jita-requester` `Role` and a `ClusterRoleBinding` to the `jita-requester` `ClusterRole` for each subject `ServiceAccount`, as in `examples/requester.yaml`.

`examples/` adds a sample catalog and one sample subject (`ServiceAccount` `jita-requester` in namespace `jita`). The base runs one controller replica (`replicas: 1`). Leader election is enabled by default using a per-provider `Lease` (`jita-controller-<providers>`) in `jita-system` with release-on-cancel, so rolling updates and HA deployments (`replicas > 1`) run safely without separate provider deployments colliding on the same `Lease`. Configure grantable roles in the `default` `AccessCatalog`. The controller's `bind` `resourceNames` in `deploy/rbac/controller_rbac.yaml` limit which roles it can bind beyond its own permissions, not which roles it can bind at all.

### Controller flags

| Flag | Default | Description |
| --- | --- | --- |
| `--provider` | `kubernetes` | Comma-separated list of built-in providers to enable. |
| `--namespace` | `jita` | Namespace watched for `AccessRequest` objects. |
| `--pending-timeout` | `1h` | How long a `Pending` request waits for approval before expiring. Keep equal to `pendingTimeout` in `ValidatingAdmissionPolicy`. |
| `--leader-elect` | `true` | Enable `Lease` leader election. |
| `--leader-election-id` | `jita-controller-<providers>` | Leader-election `Lease` name. |
| `--leader-election-namespace` | `jita-system` | Namespace for the leader-election `Lease`. |
| `--web-notification-lease` | `jita-web-notifications` | Name of `jita-web`'s notification leader-election `Lease`, which the controller creates in `--leader-election-namespace` when it's missing and checks for every 30 seconds. Empty disables it, as in the Talos provider `Deployment`. See [Notification Lease](web.md#notification-lease). |
| `--health-probe-bind-address` | `:8081` | Address for `/healthz` and `/readyz`. |
| `--metrics-bind-address` | `0` | Address for Prometheus metrics (`0` disables). |

## AccessProvider registration

```yaml
apiVersion: jita.axolotl.cloud/v1alpha1
kind: AccessProvider
metadata:
  name: kubernetes
spec:
  serviceAccount:
    namespace: jita-system
    name: jita-controller
  target:
    modes:
      - Required
      - None
    displayName: Namespace
```

An `AccessProvider` is a cluster-scoped object registering a grant provider controller's `ServiceAccount` and target capabilities.

| Field | Required | Description |
| --- | --- | --- |
| `metadata.name` | Yes | Provider name referenced by `AccessCatalog.spec.grants[].provider` (1 to 63 characters). |
| `spec.serviceAccount.namespace` | Yes | Namespace of the provider controller's `ServiceAccount`. |
| `spec.serviceAccount.name` | Yes | Name of the provider controller's `ServiceAccount`. |
| `spec.target.modes` | Yes | Supported target modes: `Required`, `None`, or both. |
| `spec.target.displayName` | No | Label shown in the CLI and web UI instead of `Target` (for example `Namespace`, up to 40 characters). |

Each provider controller validates the `config` of every grant in the `default` `AccessCatalog` that names it and writes `observedCatalogUID`, `observedCatalogGeneration`, and per-grant `observedCatalogUID` plus an `Accepted` condition to its own `AccessProvider.status`. Readers check both the catalog UID and generation (summary and per-grant) so recreating the catalog with the same generation never qualifies stale validation status.

`jita-controller` watches `AccessProvider` objects and mirrors accepted bindings into `AccessCatalog.status.providers` (capped at 64 entries). If the count exceeds 64, `jita-controller` writes `status.providers` empty (failing closed), sets `ProvidersSynced=False` (`ProvidersCapExceeded`) on the `AccessCatalog`, and emits a `Warning` event while continuing to sync `IdentitySource` objects. The `jita-accessrequest` `ValidatingAdmissionPolicy` reads `AccessCatalog.status.providers` and fails closed if a provider is missing or does not support the grant's target mode.

## IdentitySource registration

```yaml
apiVersion: jita.axolotl.cloud/v1alpha1
kind: IdentitySource
metadata:
  name: sso
spec:
  serviceAccount:
    namespace: jita-system
    name: jita-web
```

An `IdentitySource` is a cluster-scoped object registering the `ServiceAccount` trusted to speak for external identities recorded as `<source>:<identity>`.

| Field | Required | Description |
| --- | --- | --- |
| `metadata.name` | Yes | Source name referenced by `AccessCatalog.spec.approvers[].source` (1 to 63 characters). Cannot be `kubernetes`. |
| `spec.serviceAccount.namespace` | Yes | Namespace of the identity source's `ServiceAccount`. |
| `spec.serviceAccount.name` | Yes | Name of the identity source's `ServiceAccount`. |

The built-in `kubernetes` identity source needs no registration object and cannot be registered as an `IdentitySource`.

`jita-controller` watches `IdentitySource` objects and mirrors accepted bindings into `AccessCatalog.status.sources` independently of providers (capped at 64 entries). If the count exceeds 64, it writes `status.sources` empty (failing closed), sets `SourcesSynced=False` (`SourcesCapExceeded`), and emits a `Warning` event while continuing to sync providers.

In addition to admission checks against `AccessCatalog.status.sources`, provider controllers directly read each external approval's live, non-terminating `IdentitySource` object (uncached) when activating a grant and on every active reconcile. Removing, deleting, or rebinding an `IdentitySource` denies pending approvals and revokes active grants approved through it.

Only cluster administrators should be allowed to create, update, or delete `AccessProvider` and `IdentitySource` objects. See [Security model](security.md#registration-trust).

## The kubernetes provider

The built-in `kubernetes` provider manages time-limited Kubernetes `RoleBinding` and `ClusterRoleBinding` grants.

### Target modes

The `kubernetes` provider supports both `Required` and `None` target modes and sets `displayName: Namespace`. Because it supports two modes, every `kubernetes` grant in the `AccessCatalog` must set `target` explicitly; omitting `target` marks the grant `Accepted=False` (`TargetModeRequired`).

- `target: Required`: creates a `RoleBinding` in the namespace named by `spec.target`.
- `target: None`: creates a `ClusterRoleBinding` cluster-wide; requests must omit `spec.target`.

Because the binding type comes from the grant's effective `target` mode rather than whether a request includes `spec.target`, omitting a target can never widen a `Required` grant.

### Grant configuration

Example `Required` grant with an allowlist `namespaceSelector`:

```yaml
- name: pod-exec
  provider: kubernetes
  defaultDuration: 30m
  maxDuration: 2h
  target: Required
  config:
    clusterRole: jita-pod-exec
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: In
          values:
            - app
            - staging
```

Example `None` grant:

```yaml
- name: cluster-admin
  provider: kubernetes
  defaultDuration: 15m
  maxDuration: 1h
  target: None
  config:
    clusterRole: cluster-admin
```

| Config field | Required | Description |
| --- | --- | --- |
| `clusterRole` | Yes | Name of the `ClusterRole` to bind. List it in the controller's `bind` `resourceNames` if the controller does not already hold all the role's permissions at the binding's scope. |
| `namespaceSelector` | No | Standard Kubernetes `LabelSelector` filtering target namespaces. Valid only on `target: Required` grants; rejected on `target: None` grants. |

Grant `config` is decoded strictly and unknown fields are rejected. `namespaceSelector` is the only namespace filter: the `kubernetes` provider enforces no built-in namespace floor.

Match namespaces by label or by name using the immutable `kubernetes.io/metadata.name` label. Prefer allowlists (`In` or positive label matches) over exclusions (`NotIn` combined with a protection label such as `jita.axolotl.cloud/protected` `DoesNotExist`), because an exclusion selector allows every future namespace by default.

> **Security note:** Keep jita's own namespaces (by default `jita-system` and `jita`) and system namespaces such as `kube-system` out of reach of `kubernetes` grants. A grant into jita's own namespaces can undermine jita itself, for example by reading controller or `jita-web` `ServiceAccount` tokens or modifying `AccessRequest` objects. When using exclusions, also exclude every namespace that holds subjects or credentials (such as `agents`, `flux-system`, `cilium-secrets`, or the sealed-secrets controller's namespace).

A missing target namespace fails `namespaceSelector` validation. Because the admission policy cannot read other namespaces' labels, a request for a non-matching namespace passes admission and is denied by the controller before approval. The controller also watches `Namespace` objects and denies pending requests or revokes active grants right away if a namespace's labels stop matching.

Every created `RoleBinding` or `ClusterRoleBinding` has one subject: the request's `spec.requester`. Each binding is labeled with `jita.axolotl.cloud/request-namespace`, `jita.axolotl.cloud/request`, and `jita.axolotl.cloud/request-uid`. The provider only revokes or reports as active a binding whose labels match the request exactly, and deletes with a UID precondition so it never touches a binding it did not create for that request.

## The talos provider

The built-in `talos` provider mints short-lived Ed25519 Talos Linux client certificates signed by a dedicated jita signing CA and delivers a ready-to-use `talosconfig` via [credential delivery](#delivering-short-lived-credentials) (`key: talosconfig`, `envVar: TALOSCONFIG`). With `jita run`, pass `--allow-credential-env=TALOSCONFIG` to export `TALOSCONFIG` to `talosctl`, or invoke `talosctl --talosconfig "$JITA_CREDENTIAL_FILE"`.

### Target modes

The `talos` provider supports both `Required` and `None` target modes and sets `displayName: Default node (cluster-wide)`. Set `target` explicitly when the `AccessProvider` advertises both modes, as it does by default. When it advertises only one mode, an omitted `target` uses that mode:

- `target: Required`: issues a `talosconfig` whose default `endpoints` and `nodes` point to the single node named by `spec.target` (looked up in `config.endpoints`). Requests naming a node outside `config.endpoints` are rejected. **This sets client defaults only — it is not a single-node security boundary**, because Talos `apid` forwards RPCs to other nodes in the cluster using the same client certificate.
- `target: None`: issues a `talosconfig` containing all endpoints listed in `config.endpoints`; requests must omit `spec.target`.

### Allowed roles

Ordinary grants can issue only `os:reader`. `os:admin` is allowed only as the sole role of an explicitly marked [break-glass grant](#break-glass-talos-administration). Grant validation and provisioning always reject `os:impersonator`, `os:etcd:backup`, and `os:operator`. The last two authorize `EtcdSnapshot`, which streams the raw etcd database containing every Kubernetes `Secret` (including `jita-system/jita-talos-ca`).

Use the in-cluster Tier 2 controller for routine reboots (including `--mode powercycle`), etcd snapshots, and OS or Kubernetes upgrades. It uses its own short-lived certificates rather than handing them to requesters.

> **Mandatory cluster prerequisite (Talos RBAC):** Before enrolling the jita signing CA or issuing any credentials, verify that `machine.features.rbac: true` is enabled on **every** Talos node that trusts the jita CA **and every reachable `apid` forwarding destination** in the cluster. When Talos RBAC is disabled on a node, `apid` grants every role (including `os:admin`) to any accepted client certificate; moreover, when an ingress control-plane `apid` forwards a request to another node, it authenticates with its own TLS identity, so an RBAC-disabled destination injects all roles even if that destination never trusted the jita CA directly.

Each minted certificate uses a fresh Ed25519 key pair, sets `Subject.Organization` to `config.roles`, sets `ExtKeyUsage` strictly to `[ExtKeyUsageClientAuth]`, and sets `NotAfter` to the grant's `status.expiresAt`.

### Grant configuration

Example grant defaulting to a single node (client default only; certificate is cluster-wide):

```yaml
- name: talos-node-reader
  provider: talos
  defaultDuration: 15m
  maxDuration: 1h
  target: Required
  config:
    roles:
      - os:reader
    endpoints:
      cp-1: 10.0.0.11
      cp-2: 10.0.0.12
      worker-1: 10.0.0.21
```

Example cluster-wide read-only grant:

```yaml
- name: talos-cluster-reader
  provider: talos
  defaultDuration: 15m
  maxDuration: 30m
  target: None
  config:
    roles:
      - os:reader
    endpoints:
      cp-1: 10.0.0.11
      cp-2: 10.0.0.12
      cp-3: 10.0.0.13
    contextName: prod-talos-reader
```

| Config field | Required | Description |
| --- | --- | --- |
| `roles` | Yes | `[os:reader]`, or `[os:admin]` when `breakGlass: true`. |
| `breakGlass` | No | Explicitly enables emergency `os:admin` certificate delivery. Defaults to `false`; not valid in `mode: controller`. |
| `endpoints` | Yes | Map of logical node name to Talos `apid` address (`IP`, `IP:port`, `hostname`, or `hostname:port`). When a port is present, `talosconfig` keeps it in `endpoints` and strips it for `nodes`. Keep this list restricted to intended endpoints/nodes. |
| `contextName` | No | Context name written into `talosconfig`. Defaults to `jita-<grant>`. |
| `serverCA` | No | PEM-encoded `CERTIFICATE`-only CA bundle embedded as `ca` in `talosconfig` to verify `apid`'s server certificate. Overrides the signing Secret's `ca.crt` / `tls.crt`. Non-certificate PEM blocks are rejected and parsed certificates are re-encoded cleanly. |

Grant `config` is decoded strictly and unknown fields are rejected.

### Break-glass Talos administration

Use a dedicated grant for incident recovery when narrow access or the in-cluster controller cannot do the job. Restrict its subjects and approvers explicitly; do not include it in routine wildcard access. Example `AccessCatalog.spec` excerpt (adjust the subject, group, and source to match your catalog and registered identity source):

```yaml
grants:
  - name: talos-break-glass
    provider: talos
    target: None
    defaultDuration: 10m
    maxDuration: 30m
    config:
      breakGlass: true
      roles: [os:admin]
      endpoints:
        cp-1: 10.0.0.11
        cp-2: 10.0.0.12
approvers:
  - name: talos-incident-approvers
    source: sso
    grants: [talos-break-glass]
    subjects: [incident-responders]
    when:
      - claim: groups
        values: [incident-approvers]
      - claim: auth_time
        maxAge: 5m
```

For example, `jita request talos-break-glass 10m "recover cp-2 during INC-123"` requests a 10-minute credential. Approve in `jita-web` after a fresh external sign-in. Direct Kubernetes CLI approvals do not carry the required sign-in evidence. The controller checks the recorded `auth_time` against the approval time and verifies the digest of the endpoints and duration shown at confirmation. The certificate expires at the original request deadline (at most 30 minutes); retries do not renew it.

The endpoints in `talosconfig` are client defaults, **not an authorization boundary**. Talos forwards requests between nodes, so the certificate can administer any reachable Talos node in the cluster. See [the security model](security.md#talos-break-glass) before enabling this grant.

### Signing CA, deployment, and revocation

Install the standalone `talos` provider manifests in `deploy/providers/talos/`:

```sh
kubectl apply -k deploy/providers/talos
```

`deploy/providers/talos` runs `jita-controller` under a dedicated `jita-talos-provider` `ServiceAccount` with `--provider=talos` and `--sync-catalog-status=false`, keeping the Talos signing CA isolated from `jita-controller`, `jita-web`, and requester namespaces.

- **Pinned CA storage boundary (`jita-system/jita-talos-ca`):** The `talos` provider reads its signing CA strictly from the `kubernetes.io/tls` Secret `jita-system/jita-talos-ca` (`tls.crt` and `tls.key`), and `deploy/providers/talos/rbac.yaml` grants only `jita-talos-provider` `get` access on that single `resourceName` in `jita-system`. Nothing copies the CA key elsewhere, and the provider rejects `jita-system` as a credential delivery or cleanup namespace so delivery RBAC and requesters never share the CA's namespace. Add the public certificate to Talos nodes via `machine.acceptedCAs` (and verify `machine.features.rbac: true` on every node and forwarding destination) rather than storing the Talos root `os` CA in Kubernetes. **Server CA requirement:** In the standard dedicated-client-CA install, `tls.crt` does not sign `apid`'s server certificate — populate the Secret's `ca.crt` key (or set `config.serverCA` per grant) with the public Talos OS CA that signs `apid`'s server certificate so `talosctl` can verify the TLS server chain. Both `tls.crt` and `ca.crt` must contain only `CERTIFICATE` PEM blocks; any non-certificate block is rejected and only re-encoded parsed certificates are embedded in `talosconfig`.
- `--talos-credential-namespaces`: comma-separated allowlist of requester namespaces where the provider may deliver credential `Secret` objects (`jita-system` is rejected). Duplicate the `jita-talos-provider-credentials` `Role` and `RoleBinding` from `deploy/providers/talos/rbac.yaml` into each listed namespace.
- `--talos-credential-cleanup-namespaces`: optional comma-separated list of retired requester namespaces kept in watch and orphan-cleanup scope (while rejecting new deliveries; `jita-system` is rejected) until drained.

**Revocation and session lifetime:** Releasing or revoking a grant deletes the Kubernetes `Secret`, `Role`, and `RoleBinding`, which stops future credential retrieval only. Talos `apid` checks certificate `NotAfter` during TLS handshakes, not per-RPC on already-established gRPC connections or streams. For emergency revocation, remove the compromised CA from `machine.acceptedCAs` on every node and terminate existing `apid` sessions — rotating or deleting the Kubernetes CA `Secret` alone does not revoke already-issued certificates.

### Tier 2: in-cluster `TalosUpgrade` operations (`mode: "controller"`)

Privileged Talos maintenance — OS upgrades (`UpgradeOS`), OS rollbacks (`Rollback`), Kubernetes upgrades (`UpgradeK8s`), node reboots including powercycle (`Reboot`), etcd snapshots (`EtcdSnapshot`), and dispatch fence clearance (`ClearFence`) — is never delegated to requesters as client certificates. Instead, an agent creates a `TalosUpgrade` object (`jita.axolotl.cloud/v1alpha1`) in the `jita` namespace, requests a `mode: "controller"` `talos` grant whose `spec.target` pins that exact object by `<name>@<uid>`, and waits for human approval. `jita-web` resolves the bound `TalosUpgrade` by UID, computes a SHA-256 `planDigest` over the exact operation, target nodes, resolved `apid`, `etcdEndpoints`, and `UpgradeK8s` control-plane endpoint addresses, image/version, reboot/dry-run mode, policy bounds (`allowedImagePattern`, `maxMinorStep`, `maxVersion`, `maxSnapshotBytes`), read-only `ClearFence`/`Rollback` evidence (including target upgrade name and UID), and UID, displays the complete resolved plan and `planDigest` visibly before confirmation, and records `planDigest` on the `AccessRequest` approval entry (`status.approvals[].planDigest`); missing or UID-mismatched objects block approval, and any post-confirmation endpoint or policy drift fails closed (returning HTTP 409 on confirmation drift and aborting before any RPC dispatch).

When the `AccessRequest` becomes `Granted`, the `talos` provider's in-cluster `TalosUpgrade` controller executes the approved operation itself using ephemeral, per-call client certificates minted from `jita-system/jita-talos-ca` (capped at 5 minutes or the remaining grant lifetime, with least-privilege roles: `os:admin` for live `UpgradeOS`/`UpgradeK8s`/`Rollback` and for the read-only evidence session of a `ConfigPatch` preview, `os:operator` for `Reboot`, `os:etcd:backup` for `EtcdSnapshot`, `os:reader` for health checks, read-only evidence gathering, and `UpgradeK8s` dry-run). Every RPC context is bounded by the grant's `expiresAt` deadline. Certificate private keys live only in controller memory, are never written to a `Secret` or exposed to any requester, and are explicitly zeroed (both PEM buffers and the controller-owned `ed25519.PrivateKey` slice) when the client closes.

#### Controller-mode grant configuration

Controller-mode grants must use `target: Required` (pinning `<talosupgrade-name>@<uid>`) and omit `roles`:

```yaml
- name: talos-upgrade-os
  provider: talos
  defaultDuration: 30m
  maxDuration: 2h
  target: Required
  config:
    mode: controller
    operation: UpgradeOS
    endpoints:
      cp-1: 10.0.0.11:50000
      cp-2: 10.0.0.12:50000
      cp-3: 10.0.0.13:50000
      worker-1: 10.0.0.21:50000
    etcdEndpoints:
      cp-1: 10.0.0.11:50000
      cp-2: 10.0.0.12:50000
      cp-3: 10.0.0.13:50000
    # Pin the exact 64-hex Image Factory schematic ID rather than wildcarding it.
    allowedImagePattern: '^factory\.talos\.dev/installer/<pinned-64-hex-schematic-id>:v1\.[0-9]+\.[0-9]+$'
    maxMinorStep: 1
    maxVersion: v1.12.9

- name: talos-upgrade-k8s
  provider: talos
  defaultDuration: 30m
  maxDuration: 2h
  target: Required
  config:
    mode: controller
    operation: UpgradeK8s
    endpoints:
      cp-1: 10.0.0.11:50000
      cp-2: 10.0.0.12:50000
      cp-3: 10.0.0.13:50000
      worker-1: 10.0.0.21:50000
    etcdEndpoints:
      cp-1: 10.0.0.11:50000
      cp-2: 10.0.0.12:50000
      cp-3: 10.0.0.13:50000
    maxMinorStep: 1
    maxVersion: v1.33.9

- name: talos-reboot
  provider: talos
  defaultDuration: 15m
  maxDuration: 1h
  target: Required
  config:
    mode: controller
    operation: Reboot
    endpoints:
      worker-1: 10.0.0.21:50000
    etcdEndpoints:
      cp-1: 10.0.0.11:50000
      cp-2: 10.0.0.12:50000
      cp-3: 10.0.0.13:50000
    allowPowercycle: true

- name: talos-etcd-snapshot
  provider: talos
  defaultDuration: 15m
  maxDuration: 30m
  target: Required
  config:
    mode: controller
    operation: EtcdSnapshot
    endpoints:
      cp-1: 10.0.0.11:50000
    maxSnapshotBytes: 2147483648

- name: talos-clear-fence
  provider: talos
  defaultDuration: 15m
  maxDuration: 30m
  target: Required
  config:
    mode: controller
    operation: ClearFence
    endpoints:
      cp-1: 10.0.0.11:50000
      cp-2: 10.0.0.12:50000
      cp-3: 10.0.0.13:50000
    etcdEndpoints:
      cp-1: 10.0.0.11:50000
      cp-2: 10.0.0.12:50000
      cp-3: 10.0.0.13:50000

- name: talos-rollback
  provider: talos
  defaultDuration: 30m
  maxDuration: 1h
  target: Required
  config:
    mode: controller
    operation: Rollback
    endpoints:
      cp-1: 10.0.0.11:50000
      cp-2: 10.0.0.12:50000
      cp-3: 10.0.0.13:50000
    etcdEndpoints:
      cp-1: 10.0.0.11:50000
      cp-2: 10.0.0.12:50000
      cp-3: 10.0.0.13:50000
```

| Config field (`mode: controller`) | Required | Description |
| --- | --- | --- |
| `mode` | Yes | Must be `"controller"` (default `"cert"` issues Tier 1 `os:reader` `talosconfig` Secrets). |
| `operation` | Yes | One of `UpgradeOS`, `UpgradeK8s`, `Reboot`, `EtcdSnapshot`, `ClearFence`, `Rollback`, `NodeMaintenance`, `ConfigPatch`. Must match `TalosUpgrade.spec.operation`. `ConfigPatch` must use this exact key spelling. |
| `endpoints` | Yes | Map of allowed node names to Talos `apid` addresses. Every node in `TalosUpgrade.spec.nodes` must exist in `endpoints`. For `UpgradeK8s` (which is cluster-wide), `endpoints` must cover every Kubernetes node in the cluster. For `ClearFence`, `endpoints` defines the read-only `os:reader` nodes the controller is allowed to probe when gathering evidence. For `Rollback`, `endpoints` includes the target node and peer nodes probed for health before dispatch. |
| `etcdEndpoints` | No | Optional map of control-plane etcd endpoints used for quorum health probes (defaults to `endpoints`). Set this when targeting worker nodes or when `endpoints` contains non-etcd nodes. |
| `allowedImagePattern` | `UpgradeOS` | Anchored (`^...$`) RE2 regex every `UpgradeOS` installer image must match (required for `UpgradeOS`, and for `NodeMaintenance` when `nodeMaintenance.allowedActions` includes `UpgradeOS`). Always pin the exact Image Factory schematic ID rather than wildcarding it (for example `[0-9a-f]{64}`), because a schematic ID encodes kernel arguments and system extensions that a wildcard would allow requesters to change. |
| `maxMinorStep` | No | Maximum allowed minor version jump (`0` or `1`; `1` by default; `UpgradeOS` and `UpgradeK8s` only). Downgrades and major jumps are always rejected. |
| `maxVersion` | No | Optional upper semver bound (`vX.Y.Z` or `X.Y.Z`) for `UpgradeOS` and `UpgradeK8s`. |
| `allowPowercycle` | No | Required (`true`) before `UpgradeOS` or `Reboot` accepts `powercycle` reboot mode (default `false`). |
| `requireFullQuorum` | No | Require every distinct voting etcd member across `etcdEndpoints` (or `endpoints`) to be healthy with an agreed leader and membership, and every target Kubernetes node to be `Ready` (default `true`). |
| `maxSnapshotBytes` | No | Maximum streamed etcd snapshot size in bytes for `EtcdSnapshot` (default 2 GiB, maximum 16 GiB). |
| `configPatch.allowedEdits` | `ConfigPatch` | 1–16 `{path, valuePattern}` entries. `path` is an exact leaf from the [provider ceiling](#previewing-machine-config-patches-configpatch); `valuePattern` is an anchored (`^...$`) RE2 expression every new value must match in full (jita compiles it as `\A(?:...)\z`). `ConfigPatch` forbids every other policy field, including `etcdEndpoints`, and requires every `endpoints` value to be the node's own IP address (optionally with a port), not a DNS name. |
| `serverCA` | No | PEM-encoded `CERTIFICATE`-only CA bundle used by the controller to verify `apid`'s server certificate (overrides `ca.crt` in `jita-system/jita-talos-ca`). |
| `maintenance` | No | Read-only node maintenance check configuration (`operation: Reboot`), or the gate configuration of a `NodeMaintenance` grant, where it's required. A `Reboot` grant with `config.maintenance` pairs strictly with `TalosUpgrade` objects that set `spec.maintenance`; every effective field is bound into the approved `planDigest`. See [Read-only maintenance checks](#read-only-maintenance-checks-specmaintenance). |
| `nodeMaintenance` | `NodeMaintenance` | `allowedActions` (required, a non-empty subset of `Reboot` and `UpgradeOS`); `allowedVMIs` (up to 16 `{namespace, name}` VMIs the run may live-migrate off the node; a run migrates at most one, and any other VMI on the node, or a second one, fails the preflight); `migrationTimeout` (default `10m`), `drainTimeout` (default `15m`), `windowTimeout` (default `10m`), and `restoreTimeout` (default `20m`), each at most `1h`; `minGrantRemaining` (default `60m`, between `15m` and `2h`), the grant lifetime a run needs left at preflight; and `postUncordonHold` (default `15m`, between `1m` and `1h`), how long after the previous run's uncordon a run's preflight waits before it reads the cluster. See [Node maintenance](#node-maintenance-nodemaintenance). |

Controller flags for Tier 2:

- `--talos-node-maintenance` (default `false`): kill switch for `NodeMaintenance`. While it's off, every `NodeMaintenance`, including one under way, ends `Failed` with a status-only write; see [Node maintenance](#node-maintenance-nodemaintenance).
- `--talos-etcd-snapshot-dir`: controller-local absolute directory (for example a mounted backup PVC) where `EtcdSnapshot` atomically writes `0600` snapshot files. Requesters cannot choose paths or read snapshot bytes back; if empty, `EtcdSnapshot` fails closed.

**Sizing for etcd snapshots.** On disk-backed storage, the controller's memory doesn't grow with the snapshot or with `maxSnapshotBytes`, but the snapshot directory does:

- **Memory.** The snapshot streams through a fixed copy buffer and gRPC's flow-control window, and the controller writes it in 16 MiB steps, calling `fsync` and dropping each step from the page cache before the next. Dirty pages count against the container's memory limit until writeback finishes, so without that a snapshot on slow network storage, such as Ceph RBD, filled the limit: 0.6.1 was OOM-killed at 128Mi partway through its second snapshot of the day, which was 133 MB. Under a 128 MiB cgroup limit on network storage, a process that runs the same gRPC stream and write path now peaks at 38 to 57 MiB for snapshots from 256 MiB to 1 GiB, and a provider's Pods in a three-node cluster peaked at 28 to 53 MiB of resident memory (`container_memory_rss`) over a week. The shipped request and limit of 256Mi cover both together, with room for garbage collection. Raise them for a larger cluster's informer caches, not for a larger `maxSnapshotBytes`.
- **Storage.** Each attempt writes a temporary file of up to `maxSnapshotBytes` next to the snapshots already in the directory, and the controller never deletes old snapshots. Give the volume room for `maxSnapshotBytes` (2 GiB by default) plus every snapshot already in the directory, and prune them yourself. A full volume fails the snapshot without exposing the path.
- **No tmpfs.** Don't point `--talos-etcd-snapshot-dir` at a memory-backed volume, such as an `emptyDir` with `medium: Memory`. Its pages can't be dropped, so every snapshot in it counts against the memory limit. If you must, size the limit for `maxSnapshotBytes`, every snapshot you keep there, and the provider's usual memory.

**Single controller per Talos cluster:** Exactly one Talos upgrade controller — watching one upgrade namespace and holding one leader-election `Lease` — must manage each Talos cluster. Cluster-wide mutual exclusion and post-operation dispatch fences are coordinated across `TalosUpgrade` objects in that controller's namespace under a single leader-election `Lease`; running multiple independent controllers or separate namespaces against the same Talos cluster bypasses mutual exclusion.

#### Dispatch fences and clearing a fence (`ClearFence`)

Before sending any mutating RPC for `UpgradeOS`, `Rollback`, `Reboot`, or live `UpgradeK8s`, the controller attaches the `jita.axolotl.cloud/talos-upgrade-fence` finalizer and records a dispatch fence (`status.nodes[].dispatchedAt`, plus `preBootID`, `nodeIdentity`, and `hardwareUUID` for per-node operations). While a fence is active, cluster-wide mutual exclusion blocks any subsequent `UpgradeOS`, `Rollback`, `UpgradeK8s`, `Reboot`, or `EtcdSnapshot` from starting or dispatching.

The controller releases a dispatch fence automatically **only** in two cases:

- the operation completes normally and reaches `Succeeded` after passing all post-operation checks; or
- the mutating RPC is **known not to have been sent** (for example, live authorization failed or a read-only `UpgradeK8s` preflight — including node discovery, Talos version compatibility, or Kubernetes compatibility checks — failed before any mutating call was armed or dispatched), in which case the controller clears that unsent node's `dispatchedAt` and removes the finalizer even if the `TalosUpgrade` was concurrently marked `Failed` or `Cancelled`.

For a known-unsent `UpgradeOS` or `Rollback`, the controller restores boot lineage independently of clearing `dispatchedAt`. If the status write fails, the dispatch fence can still require `ClearFence`, but it does not prevent lineage restoration.

Every other fence — including a `Failed`, `Cancelled`, expired, revoked, or deleted `TalosUpgrade` with an ambiguous or in-flight dispatched RPC — stays held indefinitely, and the `jita.axolotl.cloud/talos-upgrade-fence` finalizer prevents garbage collection from dropping the fence. The `jita-talosupgrade` `ValidatingAdmissionPolicy` rejects unrelated finalizers at creation. On update, it guards only `jita.axolotl.cloud/talos-upgrade-fence`, allowing Kubernetes garbage collection to manage finalizers such as `foregroundDeletion`.

A controller shutdown or lost leadership never ends a run. The controller writes no terminal status and leaves the finalizer in place, and the next leader resumes from the stored status. Revocation, release, and expiry still cancel in-flight work. A terminal write that conflicts with a newer `Running` status is dropped and retried from a fresh read, so a deposed leader can't end the new leader's run or erase its dispatch fence.

For `UpgradeOS`, `Rollback`, and `Reboot`, the controller also records `status.nodes[].waitDeadline` (`dispatchedAt` plus the node wait timeout, 10 minutes by default) with the fence. If the controller restarts or a status write fails after dispatch, it never resends the RPC. Instead, it repeats the read-only post-operation check until `waitDeadline`: a new boot on the same machine, the expected Talos version, healthy services, etcd quorum, and a `Ready` Kubernetes node. If the check passes, the node succeeds and the fence is released. If the deadline passes first, or the endpoint reports a different machine, the run ends `Failed` with the fence held. Revocation or expiry while waiting ends it `Cancelled`, also with the fence held. A fence written before `waitDeadline` existed uses `dispatchedAt` plus the current timeout.

`EtcdSnapshot` is read-only and never holds a dispatch fence or requires `ClearFence`. It records `dispatchedAt` to prevent replay and uses the same protected finalizer only around the stream and file write. Deletion cannot drop mutual exclusion before that work stops; the controller removes the finalizer when the attempt exits or on reconciliation after a restart.

To clear a held fence after inspecting the cluster, run a human-approved `ClearFence` operation:

1. Create a `TalosUpgrade` in the same namespace with `spec.operation: ClearFence` and `spec.clearFence.targetUpgrade: <fenced-upgrade-name>` (and empty `spec.nodes`).
2. Create an `AccessRequest` for a `mode: controller` grant with `operation: ClearFence` targeting `<clear-fence-name>@<uid>`.
3. While the `AccessRequest` is `Pending`, `jita-talos-provider` gathers read-only evidence using an ephemeral `os:reader` certificate scoped to `config.endpoints` / `config.etcdEndpoints` and the Kubernetes Node API, and writes it to `status.clearFence`:
   - per fenced node: Talos version, boot ID before and after (and whether it changed on the same node identity), Talos service health (using the service classification rules below, so the checkless `dashboard` service is not reported unhealthy), etcd membership and health, and Kubernetes `Node` `Ready` status and kubelet version;
   - cluster-wide etcd membership and health summary plus the timestamp when evidence was gathered.
   Evidence gathering fails closed if the Talos client-signing CA `Secret` is unavailable, so restore the signing `Secret` before approving a `ClearFence` (unreachable Talos endpoints after client setup still record probe errors in `status.clearFence` for human review).
4. Approve only in `jita-web`. It displays the published evidence revision, digest, and time remaining. Evidence is valid for five minutes from collection. Unapproved evidence refreshes with two minutes remaining, and approval requires more than two minutes of validity. If it refreshes before confirmation, reload and review the new snapshot; if the approved evidence expires before dispatch, submit a new request.
5. Once approved and `Granted`, `jita-talos-provider` re-verifies live authorization and evidence freshness immediately before writing (including on conflict retries), records `status.fenceCleared` on the named target `TalosUpgrade` (also transitioning a still-non-terminal deleting target to `Cancelled` in the same conditional status update), records the result on the `ClearFence` itself (condition `TargetFenceCleared`, whose message is the result) before it removes the target's finalizer (`jita.axolotl.cloud/talos-upgrade-fence`, or `jita.axolotl.cloud/talos-maintenance` for a `NodeMaintenance`), and marks the `ClearFence` `TalosUpgrade` `Succeeded`. A restart after that record finishes the `ClearFence` from it, even if the released target has since been deleted. As for a `NodeMaintenance`, a revocation or release only cancels a `ClearFence`'s in-flight work; the serialized reconciler writes its outcome, so a revocation between the target write and that record can't label a done clear `Cancelled`. For a `NodeMaintenance` target, the recovery replaces the stop's guidance in every copy on the target: its message, its node's message, and its `Complete` condition. The stop's own text isn't repeated there; `status.nodes` keeps its reason. `ClearFence` never calls any mutating Talos RPC.

#### Rolling back a Talos OS upgrade (`Rollback`)

`Rollback` reverts a single node to the previous Talos OS version installed before a `Succeeded` or `Failed` `UpgradeOS` `TalosUpgrade` in the same namespace. Kubernetes rollbacks are not supported (`UpgradeK8s` targets are rejected).

- **Target binding and preconditions:** `spec.nodes` must name exactly one node and `spec.rollback` names `targetUpgrade` (bound by name and UID in the approved `planDigest`) and `toVersion` (which must equal the target `UpgradeOS` object's recorded `fromVersion` for that node). If a `Failed` `UpgradeOS` still holds an active dispatch fence, clear its fence with `ClearFence` first. Both during pre-approval evidence gathering and immediately before writing the dispatch fence, the controller verifies:
  - the target node is currently running the `UpgradeOS` target version and reports both the exact SMBIOS `hardwareUUID` (read via `os:reader` from COSI `hardware.SystemInformation`, failing closed if unreadable or empty) and the `nodeIdentity` (hostname) recorded on the target `UpgradeOS` for that node;
  - per-node boot lineage from the controller-owned `ConfigMap` `jita-system/jita-talos-boot-lineage` (writable only by `jita-talos-provider`; requesters have no RBAC on it): before writing the dispatch fence for any `UpgradeOS` or `Rollback`, the controller records the candidate dispatch (`hardwareUUID`, `nodeIdentity` for display, `talosUpgradeUID`, `operation`, and `dispatchedAt`) keyed by the node's verified SMBIOS `hardwareUUID` (never by hostname, grant-local endpoint name, or address). It saves the previous entry in the same write and refuses to dispatch if that write fails. Without a durable dispatch timestamp, or when the controller clears the timestamp because the RPC was known not sent, it compare-and-swaps the previous entry back (or removes the candidate if there was no previous entry). Recovery retries on API errors and does not overwrite newer lineage. A `Rollback` is allowed only when the lineage entry matches its target `UpgradeOS` UID; its own UID is also accepted during live checks once that `Rollback` has written its candidate. Renaming a node cannot bypass lineage, later dispatches supersede the target even if their `TalosUpgrade` objects are deleted, and the same endpoint name can refer to different machines without making their lineage overlap. A missing lineage `ConfigMap` or missing node entry fails closed. Because Talos has no read-only RPC exposing `LoaderEntryDefault`, out-of-band OS upgrades or rollbacks performed outside `jita` are not detected;
  - every other node in the cluster has healthy Talos services and is Kubernetes `Ready` (the precheck exempts only the single Kubernetes node matching the verified rollback target by IP or verified Talos identity, never by grant-local endpoint name alone; any other `NotReady` node fails the precheck);
  - etcd maintains voting quorum strictly without the target node (excluded by node name, canonical address, and reported etcd member hostname): when `requireFullQuorum` is `true` (the default), every non-target voting member must be healthy; when `false`, a strict voting majority without the target is required (the target node itself may be unhealthy or `NotReady`).
- **Pre-approval evidence:** While the `AccessRequest` is `Pending`, `jita-talos-provider` gathers read-only evidence using an ephemeral `os:reader` certificate and Kubernetes Node reads and persists it to `status.rollback`. `jita-web` shows the target node, its verified `nodeIdentity` and `hardwareUUID`, `current -> rollback` version, reason, no-drain warning, target node state, cluster etcd quorum status, and peer node health. The same web-only confirmation and five-minute freshness rules as `ClearFence` apply. Waiting for mutual exclusion does not extend the window; expired evidence cannot authorize a dispatch.
- **No cordon or drain:** Like `Reboot` (and unlike `UpgradeOS`, where Talos itself cordons and drains during its upgrade sequence), `Rollback` reboots the node directly without cordoning, draining, or respecting `PodDisruptionBudget`s. Drain workloads off the node before requesting or approving a rollback.
- **Execution and post-op proof:** On execution, the controller enforces cluster-wide mutual exclusion, the `jita.axolotl.cloud/talos-upgrade-fence` finalizer, a dispatch fence persisted before the RPC, and the `ClearFence` recovery path. It mints a short-lived `os:admin` certificate scoped solely to the target node's endpoint; the RPC allowlist for `Rollback` permits only `/machine.MachineService/Rollback` (read-only checks run separately with `os:reader`). On Talos `systemd-boot` Secure Boot (UKI) installs, `MachineService/Rollback` reverts the UEFI `LoaderEntryDefault` variable to the previous UKI retained on the EFI System Partition and reboots the node (skipping `kexec` under Secure Boot; TPM2 disk unlock continues to work via signed PCR 11 policy authorization embedded in the previous UKI). The controller waits for post-op proof — a new boot ID on the same `hardwareUUID` and `nodeIdentity`, the `fromVersion` running, healthy Talos services, etcd quorum, and the Kubernetes node `Ready` — before marking `Succeeded` and releasing the fence.

#### Read-only maintenance checks (`spec.maintenance`)

A maintenance check observes a single node and reports whether the maintenance predicates hold, without changing anything. It evaluates four predicates and records every gate in `status.maintenance`:

- **PreDisruption:** whether it is safe to start disrupting the target node. The base gates check etcd voter quorum (requiring a strict majority of the roster after excluding the target), membership agreement, and alarms, ready and schedulable Kubernetes nodes on matching versions with no `jita.axolotl.cloud/maintenance-cordon` marker, the PodReady condition of the mirror `kube-apiserver` Pod on every approved control-plane node, zero pending CSRs, `jita-talos-provider` running off the target, target Pod eligibility and conservative PDB eviction semantics, live-migratable VMIs on the target that are `Running`, not terminating, and not mid-evacuation, and recent core crash loops or OOM kills. Optional config blocks add Ceph health, OSDs, mons, placement groups, pools, cluster status, and Rook PDBs; CloudNativePG health, primary handoff readiness, and backup age; Argo CD sync and health; Istio ambient mesh DaemonSets and enrollment; Cilium BGP sessions against the expected peer and family identities, with the advertised route total; surviving-node memory; workload readiness; and webhook ready endpoints.
- **Window:** whether verified off-target survivors can carry the cluster while the target node is down: non-target etcd members healthy and agreeing on a strict majority, other nodes Ready, Ceph placement groups active with only target-host OSD/mon losses and no global OSD flag other than `ceph.passFlags`, per-host OSD flags only with manual scoping, verified off-target Ready non-terminating workload replicas, verified off-target webhook endpoints, and verified off-target CloudNativePG `-rw` endpoints. A backend counts as a verified survivor only when it is a Ready Pod on a live, Ready, non-target Node; an endpoint must also name that Pod by exact UID and carry its Pod IP. Each Pod counts once, and each DaemonSet counts once per survivor node.
- **SafeToUncordon:** whether the returned target node can take workloads again: target Node Ready, API server reachability to kubelet logs, healthy Talos services, the PodReady condition of the target's mirror `kube-apiserver` Pod on control-plane targets, full etcd membership, no pending CSRs for the target, configured node agents and mesh agents Ready, and target BGP peers established.
- **Restored:** whether the whole cluster has recovered: Ceph health, OSD, mon, placement-group, host-flag, and PDB recovery, no Pending Pods or stuck volume attachments, ambient mesh enrollment, CloudNativePG health and archiving, full workload readiness, BGP, Argo CD health and sync, and core recent OOM/crash state.

Every source is observed through read-only interfaces across an observation interval recorded as `[status.maintenance.observedAt, status.maintenance.observedFinishedAt]` (memoized per check, not an atomic cluster snapshot). Prometheus queries are evaluated at a common query timestamp (`observedAt`) with per-series freshness and identity validation. A missing, stale, or future-dated source, an unserved required API, or unprovable off-target placement produces `Unknown`, which never counts as passing. `status.maintenance` also records the matched Kubernetes Node name, UID, and address, a Pod summary by class, and each predicate's gates with `Pass`, `Fail`, `Unknown`, or `Skipped` results. When evaluation finishes and live authorization still holds, the `TalosUpgrade` becomes `Succeeded` with a one-line predicate summary in `status.message` and its node marked `Skipped`; it does not mean every predicate passed. A predicate failure is reported in `status.maintenance`, not as a failed `TalosUpgrade`.

Some required runbook facts have no read-only source. Each is a **manual** gate (`manual: true`): always blocking, always `Unknown`, with a message saying what to check. They are `apiserver-readyz` and `target-apiserver-readyz` (jita reads the mirror Pod's PodReady condition, not each `/readyz`), `ceph-balancer`, `mesh-live-traffic` (istio-cni enrollment logs and ztunnel `:15008` refusals), `rgw-data-path`, `boot-proof` (a check dispatches no reboot), `ceph-noout-scope` while `OSD_FLAGS` is active (health detail does not say which flag is set on which host), and `provider-placement` when the provider's Pod identity is not configured. Each predicate therefore reports two results:

- `passed` is runbook readiness. It is true only when every blocking gate passed, manual ones included, so a check cannot make it true while manual gates remain.
- `observedSubsetPassed` is true when every blocking gate jita could observe passed. `manualVerification` lists the manual gates a person still has to verify. The summary shows this as `observed-subset-pass(manual:...)`, never as `pass`.

A result is a point-in-time observation. `status.maintenance.validUntil` is when its oldest input ages past its limit: Prometheus samples (from their scrape timestamps, at most `60s`), the CephCluster status (from `lastChecked`, at most `2m`), Kubernetes and Talos reads (counted from `observedAt`, with the Prometheus limit), each CloudNativePG backup (from `lastSuccessfulBackup`, with `maxBackupAge`), and any Pending Pod grace exception (capped at that Pod's grace deadline). If the result has expired by the time evaluation finishes, the check records it with `expired: true`, reports every predicate as not passing, and ends `Failed`. The status write for a `Succeeded` result is bounded by the earlier of `validUntil` and the grant's expiry, and by cancellation. If that write is cut off, the check ends `Failed` (evidence expired) or `Cancelled` (authorization ended) with the result marked expired. Publication cannot be atomic with revocation of the separate `AccessRequest`: a write already on its way to the API server when the request is revoked can still commit. After `validUntil`, a recorded result is history, not current readiness.

**Identity and coverage.** Each check resolves the target and every approved etcd member endpoint to a Kubernetes Node by address and compares Node UIDs, never logical names. The member on the target's Node is excluded from the surviving quorum and from survivor RPCs even when its name differs from the target's grant-endpoint name or its endpoint uses another address of the same Node. An address that matches no Node or several, or two members on one Node, makes the etcd gates `Unknown`. A target that no member resolves to is a verified worker, so its `target-apiserver-readyz` gate is not applicable. `ceph.metricSelector` is required and binds every Ceph query, including capacity, to one explicitly configured cluster/exporter identity; if the selector is absent, a series does not match it, or a companion series comes from a different exporter than `ceph_health_status`, the Ceph gate reports `Unknown`. The matcher must uniquely identify the intended Ceph cluster using a stable scrape label present on every Ceph series (for example a relabeled Ceph FSID, which the operator must select and verify in Prometheus); a shared `job` label alone is insufficient, and pinning the single mgr Pod `instance` address turns the Ceph gates `Unknown` after a legitimate mgr failover. `ceph_pool_metadata` must list exactly `ceph.pools` for both the pool and placement-group gates, and every pool must appear once in `ceph_pg_total`, `ceph_pg_active`, and `ceph_pg_clean`. The health and active `ceph_health_detail` set is cross-checked against the named CephCluster's `status.ceph.health` and complete `status.ceph.details` even when every detail row is inactive or absent, so a stale or partial vector cannot hide a flag. Endpoint evidence counts only EndpointSlices owned by the live Service (by UID) whose Pod references stay in the Service's namespace. Every PDB matching an OSD Pod is counted before any handoff decision, so overlapping budgets fail even when one has slack; only a sole OSD budget verifiably owned by the live configured CephCluster (by `ceph.rook.io/v1` controller reference and UID) is treated as a Rook handoff prerequisite, not current evictability, and stale ownership is not exempt. The default `rook-ceph-osd` budget counts only when it is controlled by that live CephCluster and its selector covers observed OSD Pods; missing or stale ownership or unproven selector coverage makes `rook-pdbs` `Unknown`. Eviction's fast path for Pending Pods is honoured. In `Restored`, a Pending Pod passes only while bound to a scheduled node, before its grace deadline, with positive container-creation startup evidence (a Waiting `ContainerCreating` or `PodInitializing` state) for at most five minutes; absent startup evidence or an invalid creation timestamp reports `Unknown`, and `validUntil` is capped at the earliest applicable grace deadline.

**Pass-wide Ceph flags.** By default any cluster-wide OSD flag (`OSDMAP_FLAGS`) fails, which suits a one-off reboot under Rook's per-host `noout`. A runbook that sets `noout` once for a whole pass sets `ceph.passFlags: [noout]`. PreDisruption's `ceph-flags` and Window's `ceph-health-checks` then require exactly those flags, so a run can't start before the pass's Ceph prep. Every predicate accepts the `OSDMAP_FLAGS` warning they raise: `ceph-health` and `ceph-cluster-status` pass `HEALTH_WARN` when `OSDMAP_FLAGS` for exactly those flags is the only active check, and Restored accepts the flags set or cleared. The exact flag set comes from the CephCluster's copy of Ceph's summary (`status.ceph.details.OSDMAP_FLAGS.message`, for example `noout flag(s) set`), which lists every flag. Each of the mgr's `ceph_osd_flag_<flag>` gauges must agree with it, or the gate is `Unknown`. Per-host and per-OSD flags (`OSD_FLAGS`) still fail `ceph-flags`. The balancer has no read-only source and stays the manual `ceph-balancer` gate.

**Single-instance CloudNativePG primaries.** `target-cnpg-handoff` fails when a single-instance primary on the target needs a supervised hand-off or a planned outage. A primary whose Cluster sets `spec.enablePDB: false` and that no PodDisruptionBudget matches passes: a drain evicts it with its full termination grace, and it restarts on another node. The gate's message lists those primaries, because each is a database outage of a few minutes. `target-pods` checks every single-instance primary against the live PDBs like any other Pod, so a remaining primary PDB also shows there as a blocked eviction.

**Mixed OS versions.** `nodes` requires one kubelet version and, by default, one OS image (`status.nodeInfo.osImage`) across all nodes. For a rolling OS pass, a grant admin can set `config.maintenance.osImages` to the exact source and destination image strings so read-only checks can pass mid-rollout. A caller that supplies the target's `OSImages` overrides the grant list. When either list is in use, every node must run one of its images. Remove the grant list after the pass to restore the single-image rule.

An omitted `config.maintenance` block becomes a manual `<block>-unconfigured` gate on the predicates that block would check, so `passed` always means the whole runbook, not the configured subset. Cilium's BGP status has no observation time, so a healthy last-known status is reported as a manual gate asking for a current session check; an unhealthy status still fails.

`provider-placement` compares the node of the Pod running the check with the target. The provider reads its own Pod identity from `POD_NAMESPACE`, `POD_NAME`, and `POD_UID`; `deploy/providers/talos/deployment.yaml` sets them through the downward API. Without them the gate is manual.

The check is strictly read-only:

- It mints only an ephemeral `os:reader` Talos certificate, never sends a mutating Talos RPC, makes no arbitrary outbound HTTP requests, and reads Kubernetes state through the provider ServiceAccount's read-only RBAC.
- It writes only its own `TalosUpgrade.status` (through the normal approved status writer); it creates no Kubernetes objects, takes no lock, holds no Ceph flag, and does not attach the `jita.axolotl.cloud/talos-upgrade-fence` finalizer.
- Because it has no side effects, a check runs on an isolated controller worker pool (`talosupgrade-maintenance-check`) so it neither blocks nor is blocked by fenced write reconciliations (which remain serialized at `MaxConcurrentReconciles=1`).
- It still requires a normal approved `AccessRequest` bound to `<talosupgrade-name>@<uid>`. The `jita-talosupgrade` admission policy and live grant verification apply unchanged, and the check propagates cancellation/expiry errors and reverifies live authorization before publishing `Succeeded`, so an expired, released, revoked, or drifted grant will not publish when the final live check or cancellation detects it; as noted above, a status write already in flight when the request is revoked can still commit.

Enable checks with a `mode: controller` grant whose `operation` is `Reboot` and that sets `config.maintenance`. Create a `TalosUpgrade` with `operation: Reboot`, exactly one node, the required `reboot: {}` block, and `spec.maintenance: {dryRun: true}` (the schema requires the Reboot block even though nothing is rebooted; `jita-web` leads the approval screen with **Read-only maintenance check**). Grants and requests pair strictly: a grant with `config.maintenance` authorizes only `TalosUpgrade` objects with `spec.maintenance`, and `spec.maintenance` requires such a grant. Only `dryRun: true` is accepted, and CRD CEL rejects `spec.maintenance` unless the operation is `Reboot` with exactly one node. `config.maintenance` and the effective etcd `(member name, endpoint)` bindings are admin-owned, validated while parsing the grant, and bound into `planDigest`, so changing any expectation or swapping member endpoints requires fresh approval.

`config.maintenance` fields (all optional; an omitted block gets a manual `<block>-unconfigured` gate on the predicates it would cover, so omitted blocks have manual coverage rather than silently disabled gates):

| Field | Description |
| --- | --- |
| `prometheus` | Prometheus source queried through the API server service proxy: `namespace` (default `monitoring`), `service` proxy name (default `http:prometheus-k8s:web`), and `nodeLabel` (default `instance`). Required by the Ceph and memory gates. |
| `maxSampleAge` | Maximum age of a Prometheus sample before its gate reports `Unknown` (default and maximum `60s`). |
| `minMemAvailableGiB` | Minimum `MemAvailable` on every non-target node in GiB (`0` disables). Requires `prometheus`. |
| `osImages` | One or two distinct, exact `status.nodeInfo.osImage` strings allowed for all nodes. Omit to require one common image unless the caller supplies the target images. |
| `ceph` | Expected Rook Ceph topology: `namespace` (`rook-ceph`), `cluster` (`rook-ceph`), required `metricSelector` (exact PromQL label matchers binding Ceph metrics, including capacity, to this cluster/exporter identity; use a stable, cluster-unique scrape label such as a relabeled Ceph FSID that survives mgr failover, not a shared `job` label or the mgr Pod `instance`), `osds` mapping host to OSD IDs (keys must equal both the Kubernetes Node name and the CRUSH host bucket name; `ceph-pools` cross-checks them against both the CRUSH tree and the `ceph-osd-id` labels of non-terminating `rook-ceph-osd` Pods on that Node), `mons` mapping mon name to host, `pools` listing every pool by name (required), `poolSize` (`3`), optional `maxUsedPercent`, `statusMaxAge` (default and maximum `2m`), and optional `passFlags`, the cluster-wide OSD flags held for a whole maintenance pass (any of `noout`, `norebalance`, `noscrub`, and `nodeep-scrub`; see **Pass-wide Ceph flags**). Requires `prometheus`. |
| `cnpg` | CloudNativePG gates for every Cluster; `maxBackupAge` defaults to `26h`. |
| `argocd` | Argo CD Application gates; `namespace` defaults to `argocd`. |
| `mesh` | Istio ambient mesh gates; `namespace` defaults to `istio-system`, with configurable `cniDaemonSet` and `ztunnelDaemonSet`. |
| `bgp` | Cilium BGP gates. `peers` lists every session each node must report exactly once (`instance`, `name`, `peerAddress`, `peerASN`, and `families` as `afi`/`safi` pairs); a missing, duplicated, or unexpected peer or family fails. `advertisedRoutesPerNode` is the exact total of `routeCount[].advertised` across the expected families, checked only when every expected family reports a count (otherwise `Unknown`). Cilium's status carries no observation timestamp, so these gates are only as fresh as the agent's last status write. |
| `workloads` | Readiness-gated controllers with `namespace`, `kind` (`Deployment`, `StatefulSet`, or `DaemonSet`), `name`, `minAvailableDuringWindow` (at least 1 for Deployments and StatefulSets), and optional `advisory`. |
| `webhooks` | Services backing fail-closed admission webhooks that must have a ready endpoint (`namespace`, `name`). |
| `nodeAgents` | DaemonSets whose target-node Pod must be Ready before uncordon (`namespace`, `name`). |
| `liveMigrateVMIs` | VirtualMachineInstances that must be Running, Ready, AgentConnected, and LiveMigratable (`namespace`, `name`). |

See `examples/talos-maintenance-check/` for a complete grant, a `TalosUpgrade`, kube-state-metrics custom resource metrics, and a PrometheusRule scoped to maintenance checks. Alerts for other `TalosUpgrade` operations are a separate example, `examples/talos-upgrade-alerts/`. The optional kustomization `deploy/providers/talos/maintenance-check/` adds the read-only Kubernetes RBAC boundary for `jita-talos-provider`: cluster-scoped `get`/`list` on Nodes, Pods, and Namespaces, `list` on ReplicaSets, PodDisruptionBudgets, CertificateSigningRequests, EndpointSlices, VolumeAttachments, and the optional Rook, CloudNativePG, Argo CD, Cilium BGP, and KubeVirt resources, `get` on Deployments, StatefulSets, DaemonSets, and Services, a namespace-scoped `Role`/`RoleBinding` in `monitoring` granting `resourceNames`-pinned `get` on `services/proxy` for the configured Prometheus Service (customize the namespace if your Prometheus lives elsewhere; note that Kubernetes RBAC cannot restrict paths behind `services/proxy`, so this grants all `GET` paths served by that Prometheus Service), and a namespace-scoped `Role`/`RoleBinding` granting `get` on `pods/log` in `kube-system` to verify kubelet serving TLS. It grants no write verbs, no `Secrets`, no `pods/exec` (`get` or `create`), and no eviction access. Add it next to `deploy/providers/talos` in an overlay if you use maintenance checks. Listing Pods across namespaces exposes Pod specs (including plain environment values) to `jita-talos-provider`, which already holds the Talos signing CA.

Limitations:

- The check only observes. It does not cordon, drain, reboot, or change node, workload, or Ceph state, and it is not a maintenance execution workflow.
- It does not coordinate with other operations through mutual exclusion. It reads across an observation interval (`observedAt` to `observedFinishedAt`), not an atomic point-in-time snapshot, and cluster state can change while the check runs.
- Required runbook facts without a read-only source are manual gates (see above), so no predicate reports `passed` from a check alone. `ceph-pools` checks Rook pool desired specs (`replicated`, configured `poolSize`, `failureDomain: host`) and Prometheus `ceph_pool_metadata` pool inventory (`type: replicated`), binds the actuator's FSID to the grant's `CephCluster` `status.ceph.fsid`, cross-checks the target's CRUSH host OSDs against both `ceph.osds` and non-terminating `rook-ceph-osd` Pods on the target Node, verifies live `osd dump` `size`/`min_size` invariants (for every pool, including internal pools such as `.mgr` and `default.rgw.*`) plus Ceph's `osd ok-to-stop` answer (tied to `pg dump` coverage, PG counts, and `osd-dump-after` epoch) for all OSDs on the target host through `jita-ceph-actuator`; without a configured, healthy actuator (or on any error, timeout, unknown host, or zero OSDs on the target host) it fails closed as `Unknown`. Live CRUSH failure domain on pools without a Rook CR or edited out of band is an accepted residual (see `docs/ceph-actuator.md`).
- Missing required CRDs or APIs, empty required inventories, stale or future-dated timestamps, and unavailable Talos or log probes become `Unknown` or `Fail` gate results rather than passing.
- Provider metrics are disabled by default (`--metrics-bind-address=0`). Alerting on checks relies on a separate kube-state-metrics custom resource state configuration and PrometheusRule route that you test yourself, as in `examples/talos-maintenance-check/`.

**What an approval covers.** Approving a maintenance check authorizes running this read-only observer once, with the procedure, the complete `config.maintenance`, and the etcd member bindings pinned by `planDigest`. It does not approve the observed cluster state: no evidence is gathered while the request is Pending, there is no frozen evidence revision or evidence age check at approval, and `status.maintenance` records the Kubernetes Node identity and Pod counts but not the Talos hardware identity, the per-class inventory, or the placement evidence a disruptive operation would need. Neither the digest nor a check's status authorizes any later disruptive step. Pre-approval evidence and the execution identity contract are deferred to a separately reviewed phase.

**Paging is unverified.** The files in `examples/talos-maintenance-check/` are sample configuration, not a tested alerting path. A jita-web notification for maintenance check results is deferred to a later reviewed phase.

**Exit criteria for production use.** Merging this feature does not enable it. After deploying it, and before relying on maintenance checks in production, complete all of the following and record the results:

1. Install the read-only overlay (`deploy/providers/talos/maintenance-check/`), the kube-state-metrics custom resource config, and the PrometheusRule from `examples/talos-maintenance-check/`. Before relying on Ceph gates, select and verify in Prometheus a stable, cluster-unique scrape label present on every Ceph series for `config.maintenance.ceph.metricSelector` (for example a relabeled Ceph FSID); a shared `job` label alone is insufficient, and pinning the mgr Pod `instance` turns the Ceph gates `Unknown` on a legitimate mgr failover.
2. Rule logic: write a `promtool test rules` file for the PrometheusRule with synthetic `input_series` covering a maintenance check `Running` for more than ten minutes, the same object exported by two kube-state-metrics targets, a check that ended `Failed` and one that ended `Cancelled` within the hour, a `Succeeded` check, an ordinary `TalosUpgrade` that is not a check, and no maintenance series at all. Confirm `promtool test rules` passes with exactly the expected alerts: `JitaMaintenanceCheckStuck` once for the stuck check, `JitaMaintenanceCheckFailed` for the failed and cancelled checks, `JitaMaintenanceCheckMetricsMissing` when no series exist, and none for the `Succeeded` check or the ordinary `TalosUpgrade`.
3. Live series: run an approved check to completion and query Prometheus for `jita_talosupgrade_phase`, `jita_talosupgrade_started_timestamp_seconds`, `jita_talosupgrade_completed_timestamp_seconds`, and `jita_talosupgrade_maintenance_predicate_observed_subset_passed` with `maintenance_check="true"`. Confirm each exists with the labels and values the custom resource config defines, and that `max by (namespace, name)` leaves one series per object.
4. Delivery: with `amtool alert add`, send a `JitaMaintenanceCheckStuck` alert with the rule's labels (`severity="critical"`) to Alertmanager and confirm it reaches the maintainer's phone through a route that does not depend on the cluster's own ingress. Then scale kube-state-metrics to zero for longer than five minutes and confirm `JitaKubeStateMetricsDown` reaches the phone the same way. Restore kube-state-metrics.
5. Three read-only comparisons: on three different days, run a check against a node and, at the same time, run the manual runbook checks (sections 1 and 3 of the maintenance runbook). For each gate, record jita's result next to the manual result. Every observed gate must agree, and every manual gate must name a step the runbook covers. Investigate any disagreement before relying on the check.

Until every step passes, treat maintenance checks as an observer preview: use their results only alongside the manual runbook.

#### Node maintenance (`NodeMaintenance`)

`NodeMaintenance` is the planned way to take one node out of service, run one disruptive Talos action on it, and bring it back: preflight gates, live-migrate the grant's `allowedVMIs` off the node with `VirtualMachineInstanceMigration`s, cordon, drain like `kubectl drain --ignore-daemonsets --delete-emptydir-data` (PodDisruptionBudgets enforced by the API server, full termination grace), window gates, `Reboot` or `UpgradeOS` with boot proof, safe-to-uncordon gates, uncordon, and restored gates. The provider refuses to run it on the node that runs `jita-talos-provider` itself. Pass-wide Ceph `noout` stays a manual step around the whole pass.

**Kill switch and drain identity.** With `--talos-node-maintenance=false` (the default), every request fails with "node maintenance is not enabled" before approval, with a status-only write and no finalizer. A run already under way stops where it is, also with a status-only write: no further Kubernetes or Talos write, its fence kept, and no automatic undo. If someone deletes a run that holds `jita.axolotl.cloud/talos-maintenance` and no dispatch fence, the provider ends it `Cancelled` (or `Succeeded` if all its work is done) and removes the finalizer, so the object can't stay `Terminating`; the node stays as the run left it. With the flag on, a request runs only while the live `jita-talosupgrade` policy matches the shipped one. The run's Kubernetes writes (cordon, evictions, migrations, uncordon) use a dedicated drain identity minted per step; until that identity is configured, a run stops at `Cordon` before its first Kubernetes write.

**Steps.** `status.nodeMaintenance.nodes[0].step` records the run's progress, and a restarted controller resumes at that step. Each step rebuilds its writes from a fresh read, so a resumed step repeats no write that already landed. Every step after `Preflight` has a deadline counted from when it started, which a resume doesn't reset: `migrationTimeout`, 2 minutes for `Cordon` and `Uncordon`, `drainTimeout`, `windowTimeout` for `Window` and for the checks before the dispatch, the dispatch's own wait deadline once it's sent, and the predicate timeouts. A step whose outcome the controller can't tell, such as a write that timed out, stops instead of guessing.

1. `Preflight` writes nothing. It first waits out the post-uncordon hold. It reads the latest `NodeMaintenance` that may have cordoned a node, or `ClearFence` of one, among the runs mutual exclusion doesn't wait for (terminal ones, and every `ClearFence`, even one still `Running`), in every namespace the controller serves. The hold is `postUncordonHold` after that run's recorded uncordon. If no uncordon is recorded (an operator uncordoned the node by hand, or the fence was cleared), preflight stops while any Node is cordoned or marked, and otherwise counts the hold from now; a restart starts that count over. If the grant wouldn't have `minGrantRemaining` left when the hold ends, it stops at once. Then it requires at least `minGrantRemaining` of the grant left, the provider's own Pod off the node, every Node schedulable and free of maintenance markers, no bare Pod, Pod on a local PersistentVolume (`spec.local`; `hostPath` and `emptyDir` are fine), or Pod matched by more than one PodDisruptionBudget on the node, and every VMI on the node in `allowedVMIs`, `Running`, `LiveMigratable`, not evacuating, and without a migration in flight. An `UpgradeOS` must pass the version step and change the version: a same-version `UpgradeOS` would skip the reboot, so it's refused. `PreDisruption` and `Restored` must both pass, judged from one evaluation; `Restored` here is step 8's, including every peer's Talos services. It binds the Kubernetes Node UID, the hardware UUID, and the boot ID.
2. `MigrateVMIs` creates one `VirtualMachineInstanceMigration` (`jita-maint-migrate-*`, labeled with the run's UID) for the VMI preflight recorded, and waits up to `migrationTimeout` for the VMI to run, healthy, on another node with a completed `migrationState` for that very migration. Before the create, the run records its intent (`migrateVMIs[0].migrationStartedAt`) with a conditional status write, and the drain identity refuses to create a migration the live run hasn't recorded that intent for. A resumed step adopts the run's own migration. A run never creates a second one: once the intent is recorded, a resume that sees none of the run's migrations stops instead of creating (the create may still land, or it landed and was removed), and so does a create whose outcome is unknown or a run that finds two of its own. Each of these stops leaves the node uncordoned and says how to find the migration.
3. `Cordon` re-evaluates `PreDisruption` right before the first cordon write (after `MigrateVMIs`) and requires its `validUntil` to hold through the cordon write, then patches the Node with a JSON patch that tests its UID and resourceVersion, sets `spec.unschedulable`, and adds the marker. Right before the patch, after minting its identity, it reads the migrated VMI again and requires the same proof, no `virt-launcher` Pod or VMI on the node, and an unexpired `PreDisruption` verdict.
4. `Drain` enforces the `PreDisruption` freshness bound before the run's first eviction (re-evaluating `PreDisruption`, tolerating only this run's own cordon on the target node, if the recorded `validUntil` has elapsed, and capping that eviction write at `validUntil`), then evicts each evictable Pod with a UID precondition and the Pod's own grace period, retrying a PodDisruptionBudget's `429` until `drainTimeout`. Re-drains after a `Dispatch` bounce skip this `PreDisruption` check (accepted: the initial drain already checked it and `Window`'s Ceph gates cover the bounce). `Window` waits up to `windowTimeout`.
5. `Dispatch` sends `Reboot` or `UpgradeOS` behind the existing dispatch fence and waits for the boot proof. Before the fence, it checks live authorization, other runs, cluster health, and the machine, boot, and Talos version bound at preflight, then evaluates `Window` again. Last before the fence, it checks the kill switch, the provider's placement, the run's cordon, and the node's Pods and VMIs: a Pod that landed after the drain sends the run back to `Drain`, at most three times. At the RPC boundary after the fence, the sending client reads the boot proof (and, for `UpgradeOS`, the version) again, the approved address must still identify the bound Node, and the same checks and the `Window` verdict's `validUntil` run again. There, a change or a late Pod stops the run with the fence cleared and nothing sent. The unsent step deadline holds until the RPC is sent: a fence write or final check that runs past it stops the run the same way. A resumed dispatch that was sent waits only until its persisted wait deadline, then stops with the fence held. That stop doesn't wait for a pending boot lineage write to settle; the entry stays pending for a later reconcile.
6. `SafeToUncordon` waits up to 10 minutes. The run supplies its `boot-proof` gate from the verified boot.
7. `Uncordon` patches the Node back only while it carries this run's marker, and needs at least 10m15s of the grant left to mint its identity.
8. `Restored` waits up to `restoreTimeout`, and also requires healthy Talos services on every other node of the grant. Only then does the run reach `Done` and `Succeeded`.

A predicate passes only when every blocking gate passes, except the manual gates a person attests in the approval: `apiserver-readyz`, `ceph-balancer`, and `mesh-live-traffic` for `PreDisruption`; `ceph-noout-scope` and `rgw-data-path` for `Window`; `target-apiserver-readyz` for `SafeToUncordon`; and `rgw-data-path` and `mesh-live-traffic` for `Restored`. Any other manual gate, such as an `*-unconfigured` block, fails the step.

**Stops.** A failed step stops the run with no automatic undo, and the run's message says what it left: nothing at `Preflight`; an uncordoned node at `MigrateVMIs`; a cordoned, maybe partly drained node from `Cordon` through `Window`; a cordoned node at `Dispatch`, with the fence held if the dispatch was sent or its outcome is unknown (approve a `ClearFence` first); a rebooted, still cordoned node at `SafeToUncordon` and `Uncordon`; and an uncordoned node whose recovery is unverified at `Restored`. A message about a cordon names this run's marker value: uncordon the node and remove the marker only if it carries that value, and leave any other cordon to its owner. After a `ClearFence` of a `NodeMaintenance`, the operator owns the node's recovery, and the target and the `ClearFence` both say so in the same words: the bound Node's name and UID, and the marker value. `ClearFence` writes nothing to the node: it stays cordoned with the target's marker, which keeps other disruptions off, and the run's migration, if any, finished before the cordon. jita never uncordons a node whose run has stopped or whose fence was cleared; once an operator does, the next run's preflight waits out the post-uncordon hold and requires `Restored` before it disrupts anything. A stop at `Restored` leaves no marker; the next run's preflight waits out the post-uncordon hold and requires `Restored` to pass before it disrupts anything.

The request:

```yaml
apiVersion: jita.axolotl.cloud/v1alpha1
kind: TalosUpgrade
metadata:
  name: maint-cp-2
  namespace: jita
spec:
  requester: {namespace: agents, name: upgrader}
  requesterUID: <service account UID>
  operation: NodeMaintenance
  nodes: [cp-2]
  nodeMaintenance:
    action: UpgradeOS          # or Reboot
    upgradeOS:
      image: factory.talos.dev/installer/<schematic>:v1.12.1
```

The schema requires exactly one node, `spec.nodeMaintenance` with this operation and only with it, `upgradeOS` exactly when the action is `UpgradeOS`, `reboot` (optional) only with `Reboot`, and none of the other operation blocks or `spec.maintenance`. The grant sets `operation: NodeMaintenance`, `config.maintenance` (the gate configuration the run evaluates), and `config.nodeMaintenance`; for `UpgradeOS` it also needs `allowedImagePattern` and the usual version bounds. The `planDigest` covers the procedure version, node and endpoint, action, image, reboot mode, allowed actions, image bounds, allowed VMIs, timeouts, the grant lifetime floor, the post-uncordon hold, etcd member bindings, every other `config.endpoints` entry (the run probes them for Talos service health), and the complete gate configuration. A grant's `defaultDuration` should exceed `minGrantRemaining` plus `postUncordonHold` with room for approval (for example `90m` with a `2h` `maxDuration`). The approval view lists the steps and the gates the requester must attest by hand because no automated check exists for them, including `ceph-noout-scope` (when Ceph reports `OSD_FLAGS`) and `target-apiserver-readyz`. The view always lists the latter: only the check, which resolves the target and each etcd member to a Kubernetes Node UID, can verify that the target is a worker, and an endpoint name or address can't. It lists the `<block>-unconfigured` gates of omitted `config.maintenance` blocks separately: a run refuses them, so attesting them doesn't help.

**Finalizer.** A running `NodeMaintenance` holds its own finalizer, `jita.axolotl.cloud/talos-maintenance`, and never `jita.axolotl.cloud/talos-upgrade-fence`: every controller path that adds, checks, or removes a finalizer picks it by operation. The `jita-talosupgrade` policy lets only `jita-talos-provider` add it and lets nobody remove it while the request isn't terminal or holds a dispatch fence. Once it's terminal and unfenced (or its fence was cleared), anyone allowed to update the object can remove it, and the provider removes it itself, even with the flag off. It also ends a deleted, unfenced request before removing the finalizer. The provider adds it only after the policy check and before the run starts.

**Revocation.** Revoking or releasing the `AccessRequest` cancels a run's in-flight work but doesn't write `Cancelled` from the revocation path: the serialized reconciler writes the run's outcome once its work has stopped, so the status can't hide a cordon or a held fence. A running run's durable records set its label before any clock does, so a restart can't change it: a dispatched node whose verification already failed gives `Failed` and is never polled again, even if the grant expired before the run's terminal write; then an explicit end recorded on the `AccessRequest` (deleted, revoked, released, or a release requested while still `Granted`) gives `Cancelled`, even if a step budget or wait deadline has also elapsed since. Only then do the clocks decide: for a sent dispatch still unverified, the earlier of the wait deadline (`Failed`) and the grant's natural expiry (`Cancelled`) wins. Every case keeps the fence and the cordon.

**Cordon marker.** A run marks the node it cordons with the annotation `jita.axolotl.cloud/maintenance-cordon` (the run's UID). A run that stops before its dispatch, or after it but before uncordoning, leaves the node cordoned and drained with no fence for a person to finish. While any node carries the marker, the controller fails every other `Reboot`, `UpgradeOS`, live `UpgradeK8s`, `Rollback`, and `NodeMaintenance` run before it adds a finalizer or dispatches, naming the node in `status.message`. It checks again just before each dispatch. A run waiting behind another run that is `Running` or ahead of it in `Authorized` still waits and is checked when its turn comes. The run fails rather than waits, so it can't wedge later snapshots or dry runs behind it, and it can't fire the moment a person uncordons the node, before the node's storage has recovered. Once the node is uncordoned and the marker removed, file a new request. The only marker a run may pass is its own, and only a `NodeMaintenance` run's, on the Node it recorded at preflight.

**Kubernetes write identity (opt-in overlay).** A run makes every Kubernetes write (VMI migrations, the cordon, evictions, and the uncordon) as `jita-system/jita-talos-node-drain`, never as `jita-talos-provider`. The identity and its policy ship only in `deploy/providers/talos/node-maintenance/`, which a default install doesn't include. Add it next to `deploy/providers/talos` and `deploy/providers/talos/maintenance-check` to run node maintenance, following the [rollout order](#node-drain-rollout-and-rollback) below. It contains:

- the `jita-talos-node-drain` ServiceAccount (`automountServiceAccountToken: false`), bound to a ClusterRole with `get` and `patch` on Nodes and `create` on `pods/eviction` only;
- a `jita-system` Role that lets `jita-talos-provider` impersonate that ServiceAccount, by name, and no other ServiceAccount, user, group, UID, or extra;
- a ClusterRole that lets `jita-talos-provider` read the `jita-talos-node-drain` policy and binding, PersistentVolumes, PersistentVolumeClaims, and `VirtualMachineInstanceMigration`s;
- `ValidatingAdmissionPolicy/jita-talos-node-drain` and its Deny binding, which match every write the drain identity sends (`resources: ["*/*"]`, every operation). They allow only a cordon of a schedulable, unmarked Node that adds the marker (a UID) in the same write; an uncordon of a cordoned, marked Node that removes the marker in the same write, changing no other Node field; an eviction with `deleteOptions.preconditions.uid` and no grace override; and a `VirtualMachineInstanceMigration` create with `generateName: jita-maint-migrate-`, only `spec.vmiName`, and exactly two labels: `kubevirt.io/vmi-name` matching the VMI and `jita.axolotl.cloud/talos-upgrade-uid` with the run UID. Migrations carry no annotations or owner references, and the only allowed finalizer is KubeVirt's `kubevirt.io/migrationJobFinalize`. Every other write subject to admission is denied.

The overlay grants no `VirtualMachineInstanceMigration` create: give the drain identity a Role and RoleBinding in each namespace whose VMIs a run may migrate, and pin the VMI name there with your own policy.

The provider impersonates the drain identity with its own Pod-bound ServiceAccount token. Kubernetes can't bind a drain ServiceAccount token to the provider's Pod. Deleting the provider Pod invalidates its token within the API server's token cache TTL (about 10 seconds).

Before each write step, the provider builds a writer bound to the run's UID, grant, Node name and preflight UID, and recorded step. It requires the flag, live authorization, at least 10m15s of grant lifetime, exact shipped policy and binding specs, the admission readiness probe below, and a `SelfSubjectReview` proving the credential is bound to the provider's Pod. It never gives the executor an impersonating client. Before sending a write, it checks the live run, grant, and policies again. A writer that sees policy drift stops and must be replaced. Writes use the run's cancellation context and a short timeout; the writer stops at its 10-minute cutoff or earlier grant expiry.

The writer builds Node JSON Patches that test the preflight UID and fresh resource version. Uncordon also tests the exact marker owned by the run. The writer never submits managed fields or server-side apply. Admission preserves `generateName` and unrelated managed-field ownership, ignoring timestamps, ownership of the two allowed fields, and bookkeeping for the annotations map itself. Kubernetes still manages timestamps and ownership of the allowed fields. Evictions check the Pod's live placement and UID. Migrations check the approved VMI's live placement and UID, label the migration with the actual run UID, and check its UID, VMI, and run label when resuming from status. Placement checks and writes to different objects are not atomic.

#### Node-drain rollout and rollback

1. Keep `--talos-node-maintenance=false` and the grant unavailable. Apply the drain policy and its Deny binding first, plus any namespace policy that pins the VMI name. With Argo CD, the shipped admission objects are at sync wave `-1`; put the namespace admission objects in that wave or an earlier sync.
2. Apply the provider impersonation `RoleBinding` and the drain `ClusterRoleBinding` only after admission is installed. Both ship at wave `2`; give any namespace migration `RoleBinding` the same wave or apply it afterward. A plain `kubectl apply -k` doesn't honor Argo CD waves. Apply the admission YAML separately before applying the full overlay.
3. Before enabling the flag or grant, verify that the policy and binding specs match the release, then check admission readiness on each API server. As a cluster operator with impersonation permission, run a server-side dry-run patch on an existing Node as the drain identity. Replace `NODE` below with the same Node name in both places:

   ```sh
   kubectl --as=system:serviceaccount:jita-system:jita-talos-node-drain patch node NODE \
     --type=json --dry-run=server \
     -p='[{"op":"test","path":"/metadata/name","value":"NODE"}]'
   ```

   Require a denial from `jita-talos-node-drain` saying it may only cordon a schedulable, unmarked Node. A success, RBAC denial, or other error isn't readiness. The writer runs the same no-change dry-run when it opens. Monitor the policy and binding for GitOps drift and investigate any writer policy or readiness failure before retrying. Exact-spec reads and probes don't guarantee simultaneous enforcement across API servers; the writer restricts request shape independently.

For rollback, disable the flag and grant and wait for active runs to finish or stop. Remove the provider impersonation binding, the drain write binding, and any namespace migration bindings **before** removing the policies or their Deny bindings. Verify the RBAC removals have taken effect on each API server before removing admission. Argo CD prunes in reverse wave order; don't bypass that ordering with selective sync or a final-wave prune. The read-only binding can be removed separately.

**ClearFence and Rollback.** `ClearFence` accepts a fenced `NodeMaintenance` target: it records `status.fenceCleared`, then removes `jita.axolotl.cloud/talos-maintenance`. It doesn't uncordon the node or remove the marker. A `NodeMaintenance` with action `UpgradeOS` records boot lineage with operation `NodeMaintenance`, and `Rollback` accepts it as a target like an `UpgradeOS`; a `Reboot` changes no boot entry and can't be rolled back.

**Backing out.** Don't downgrade jita, or roll back the `TalosUpgrade` CRD or the `jita-talosupgrade` policy, while any `NodeMaintenance` is non-terminal or holds a dispatch fence. A v0.5.1 CRD rejects `NodeMaintenance` objects outright, and an older provider fails an unknown operation with a status-only write, but an older policy doesn't protect the maintenance finalizer. An older provider also fails closed on a boot lineage entry with operation `NodeMaintenance`, so a `Rollback` of that node waits for this release.

#### Previewing machine config patches (`ConfigPatch`)

`ConfigPatch` shows what an allowlisted machine config edit would change on one node. **It is preview-only: jita has no apply path for it.** The provider refuses to authorize a `ConfigPatch`, the `jita-accessrequest` admission policy rejects every approval appended to a request for a `ConfigPatch` grant, `jita-web` shows the preview but returns 409 on approve, and the `TalosUpgrade` controller fails a `ConfigPatch` before any Talos client if it's ever authorized. Applying patches will come later, after the shared Talos write lock, the legacy and manual writer interlock, and offline recovery are in place.

```yaml
- name: talos-config-patch
  provider: talos
  defaultDuration: 15m
  maxDuration: 30m
  target: Required
  config:
    mode: controller
    operation: ConfigPatch
    endpoints:
      cp-1: 10.0.0.11:50000
    configPatch:
      allowedEdits:
        - path: /cluster/scheduler/extraArgs/v
          valuePattern: '^[0-4]$'
```

```yaml
apiVersion: jita.axolotl.cloud/v1alpha1
kind: TalosUpgrade
metadata:
  name: scheduler-verbosity-cp-1
  namespace: jita
spec:
  requester: {namespace: agents, name: upgrader}
  requesterUID: <service-account-uid>
  operation: ConfigPatch
  nodes: [cp-1]
  configPatch:
    edits:
      - op: add
        path: /cluster/scheduler/extraArgs/v
        value: "3"
```

- **Allowlist:** a grant can allow only exact leaves from a hardcoded provider ceiling. This pilot has one leaf: the scheduler's log verbosity, `/cluster/scheduler/extraArgs/v`, on control-plane nodes, with values `0` to `10`. etcd, the API server, the kubelet, trust material, and networking are out of scope. The built-in value check applies on top of the grant's `valuePattern`. Grant validation rejects any path outside the ceiling and any path that holds or contains secret material. A wider ceiling needs its own design review and runtime-effect testing before any apply path exists.
- **Paths:** `path` is an RFC 6901 JSON pointer whose segments are plain identifiers (`[A-Za-z][A-Za-z0-9-]*`). Escapes (`~0`, `~1`), array indexes, `-`, empty segments, and anything else are rejected, so two spellings can't name the same leaf.
- **Edits:** `add` sets a leaf that doesn't exist yet and creates missing parent mappings; `replace` changes an existing non-null scalar. Neither can edit a mapping, a sequence, or a value under a non-mapping parent, and a `replace` that changes nothing is rejected. At most 8 edits, each to a different path.
- **Live authorization:** a request drives a preview only while uncached reads show it `Pending`, unreleased, and unapproved, before its pending deadline, with the same requester ServiceAccount UID, a requester that still matches its subject entry, a grant the `AccessProvider` accepts for the current catalog generation, and provider validation passing. The core controller checks subjects only once an approval arrives, so the preview checks them itself. The controller checks all of this on every pass and before it creates a Talos client. It checks again at send time: the client's RPC guard won't send the config `Get` until a gate on the same connection confirms that the earlier reads all used one TLS session and that a fresh live check, bounded to 10 seconds, still passes with the same request, catalog, grant, and endpoint. It checks once more before publishing. Each live check is bounded to 10 seconds. After provider validation it reads the requester ServiceAccount, the `AccessCatalog`, and the `talos` `AccessProvider` again and requires each unchanged (same UID and `resourceVersion`), so a policy change while validation is in flight denies instead of passing on the old snapshot; the controller withdraws the preview and rechecks a second later. A requester ServiceAccount that is already being deleted at the first read (for example, held by a finalizer) is a settled denial instead, so it isn't rechecked every second; only a deletion that starts during the check counts as a change. Each check then reads the `AccessRequest` again, after all its other reads, and requires it unchanged, so a release or approval while the check is running denies too. The preview is published with one compare-and-swap status write; on a conflict the controller starts over with fresh checks instead of rebasing the built preview. If any check fails, or the request or grant changes, the controller withdraws the preview instead of reading or publishing. If a check can't complete because of a Kubernetes API error, including the first check of a pass, the controller withdraws the preview with a fixed message and retries a minute later instead of settling. These checks narrow the windows but can't make a Kubernetes authorization check and a remote read atomic: a release that lands after the last check is caught on the next pass. Changes to the `AccessCatalog` or the `talos` `AccessProvider` wake every waiting `ConfigPatch` target, so a preview publishes as soon as the provider accepts the current catalog and is withdrawn promptly when policy changes. A change to the requester ServiceAccount, including the start of its deletion behind a finalizer, wakes that requester's waiting targets, so a preview is withdrawn as soon as the requester starts terminating, even though the request itself stays `Pending`. While the provider hasn't yet validated the current catalog generation, the controller also retries every 15 seconds until the request's pending deadline. After the deadline the request is denied and the core controller expires it.
- **Reading the config:** the endpoint must be the node's own IP address. Previews run on their own controller worker pool (`talosupgrade-configpatch-preview`), never on the serialized worker that runs approved writes, so a requester whose node is slow or unreachable can't delay an approved operation. The controller mints one short-lived `os:admin` client whose RPC guard is read-only and preview-only for the client's whole life (no other operation can be selected on it, and no other client can run the preview operation), requires every read to be bound to the one TLS session, and allows only unary `Version`, `Hostname`, `SystemStat`, and COSI `Get` of exactly the active `MachineConfigs.config.talos.dev/v1alpha1`, `SystemInformation` (`systeminformation`), and `BootID`, and refuses any call that carries `node` or `nodes` routing metadata. Without that metadata, `apid` on the pinned endpoint serves each read from its own node; with it, `apid` would forward the read to the bare host on its own default port, over a connection jita can't check. It never allows `ApplyConfiguration`, not even as a dry run, because on Talos v1.10 through v1.11.6 (the deployed version) even a dry-run `ApplyConfiguration` cancels a pending `TRY`-mode rollback before it checks `dry_run`. On that one connection it reads the version, the hardware UUID, hostname, and boot proof, then the config, then the identity and boot proof again. The client never reconnects: its dialer opens exactly one TCP connection, only to the pinned address, and refuses every later dial, and gRPC retries are off. If the connection drops, for example while the send-time gate runs, the remaining reads fail instead of reaching another machine behind the same address. Right before the config `Get`, after the gate, the guard also checks that the connection is still the one the earlier reads used and is ready; if the connection is lost after that check, the `Get` fails on it. So a load balancer or DNS change can't move the config read to another machine: the read is prevented, not just the preview rejected. Every reply must also come from the pinned address over the same TLS session (same exported keying material, server certificate, and client address), so evidence from two machines is never mixed. The controller takes the `YamlMarshalled` bytes straight from the COSI reply, without decoding them through Talos machinery. Each controller process reads the config at a given IP address and port at most once every 30 seconds, for all previews combined, charged to the endpoint the client is minted for. The 30 seconds run from when the previous read finished, however long it took, and no second read of a node starts while one is in flight. A failed initial TCP connect or TLS handshake is reported as the step and its gRPC code, like any other failed read. A node configured under two addresses gets two slots.
- **Grant names:** the `jita-accessrequest` admission policy classifies a request by the current catalog grant of that name, because it can't read the bound `TalosUpgrade`. Don't repurpose a `ConfigPatch` grant's name for another operation while requests for it are pending: until those requests reconcile, an approver could append an approval the policy no longer recognizes as `ConfigPatch`. Such an approval still can't run anything, because provider validation, `Grant`, and the executor each refuse a `ConfigPatch` target on their own.
- **Building the preview:** the edits are applied to the generic YAML tree of the `v1alpha1` document. Configs with anchors, aliases, merge keys, custom tags, duplicate keys, non-mapping documents, or more than one `v1alpha1` document are rejected. The original and patched bytes are then decoded again independently and walked together: every node must match in kind, tag, key order, and value, and each requested edit must appear exactly once with the requested string. Talos machinery only validates copies of both configs and never produces the patched bytes.
- **What is published:** `TalosUpgrade.status.configPatch` holds the node's name from the grant's `endpoints` and its endpoint, the Talos release line as `talosReleaseLine` (only the provider's own literal `v1.10` or `v1.11`, chosen when the node reports a plain `vMAJOR.MINOR.PATCH` release on that line; the reported patch number is never published, and the full reported version is committed to only inside `nodeEvidenceSHA256`; any other reported version, including a suffixed tag or a well-formed tag of another release line, fails the preview without echoing it), `nodeEvidenceSHA256`, each edited leaf's new value and `oldValueState`, `sha256:` commitments over the whole raw current and patched config bytes, a `revision`, `gatheredAt`, `validUntil` (5 minutes later, or the request's pending deadline if that is sooner; the controller refreshes it while the request is pending), and a `planDigest`. The hostname, hardware UUID, and boot proof the node reports are compared before and after the config read but never published or logged: a hostname comes from the machine config itself, so it can hold anything an operator put there. `nodeEvidenceSHA256` commits to them and the full reported Talos version together with the whole raw current config, whose secret material keeps the commitment from being inverted or checked against guesses. `oldValueState` is `Absent` for a new leaf, `Shown` when the current value is one of the leaf's vetted public literals (`0` to `10`), which is then in `oldValue`, and `Withheld` for any other current value. An allowlisted path says nothing about what an operator actually stored there, so jita never copies, truncates, or summarizes an unvetted value. The digest is SHA-256 over a canonical envelope that binds the catalog UID, the effective grant (not its generation), the request, requester, reason, and duration, the target `<name>@<uid>`, the node name, endpoint, Talos release line, and node evidence commitment, the edits and changes, both config commitments, and the only allowed apply mode (`NO_REBOOT`). `jita-web` shows a preview's values only while it is fresh, its requester still matches its subject entry, and it still verifies against the current catalog. Machine config bytes and secret values never reach status, logs, events, or the requester. A failed read reports only the step and the gRPC code, never the node's error message.

#### `TalosUpgrade` lifecycle and hardcoded guardrails

1. An agent creates a `TalosUpgrade` in `jita` specifying `operation`, `nodes` (unique logical names; omitted for `UpgradeK8s` and `ClearFence`, exactly one for `EtcdSnapshot`, `Rollback`, `NodeMaintenance`, and maintenance checks), and the matching spec block (`upgradeOS`, `upgradeK8s`, `reboot`, `etcdSnapshot`, `clearFence`, `rollback`, `maintenance`, or `nodeMaintenance`). The `jita-talosupgrade` `ValidatingAdmissionPolicy` (`deploy/providers/talos/validatingadmissionpolicy.yaml`) requires `spec.requester` and `spec.requesterUID` to match the creating `ServiceAccount`, forbids `metadata.ownerReferences` on create (preventing indirect garbage-collection deletion), makes `spec` immutable after creation, and restricts `status` updates and adding/removing `jita.axolotl.cloud/talos-upgrade-fence` strictly to `jita-talos-provider`. Before starting a fenced operation, the controller attaches `jita.axolotl.cloud/talos-upgrade-fence` and removes it only when the operation reaches `Succeeded`, has no dispatched RPC, or is explicitly cleared by an approved `ClearFence` operation.
2. The agent requests the corresponding `mode: controller` grant via `jita request` with `--target <talosupgrade-name>@<uid>`. Both `jita-web` and the controller reject bare names, missing objects, or UID mismatches.
3. Before every cluster check, right at the RPC dispatch boundary for `UpgradeOS`, `Rollback`, `Reboot`, and `EtcdSnapshot`, and at every mutating Talos RPC boundary in live `UpgradeK8s`, the `TalosUpgrade` controller reuses core `AccessRequestReconciler.VerifyLiveGrant` to perform a full uncached live authorization check verifying:
   - the `AccessRequest` is `PhaseGranted`, unreleased, unexpired, and owned by `talos`;
   - `spec.requester` and `spec.requesterUID` match the `TalosUpgrade`'s `spec.requester`, `spec.requesterUID`, and the live non-terminating `ServiceAccount` UID;
   - `spec.target` (`<name>@<uid>`) and `status.grantRef` (`talosupgrade/<ns>/<name>@<uid>`) match the exact `TalosUpgrade` UID;
   - the `AccessCatalog` grant still exists, matches `spec.operation`, produces the exact `planDigest` recorded at approval (`status.approvals[].planDigest` and `TalosUpgrade.status.approvedPlanDigest` / `approvedEndpoints` / `approvedEtcdEndpoints` — failing closed on any endpoint remapping), and its `AccessProvider` acceptance matches the live catalog UID and generation;
   - the live subject entry, every recorded approval, and every live `IdentitySource` still satisfy the catalog.
4. Execution enforces hardcoded guardrails that cannot be overridden by catalog or request fields:
   - **gRPC and Kubernetes transport guardrails:** the Talos gRPC interceptor enforces a strict per-operation RPC allowlist (for `Rollback`, only `/machine.MachineService/Rollback` is permitted on the `os:admin` client, with read-only checks executed separately under `os:reader`), blocking `Reset`, `Kubeconfig`, `Read`, `Copy`, `GenerateClientConfiguration`, `EtcdRemoveMemberByID`, `EtcdLeaveCluster`, `EtcdForfeitLeadership`, `Bootstrap`, `Shutdown`, `WipeDisk`, `MetaWrite`, `MetaDelete`, `BlockDeviceWipe`, unapproved node targets, and `ApplyConfiguration` outside live `UpgradeK8s`. `/cosi.resource.State/List` is allowed only during live `UpgradeK8s` manifest preflight and manifest sync, scoped strictly to `controlplane/Manifests.kubernetes.talos.dev` on a single pinned control-plane node. During live `UpgradeK8s`, the controller and gRPC interceptor also diff every candidate `ApplyConfiguration` (`NO_REBOOT` only) against the node's current active `MachineConfig`, refusing any change outside the approved component image fields (`kube-apiserver`, `kube-controller-manager`, `kube-scheduler`, and `kubelet` set to the exact approved target version's images), and constrain `ImagePull` to the approved images and expected containerd namespaces (`NS_CRI` for control-plane static pods, `NS_SYSTEM` for kubelet). For `UpgradeK8s`, the controller dials only the pinned control-plane Talos endpoint (routing worker nodes via `apid` metadata guarded by the approved endpoint set); aside from non-persisting preflight `SelfSubjectAccessReview` `POST` checks (`create` on `authorization.k8s.io/selfsubjectaccessreviews`), all dry-run, compatibility-check, and static-pod/kubelet rollout Kubernetes calls go through a read-only `http.RoundTripper` guard supporting both stock `client-go` protobuf and JSON while verifying `GET /api/v1/nodes` responses (including unfiltered node lists) against the exact pinned cluster node set, roles, and `Ready` status to prevent TOCTOU node drift. During the live manifest-sync phase only, a dedicated `k8sMutationGuard` transport rejects `DELETE` (no delete or prune), `POST` (no object creation), subresources, forbidden resources (`secrets`, `jita.axolotl.cloud`, `admissionregistration.k8s.io`, `authentication.k8s.io`), and any write outside the exact preflight-derived target set, re-runs live authorization and cluster health checks before every live write, and records every committed live write so any partial failure reports the exact list of applied objects.
   - **One node at a time (`UpgradeOS`, `Rollback`, and `Reboot`) with compatible same-scheme boot proof, node identity binding, and monotonic dispatch fencing:** for `UpgradeOS` and `Reboot`, runs pre-flight checks before each node (etcd quorum and Kubernetes node `Ready` status; the target node's current Talos services are not a mandatory pre-flight gate, so a Ready-but-service-degraded node can still be repaired and a same-version `UpgradeOS` can still succeed as a no-op), captures the target node's pre-operation boot proof (`NodeBootProof` — SMBIOS `hardwareUUID` from COSI `hardware.SystemInformation`, hostname `nodeIdentity`, and COSI `runtime.BootID` plus `MachineService.SystemStat` `BootTime` when available, with explicit Talos 1.10–1.13 fallback when COSI returns `NotFound`, `Unimplemented`, or `PermissionDenied` for an unregistered `BootID` resource type), persists a dispatch fence (`dispatchedAt` + `preBootID` + `nodeIdentity` + `hardwareUUID`) in `TalosUpgrade.status` before sending any mutating RPC, finalizes durable child `Succeeded` status as `Succeeded` without re-authorizing or replaying on restart/expiry, waits for a comparable same-scheme boot proof change on the exact same `hardwareUUID` and `nodeIdentity` (never treating a missing COSI resource as a reboot, plus Talos version convergence for `UpgradeOS` and `Rollback`, distinct-voter etcd quorum, Talos services, and IP-matched Kubernetes node `Ready` status), and re-verifies live authorization before advancing to the next node. Status writes use optimistic concurrency and strictly monotonic terminal/fence protection (requeuing on conflicting progress instead of rebasing stale status), and cancellation is keyed by `(talosUpgradeUID, accessRequestUID)` and cleaned up on terminal reconciliation. Any failure, revocation, release, or expiry halts remaining nodes immediately without rolling back completed nodes. Read-only etcd quorum probes use an etcd-only `os:reader` dial set, while node-local boot, version, and service probes use a direct target-only `os:reader` client, so a worker endpoint cannot receive forwarded etcd RPCs. Talos services count as healthy when every service is `Running` or `Finished` and no service reports unhealthy or pending health. A `Running` service whose health is `Unknown` counts as healthy only for the verified checkless `dashboard` service with a valid zero `LastChange` timestamp (Talos's exact no-check marker, shown as health `?` by `talosctl services`); checked or unclassified services reporting `Unknown` with the same zero-time tuple (for example, before their health runner initializes) fail as pending, as do invalid or missing timestamps. An empty service record or missing service state fails closed, and failing check messages are truncated on a UTF-8 rune boundary within a 128-byte budget. Nil `Health` passes for legacy `Running` or `Finished` responses even though normal Talos output always sets it, while a non-nil unhealthy or pending health result still fails on `Finished`; every other named state (including `Failed`, even with the `dashboard` zero-time tuple) fails.
   - **`UpgradeK8s` rollout, bootstrap manifest sync, convergence verification, and read-only dry-run:** `UpgradeK8s` upgrades control-plane static pods (`kube-apiserver`, `kube-controller-manager`, `kube-scheduler`) and kubelets through the Talos API one component and one node at a time (waiting for both the COSI config revision and a `Ready` mirror pod running the exact requested target image before moving on), then runs the Talos bootstrap manifest-sync phase, and finally runs the post-rollout convergence wait. Using the controller's own bound `ServiceAccount` credentials (never calling Talos's `Kubeconfig` RPC), `UpgradeK8s` discovers and pins every Kubernetes node (matched strictly by `InternalIP`/`ExternalIP`, mirroring the Talos SDK's `NodeIPs`) and every control-plane node's `Running` + `Ready` static pods, verifies every cluster node is covered by `config.endpoints` and `Ready`, validates every control-plane static pod, every node's kubelet, and any deployed `kube-proxy` pods against downgrades, major bumps, `maxMinorStep`, `maxVersion`, and supported `kube-proxy` skew (clusters with `kube-proxy` disabled, such as Cilium's kube-proxy replacement, are unaffected), preflights read-only Kubernetes RBAC (`nodes` `get`/`list` and `kube-system` `pods` `get`/`list`/`watch`) via non-persisting `SelfSubjectAccessReview` requests, and checks Talos version compatibility, kubelet service health, and COSI `StaticPod` availability. Dry-run runs these shared checks strictly read-only with `os:reader` and never mints a manifest-sync token; because listing COSI `controlplane/Manifests` includes the `00-kubelet-bootstrapping-token` `Secret` and Talos's manifest diffs require Kubernetes write verbs (`dryRun=All` `update`/`patch` and SSA inventory `create`), dry-run reports that bootstrap manifest sync is checked and run live only.
   - **Bootstrap manifest-sync phase, dedicated sync identity, standing narrow RBAC + admission boundary, recovery, and same-version CoreDNS sync:** `jita-talos-provider` itself holds no direct `kube-system` or cluster-wide manifest write RBAC (only read-only `resourceNames`-pinned `get` on the bootstrap objects for pre-dispatch checks); instead, manifest writes execute under a dedicated `ServiceAccount` (`jita-system/jita-talos-manifest-sync`, `automountServiceAccountToken: false`). Static manifests in `deploy/providers/talos/rbac.yaml` bind two narrow `ClusterRole`s (`jita-talos-provider-manifest-sync-cluster` via `ClusterRoleBinding`, and `jita-talos-provider-manifest-sync-kube-system` via a `kube-system` `RoleBinding`, with zero collection `create` permissions, nothing in `jita-system`, no `kubeconfig-in-cluster` access, no `delete`, no `escalate`, and no `secrets`) to `jita-system/jita-talos-manifest-sync`, bounded in `kube-apiserver` by `ValidatingAdmissionPolicy/jita-talos-provider-manifest-sync` (`deploy/providers/talos/validatingadmissionpolicy.yaml`, leaving `ConfigMap/kube-system/coredns` `Corefile` content open because Talos renders it per cluster). Only `jita-talos-provider` is granted `create` on `serviceaccounts/token` scoped via `resourceNames: [jita-talos-manifest-sync]` in `jita-system` (a standing provider grant gated in-process, not enforced by the API server); no other component has token-minting or impersonation rights for it. Before dispatching any live `UpgradeK8s` rollout mutation, `jita-talos-provider` rejects grants with less than 15 minutes remaining, verifies `ValidatingAdmissionPolicy/jita-talos-provider-manifest-sync` and its unrestricted `Deny` binding exist and match the exact shipped spec, lists COSI `controlplane/Manifests` from the first pinned control-plane node to reject unsupported renders (such as `kube-proxy`, Flannel, unexpected `Secret`s, or unknown manifests), and checks target object existence and foreign field ownership against the current render (refusing only when a foreign-owned field differs from the desired render or when legacy `PUT` would drop an omitted foreign-owned key; foreign-owned fields already equal to the render proceed) before touching static pods or kubelets. Strictly after all control-plane static pods and kubelets converge, `jita-talos-provider` re-verifies live authorization (`AccessRequest`, `AccessCatalog`, `AccessProvider`, approvals, `IdentitySource`s, and `planDigest`) and the exact shipped admission policy/binding before sampling the clock and requesting a `600s` (Kubernetes API minimum) `TokenRequest` token for `jita-system/jita-talos-manifest-sync` (budgeting clock skew before issuing and rejecting any returned expiration past `grantExpiresAt` with zero allowance). Using that token, the provider re-lists COSI `controlplane/Manifests`, filters out only `00-kubelet-bootstrapping-token` (`v1/Secret` `kube-system/bootstrap-token-*` of type `bootstrap.kubernetes.io/token`) and `11-kube-config-in-cluster` (`v1/ConfigMap` `kube-system/kubeconfig-in-cluster`), validates every rendered object against the exact hardcoded `(GVK, namespace, name)` allowlist, live cluster discovery, and named `SelfSubjectAccessReview`, re-verifies before the first live write that every target object (and `ConfigMap/kube-system/talos-bootstrap-manifests-inventory` when SSA is active on Talos `>= 1.13`, including mutability, valid inventory entries, and a dry-run update) already exists (creating a brand-new bootstrap object such as Talos 1.14's `system:talos-nodes` or the initial SSA inventory ConfigMap is a supervised manual step), re-checks differing foreign field ownership, and runs server-side dry-run validation across the entire batch before committing any live write. Right before each live conditional write, `k8sMutationGuard` re-GETs the target, verifies that spec/data and ownership still match the preflight snapshot (ignoring status-only `resourceVersion` bumps), and writes with the fresh `resourceVersion`. It then executes either legacy non-SSA sync (Talos `< 1.13`) or SSA sync with `NoPrune: true` (Talos `>= 1.13`; TODO: align the upstream SSA inventory live write with dry-run using a conditional `resourceVersion`-pinned update before relying on unattended Talos 1.13+ SSA upgrades), always waits for `Deployment/kube-system/coredns` to drain old replicas and reach full updated-ReplicaSet readiness (`replicas == updatedReplicas == readyReplicas == availableReplicas == desired >= 1`, `unavailableReplicas == 0`, `Available == True`, even when nothing changed), and runs the existing read-only convergence wait. **Partial-apply recovery:** if a failure, revocation, or expiry occurs after a live manifest write is sent, the `TalosUpgrade` transitions to `Failed` (or `Cancelled` on revocation/expiry) with confirmed and unknown-outcome targets reported separately in `status.message` and keeps its dispatch fence held whenever any live write was confirmed or had an unknown outcome; inspect those objects in `kube-system` or cluster RBAC, resolve the underlying cause (or restore prior manifest state manually if DNS is degraded), clear the fence with `ClearFence`, and re-run a same-version live `UpgradeK8s` to finish converging. Running a live `UpgradeK8s` targeting the **current** Kubernetes version skips already-converged static-pod and kubelet patches and runs only the manifest-sync and convergence phases — use a same-version live `UpgradeK8s` to sync updated CoreDNS or bootstrap RBAC manifests after a Talos OS upgrade.
   - **`EtcdSnapshot` isolation:** streams the etcd snapshot straight from a single control-plane node into the controller's `--talos-etcd-snapshot-dir` using an atomic temp-file + `fsync` + `0600` rename capped at `maxSnapshotBytes`, verifies non-empty content and computes SHA-256 while streaming, redacts controller filesystem/OS errors before writing `status.message`, and writes only safe metadata (`node`, `sizeBytes`, `sha256`, `fileName`) to `TalosUpgrade.status.etcdSnapshot` — never exposing raw snapshot bytes or full filesystem paths to the requester.

### Read-only Ceph status (`jita-ceph-actuator`)

Node maintenance gates need Ceph facts that Prometheus can't give authoritatively: flags at every scope, CRUSH topology, live pool `size`/`min_size`, per-host `osd ok-to-stop` availability, per-pool PG coverage, the mgr map, and the balancer's runtime state. `jita-ceph-actuator` serves them read-only to the Talos provider over mutually authenticated TLS: the provider presents a Pod-bound token with audience `jita-ceph-actuator`, and confirms the actuator by a pinned CA and DNS name, its Deployment's UID and image digest, and the cluster fsid. Add the `deploy/providers/talos/ceph-status` component to the provider overlay to give it the token, the CA, and the RBAC, and pass `--ceph-actuator-fsid`, `--ceph-actuator-deployment-uid`, and `--ceph-actuator-image` to `jita-controller` once the rollout gates pass. Until those flags are set, `ceph-pools` fails closed as `Unknown`. It is not deployable to production until its read audit passes. See [jita-ceph-actuator](ceph-actuator.md).

## Writing an out-of-tree provider

External providers run as separate `Deployment` objects in `jita-system` alongside `jita-controller` and reuse `pkg/provider` and `pkg/controller`.

### Provider interface

Implement `provider.Provider`:

| Method | Responsibility |
| --- | --- |
| `Name()` | Return the provider name matching its `AccessProvider` object. |
| `Validate(ctx, req, grant)` | Run provider checks before and during provisioning. Wrap `provider.ErrRejected` to deny or revoke; any other error is retried with backoff. |
| `NewGrantRef(req, grant)` | Return a deterministic reference persisted to `status.grantRef` before `Grant`. |
| `Grant(ctx, gctx)` | Provision access idempotently for `gctx.Requester` only. Wrap `provider.ErrPermanent` to deny without retrying. |
| `Revoke(ctx, req, grantRef)` | Remove access idempotently and succeed when already absent. Match `req.UID`, not only `grantRef`. |
| `IsActive(ctx, gctx)` | Check authoritative (uncached) state for the grant created for `gctx.Request`. Wrap `provider.ErrGrantChanged` if the grant no longer matches the catalog. |

Optionally implement these interfaces in `pkg/provider`:

| Optional interface | Purpose |
| --- | --- |
| `provider.CredentialProvider` | Declare a `CredentialRef` (`secretRef`, `key`, optional `envVar`) persisted to `status.credential` before `Grant` so `jita request` and `jita run` can locate and expose a short-lived credential `Secret`. |
| `provider.CredentialPublisher` | Separate staging (`Grant` -> `SecretStore.Stage`), preparatory I/O (`PreparePublish` -> `SecretStore.PreparePublish`), final read-binding creation (`Publish` -> `SecretStore.Publish`), and unverified-binding withdrawal (`Unpublish` -> `SecretStore.Unpublish`), so `RoleBinding` creation immediately follows a live uncached authorization check and unverified access is withdrawn on ambiguous errors or interrupted verification. |
| `provider.GrantConfigValidator` | Validate catalog grant `config` ahead of time so `GrantStatusReconciler` publishes `Accepted` conditions on `AccessProvider.status`. |
| `provider.WatchRegistrar` | Watch external or Kubernetes resources to detect premature deletion or label changes. |
| `provider.OrphanCleaner` | Clean up grants left behind by deleted `AccessRequest` objects or reused request names. |
| `provider.CacheConfigurer` | Attach filtered cache selectors to the controller-runtime manager. |

### Delivering short-lived credentials

Providers that mint short-lived credentials (such as client certificates or config files) can implement `provider.CredentialProvider` and `provider.CredentialPublisher`, delegating Kubernetes storage and RBAC to `pkg/provider/credential.SecretStore`:

1. Return `store.CredentialRef(req, key, envVar)` from `CredentialRef(req, grant)`. The controller verifies `secretRef.namespace == req.Spec.Requester.Namespace` and persists `status.credential` before calling `Grant`.
2. In `Grant`, mint the credential with a lifetime no longer than `gctx.ExpiresAt` and call `store.Stage(ctx, gctx, map[string][]byte{key: payload})` to create only the immutable `Secret` (no read RBAC yet, annotated with `catalog-uid`, `catalog-generation`, `request-generation`, `requester-uid`, `expires-at`, and `grant-hash`). Implement `PreparePublish` (`store.PreparePublish(ctx, gctx, key)` to verify the staged `Secret` and ensure the single-secret `Role`), `Publish` (`store.Publish(ctx, gctx)` to create only the `RoleBinding` immediately after the controller's final live authorization check), and `Unpublish` (`store.Unpublish(ctx, req)` to withdraw an unverified `RoleBinding` if an ambiguous write error or crash/restart occurs before `ConditionCredentialPublished=True`). Immediately after `Publish`, the controller re-verifies live authorization (including catalog UID, catalog generation, and effective grant) and revokes fail-closed on any drift before setting `ConditionCredentialPublished=True`. All three objects carry ownership labels with the request UID and provider name.
3. Delegate `Revoke`, `IsActive`, `CleanupOrphans`, `ConfigureCache`, and `SetupWatch` to `store.Delete`, `store.IsActive`, `store.CleanupOrphans`, `store.ConfigureCache`, and `store.SetupWatch`.
4. Set `SecretStore.Namespaces` to an explicit allowlist of requester namespaces whenever possible so the provider controller only needs namespaced `Secret`, `Role`, and `RoleBinding` RBAC in those namespaces rather than cluster-wide `Secret` access. When retiring a namespace (including the last allowed namespace) from `SecretStore.Namespaces`, move it to `SecretStore.CleanupNamespaces` (or set `RestrictNamespaces: true` to deny all deliveries) with its provider RBAC intact so the store stays in cleanup-only mode (never falling back to cluster-wide lists) until `SecretStore.VerifyDrained` confirms zero remaining delivery objects.

When a grant delivers a credential, `jita request` prints `credential: secret/<namespace>/<name> key=<key> env=<envVar>`, and `jita run` reads the `Secret` as the requester, writes it to a `0600` temporary file inside a `0700` directory, sets `JITA_CREDENTIAL_FILE` for the child command, and wipes and removes the temporary directory before releasing the request. Provider-advertised `envVar` names (such as `TALOSCONFIG`) are not exported by default so a provider cannot steer arbitrary local application configuration variables; pass `--allow-credential-env=TALOSCONFIG` to opt in locally. See [Security model](security.md#credential-delivery).

### Wiring the controller

Wire your provider into `controller.AccessRequestReconciler` in your own `main.go`:

- Configure the manager cache with `controller.CacheOptions(namespace, myProvider)`.
- Set `LeaderElectionNamespace: "jita-system"` and a distinct `LeaderElectionID` (for example `jita-controller-<provider>`).
- Pass both `mgr.GetClient()` and uncached `mgr.GetAPIReader()` to `AccessRequestReconciler`. Calling `SetupWithManager` automatically registers `controller.GrantStatusReconciler` for each provider in `Providers`.

Each controller ignores `AccessRequest` objects belonging to other providers: before granting, by the catalog grant's `provider`; after granting, by the immutable `status.provider`.

### Registration and RBAC

1. Ship an `AccessProvider` object named `<your-provider-name>` pointing `spec.serviceAccount` at your provider's `ServiceAccount` in `jita-system`, with its supported `spec.target.modes` and optional `spec.target.displayName`. `jita-controller` copies it into `AccessCatalog.status.providers` automatically; no admission policy edits are needed.
2. Grant your provider's `ServiceAccount` minimal RBAC:
   - In namespace `jita`: `get`, `list`, and `watch` on `accessrequests`, and `update` on `accessrequests/status`.
   - Cluster-scoped: `get`, `list`, and `watch` on core `serviceaccounts`, `accesscatalogs`, `accessproviders`, and `identitysources`.
   - Cluster-scoped: `update` and `patch` on `accessproviders/status` restricted with `resourceNames: [<your-provider-name>]`.
   - In namespace `jita-system`: `coordination.k8s.io/leases` and `events` for leader election.
   - Only the external credentials your provider needs.
3. Add grants with `provider: <your-provider-name>` to the `default` `AccessCatalog`.

## Writing an out-of-tree identity source

Out-of-tree identity sources (such as a Slack approval bot) follow the same registration and status-writing contract as `jita-web`.

### Registration and RBAC

```yaml
apiVersion: jita.axolotl.cloud/v1alpha1
kind: IdentitySource
metadata:
  name: slack
spec:
  serviceAccount:
    namespace: jita-system
    name: jita-slack-bot
```

Grant the identity source's `ServiceAccount`:

- In namespace `jita`: `get`, `list`, and `watch` on `accessrequests`, and `update` (or `patch`) on `accessrequests/status`.
- Cluster-scoped: `get`, `list`, and `watch` on `accesscatalogs` and `accessproviders`.

It needs no access to RBAC objects, `AccessRequest` specs, or other namespaces' secrets.

### Recording approvals, denials, and revocations

The `jita-accessrequest` `ValidatingAdmissionPolicy` enforces every write from a registered `IdentitySource` `ServiceAccount`:

- **Approve:** While `status.phase` is `Pending`, append one entry to `status.approvals` without changing `status.phase` or any existing approvals. Set `by` to `<source>:<identity>`, `recordedBy` to the `ServiceAccount`'s Kubernetes username, `at` before the pending deadline, `entry` to the matched catalog approver entry name, `claims` to the minimal `{matched, absent}` evidence satisfying `entry.when`, and optional `displayName`.
- **Deny:** While `status.phase` is `Pending`, set `status.phase: Denied` and `status.decision` (`by`, `at`, `entry`, and optional `reason`).
- **Revoke:** While `status.phase` is `Approved` or `Granted`, set `status.phase: Revoked` and `status.decision` (`by`, `at`, `entry`, and optional `reason`).

Identity sources never set `status.phase: Approved` and cannot modify controller-owned fields. `jita-controller` validates every recorded approval against the uncached catalog and live `IdentitySource` before activating a grant.
