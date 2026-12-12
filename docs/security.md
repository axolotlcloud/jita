# Security model

This document describes what jita's components can do, how admission policies and controllers enforce boundaries, and the limits of time-bounded Kubernetes access.

## What the controller can do

- Runs in `jita-system`, isolated from `AccessRequest` objects in `jita`.
- Reads and watches `AccessRequest` objects in `jita` and updates only their `status` subresource. It cannot create, update, patch, or delete `AccessRequest` specs, and it uses no finalizers.
- Manages leader-election `Lease` objects (`coordination.k8s.io/leases`) and leader-election `events` strictly within `jita-system`, supporting rolling updates and multi-replica HA deployments.
- Reads and watches `AccessProvider` and `IdentitySource` registrations and copies accepted bindings into `AccessCatalog.status.providers` and `AccessCatalog.status.sources`, enforced by the `jita-accesscatalog-status` `ValidatingAdmissionPolicy`.
- Validates the configuration of `kubernetes` grants and writes per-grant `Accepted` conditions to the `kubernetes` `AccessProvider.status` only (`resourceNames: [kubernetes]`).
- Reads and watches the `default` `AccessCatalog`, re-reconciling every `AccessRequest` when it changes.
- Reads and watches `ServiceAccount` objects to verify each requester's live UID against `spec.requesterUID` before provisioning and while active.
- With the `kubernetes` provider, reads and watches `Namespace` objects, creates, reads, watches, and deletes `RoleBinding` and `ClusterRoleBinding` objects, and `bind`s only the exact `ClusterRole` objects listed by `resourceNames` in its `ClusterRole`.
- Re-validates every approved request against uncached API server state before provisioning and while active. It checks that:
  - `spec.subject` still satisfies the catalog;
  - `spec.requesterUID` matches the live `ServiceAccount`;
  - the provider's `Accepted` status matches the catalog's current UID and generation;
  - the catalog grant still names the recorded provider before it calls `Provider.Grant`;
  - each external approval's `IdentitySource` is still registered, live, and bound to the same `ServiceAccount`;
  - every recorded approval in `status.approvals` still qualifies.
- Binds each grant to `spec.requester` only, revokes grants whose requester, subject entry, approver entry, `IdentitySource` registration, or catalog rules no longer allow them, and enforces expiration itself at `status.expiresAt` across all providers.

## What a time limit cannot guarantee

jita removes a grant when it ends, but a grant is only as time-limited as its role allows. Anything the role permits during the grant can outlast it:

- `admin` in a namespace can create `RoleBinding` and `ServiceAccount` objects there, giving itself or a new identity lasting access to that namespace.
- `pod-exec` and `secrets-reader` can read `ServiceAccount` tokens in the namespace (through a pod's mounted token or `Secret` objects) and keep using them after the grant ends. If another subject's `ServiceAccount` lives in that namespace, its tokens are exposed too.
- `cluster-admin` can do anything, including deleting the admission policy, editing the catalog, or creating a permanent `ClusterRoleBinding`.

Treat each grant as access to everything its role can reach, for longer than its duration. Prefer purpose-built `ClusterRole` objects without `rolebindings`, `serviceaccounts/token`, `secrets`, or impersonation, and restrict targets with `config.namespaceSelector` (preferring allowlists over exclusions).

Keep jita's own namespaces (by default `jita-system` and `jita`), `kube-system`, and any namespaces holding subjects or credentials out of reach. Nothing in the `kubernetes` provider enforces a built-in namespace floor, so a grant reaching jita's own namespaces can undermine jita itself.

When using `config.namespaceSelector`, custom namespace labels are only as trustworthy as whoever can label `Namespace` objects. Anyone allowed to update or patch `Namespace` labels can remove a protection label or add an allowed one; Kubernetes' built-in `admin` `ClusterRole` (bound in a namespace) cannot change `Namespace` labels, and `kubernetes.io/metadata.name` is immutable.

## Who can write status

The `AccessRequest` `status` subresource has three kinds of writers. The `jita-accessrequest` `ValidatingAdmissionPolicy` distinguishes them using `AccessCatalog.status.providers` and `AccessCatalog.status.sources`.

### Grant provider controllers

Grant provider controllers are the `ServiceAccount` usernames mirrored from `AccessProvider` objects into `AccessCatalog.status.providers` (by default `kubernetes` maps to `system:serviceaccount:jita-system:jita-controller`). Controller authority is scoped to each request's own provider: before provisioning, only the provider named by the catalog grant may write controller-owned fields and phases; once `status.provider` is set, only that recorded provider may write them.

Controller-owned fields are `status.approvedAt`, `status.provider`, `status.grantRef`, `status.credential`, `status.grantedAt`, `status.expiresAt`, and `status.conditions`, along with phases `Pending`, `Approved`, `Granted`, `Released`, and `Expired`. Once set, `status.provider` and `status.approvedAt` are immutable. When set, `status.credential.secretRef.namespace` must equal `spec.requester.namespace`. Registered providers can never modify `status.approvals`.

When a request has no `status.provider` and its grant is no longer in the catalog, the built-in `jita-controller` has a narrow allowance to end it (`Denied`, `Released`, or `Expired`) with its condition without granting or setting `status.provider`.

### Direct Kubernetes approvers

Users listed under `source: kubernetes` in `spec.approvers` can append their own approval (`by: kubernetes:<username>`, `recordedBy: <username>`) to `status.approvals` on a `Pending` request, deny a `Pending` request (`status.decision`), or revoke an `Approved` or `Granted` request (`status.decision`). Writes are restricted to grants and subjects the approver covers, leaving controller-owned fields and other approvals unchanged. Anyone else with `update` permission on `accessrequests/status` cannot approve, deny, or revoke.

### External identity sources

External identity sources registered with `IdentitySource` objects and mirrored into `AccessCatalog.status.sources` (such as `jita-web` for `sso`) can append an approval (`by: <source>:<identity>`, `recordedBy: <ServiceAccount username>`) on a `Pending` request, deny a `Pending` request, or revoke an `Approved` or `Granted` request, only for sources registered to them.

The `IdentitySource` must remain live (non-terminating) and bound to that same `ServiceAccount` both on the live `IdentitySource` object and in `AccessCatalog.status.sources`. Removing, deleting, or rebinding an `IdentitySource` causes the controller to deny pending requests and revoke active grants approved through it.

### Terminal phases and approval deadlines

`Denied`, `Released`, `Revoked`, and `Expired` are terminal: CRD validation rejects any status write that moves a request out of a terminal phase, whoever writes it. Approvals can only be appended while `status.phase` is `Pending` (or unset), and each approval must record `at` before the pending deadline (`metadata.creationTimestamp` plus the policy's `pendingTimeout` variable, which must equal `--pending-timeout`, `1h` by default).

The pending deadline is an approval deadline. The admission policy has no clock and checks `approval.at`, while the controller rechecks the deadline right before moving a request from `Pending` to `Approved` and stamps controller-owned, immutable `status.approvedAt`. Provisioning retries in `Approved` trust `status.approvedAt`, so an on-time approval keeps retrying if provisioning temporarily fails past the deadline (bounded by `status.expiresAt` once prepared).

Without a trusted on-time `status.approvedAt` (for example, if `status.provider` or `status.grantRef` was preset), the controller falls back to its current clock, revokes any prepared grant, and expires the request with reason `ApprovalTimedOut`.

The controller does not rely on the admission policy alone. It computes `grantRef`, `grantedAt`, and `expiresAt` itself when granting, ignores values it did not write, verifies that the recorded provider still matches the catalog grant's provider before calling `Provider.Grant`, and revokes any `Granted` request whose `expiresAt` is more than the grant's `maxDuration` after `grantedAt` (reason `MaxDurationExceeded`).

## Subjects and request isolation

### What a subject can do

- Each subject `ServiceAccount` has a namespaced `RoleBinding` in `jita` granting `create`, `get`, `list`, `watch`, and `patch` on `accessrequests` only, plus read-only access to the `default` `AccessCatalog` and `AccessProvider` objects so the CLI can build `spec.subject` and list available grants.
- It has no access to `accessrequests/status`, no `delete` permission on `accessrequests`, no permissions in `jita-system`, and no permissions on RBAC resources beyond its own active approved grants.
- The `jita-accessrequest` `ValidatingAdmissionPolicy` accepts a new request only when `spec.requester` matches the creating `ServiceAccount`, `spec.requesterUID` equals `request.userInfo.uid`, and `spec.subject` satisfies a catalog subject entry covering `spec.grant` verified against `request.userInfo`. A subject cannot request access for another identity.
- CRD CEL validation and the `ValidatingAdmissionPolicy` restrict a subject's updates to setting `spec.released` from `false` to `true` on its own requests. A subject cannot release or modify another subject's requests.

### Why a subject cannot approve requests

1. **RBAC:** Subject `ServiceAccount` objects cannot write to `accessrequests/status`.
2. **Admission control (authoritative):** The `jita-accessrequest` `ValidatingAdmissionPolicy` evaluates every subject entry covering `spec.grant` against the caller's full live `request.userInfo`. It denies any `status` write from the requester or from any identity matching a catalog subject entry for `spec.grant`, and requires direct Kubernetes approvals to record `by == 'kubernetes:' + request.userInfo.username` and `recordedBy == request.userInfo.username`.
3. **Controller enforcement (retrospective defense-in-depth):** The controller refuses to approve or grant any request whose `status.approvals` is empty, contains an identity matching a subject entry for the grant, or contains an entry that no longer satisfies the current catalog. It also revokes active grants if an approver is later matched by a subject entry, and re-checks the uncached `AccessCatalog`, `AccessProvider`, live `IdentitySource`, and provider validation before provisioning.

## Credential delivery

Providers that mint short-lived credentials (such as client certificates or tokens) can deliver them to the requester without handing the requester broad `Secret` permissions or writing secrets into `AccessRequest.status`. Delivery is built around three explicit protocol invariants:

### Protocol invariants

- **I1 (Publish-then-verify with zero I/O between final authorization and binding):** Two-phase publication applies only when the provider implements `CredentialPublisher` *and* persisted a non-nil `status.credential` for the grant (mixed providers may still serve credential-less grants in a single phase). Before any unrelated work on a `PendingPublication` reconcile, the controller withdraws any lingering unverified `RoleBinding` on a dedicated bounded rollback context so a failed orphan sweep or restart recovery can never strand readable access. All unrelated and preparatory I/O (orphan sweeps, staged `Secret` verification, and single-secret `Role` creation via `PreparePublish`) completes *before* the final uncached live authorization check (`AccessRequest`, expiry, `AccessCatalog` UID and generation, requester `ServiceAccount` UID, subject, approvals, live `IdentitySource` bindings, `AccessProvider` acceptance, effective grant, and provider validation). Immediately after that check succeeds, the entire `Publish` (`RoleBinding` `Create` only), post-publish verification, and `ConditionCredentialPublished=True` status-update sequence runs under a short deadline capped by the remaining grant lifetime. Any `Publish` error that does not explicitly wrap `provider.ErrPreBind`, any post-verify drift, timeout, or error, or any `Status().Update` failure — including reconcile cancellation or deadline expiration right after the `RoleBinding` commits — withdraws read access *first* on its own dedicated bounded rollback context (falling back to removing the staged `Secret` payload on a fresh bounded rollback budget if `RoleBinding` deletion fails or stalls, while continuing to surface and retry the RBAC cleanup error) before any optional follow-up `AccessRequest` read so neither a stalled post-bind operation, a failed binding deletion, nor a stalled recovery read can leave an unverified `Secret` readable. Immediately after `Publish` succeeds, the controller re-runs the full uncached authorization check and compares `AccessCatalog.UID`, `AccessCatalog.Generation`, `AccessRequest.Generation`, `ExpiresAt`, requester, and effective `CatalogGrant`; on any drift or error, it revokes fail-closed instead of setting `ConditionCredentialPublished=True`. Once published, steady-state reconciles verify live grant authorization and `IsActive` (comparing the owned `Secret` against the live grant as soon as it is read, before fetching RBAC objects, so neither a lagging `AccessProvider.status` write, a transient `Role` read error, nor an orphan-list error in another namespace can mask known config drift and keep a drifted credential readable). Deleting a `RoleBinding` after `ConditionCredentialPublished=True` is treated as external drift and revokes the grant without resurrecting it.
- **I2 (Total cleanup within configured cleanup scope without finalizers):** Every delivered `Secret`, `Role`, and `RoleBinding` carries `jita.axolotl.cloud/request-uid` (along with provider and request labels). Because jita's admission policy and RBAC deliberately forbid controllers from modifying `AccessRequest.metadata` or adding finalizers, cleanup safety is enforced by three mechanisms: (1) an `AccessRequest` never transitions to a terminal phase (`Revoked`, `Expired`, `Released`) until `Provider.Revoke` succeeds with zero errors; (2) `SecretStore.Delete` removes direct targets and runs a `request-uid` label-selector sweep strictly within the configured cleanup scope (`Namespaces ∪ CleanupNamespaces`, or cluster-wide when unrestricted), so once a retired namespace has been drained via `VerifyDrained` and removed from both lists along with its RBAC, retained terminal requests no longer query that namespace or retry `Forbidden`; and (3) `SecretStore` supports explicit cleanup-only mode (`Namespaces` empty, `CleanupNamespaces` non-empty, or `RestrictNamespaces: true`), so retiring even the last delivery namespace denies all new deliveries while keeping watches, caches, and `CleanupOrphans` scoped strictly to `CleanupNamespaces` (never falling back to cluster-wide lists) until `SecretStore.VerifyDrained` confirms zero objects remain.
- **I3 (Client-side publication and metadata verification):** For two-phase credential providers, `jita request` and `jita run` wait for live `ConditionCredentialPublished=True` on the same unreleased, unexpired `Granted` `AccessRequest` before reading or materializing the `Secret`, and re-verify live request status after fetching the `Secret` so a credential revoked by post-verification is never handed to the child process. Before writing anything to disk, `jita run` also verifies `credential.MatchesRequestMetadata`: `status.credential.secretRef.namespace == spec.requester.namespace`, immutable `Opaque` type, matching `managed-by`, `credential=true`, `provider`, `request`, `request-namespace`, and `request-uid` labels, plus matching `request-generation`, `requester-uid`, and `expires-at` annotations. Any mismatch causes the CLI to refuse the credential without starting the child command.

### Implementation details and limits

- **Separate Secret, never in status:** `AccessRequest.status.credential` holds only a reference (`secretRef`, `key`, and optional `envVar`), never secret material. Only the request's registered provider controller can write `status.credential`, and both the admission policy (`jita-accessrequest`) and controller reject any `secretRef.namespace` other than `spec.requester.namespace`.
- **Per-grant single-secret RBAC and workload isolation:** `pkg/provider/credential.SecretStore` creates three objects in `spec.requester.namespace` with a deterministic name derived from the provider name and request UID: an immutable `Opaque` `Secret`, a `Role` granting `get` on that exact `Secret` via `resourceNames`, and a `RoleBinding` binding that `Role` strictly to `spec.requester`. The requester cannot `list` secrets, read another requester's secrets in the same namespace, or modify its own credential `Secret`. However, Kubernetes RBAC binds to the `ServiceAccount` identity rather than a single pod, and workloads with namespace-wide `secrets` `get` or pod-creation privileges in `spec.requester.namespace` can read or mount the `Secret` indirectly while the grant is active. Isolate credential-receiving `ServiceAccount` objects in dedicated namespaces without shared pod-creation or broad `Secret` access.
- **Scope binding and UID preconditions:** Every staged `Secret` carries annotations binding it to `catalog-generation`, `request-generation`, `requester-uid`, `expires-at`, and a canonical `grant-hash` of the effective grant config (preserving exact JSON number precision). If partial provisioning is retried after the catalog changes or shortens the duration, `SecretStore` deletes the stale `Secret` and fails closed instead of binding it. Every `Reconcile` runs under a finite top-level deadline and steady-state verification (`IsActive` and orphan sweeps) uses an even shorter deadline capped by remaining grant lifetime (with `SecretStore` also bounding direct calls made without a deadline), so a stalled RBAC read cannot wedge the request queue and block a later release, expiry, or revocation. Every revocation path (release, expiry, catalog or config drift, terminal approver-revoke cleanup, and publication rollback) runs `Revoke` under an independent `WithoutCancel` deadline with per-object step budgets so neither a reconcile timeout nor a stalled `RoleBinding` read or deletion can prevent `Secret` payload deletion; `SecretStore.Delete` removes the `RoleBinding`, `Role`, and `Secret` in that order using UID preconditions, reserves budget to delete the `Secret` payload before returning, and surfaces all RBAC cleanup errors for retry while only touching objects whose ownership labels match the request.
- **Namespace-scoped provider RBAC and namespace draining:** `SecretStore.Namespaces` restricts new credential delivery to an explicit allowlist of requester namespaces so credential-delivering providers do not need cluster-wide `Secret` permissions. The manager cache filters `Secret`, `Role`, and `RoleBinding` objects by `app.kubernetes.io/managed-by=jita` so non-jita `Secret` objects are never cached. When retiring a namespace (including the last allowed namespace) from `SecretStore.Namespaces`, move it to `SecretStore.CleanupNamespaces` with its provider RBAC intact so watches, caches, and `CleanupOrphans` continue to drain active credentials and offline orphans without requiring cluster-wide permissions. Drop `CleanupNamespaces` and the namespace's provider RBAC only after `SecretStore.VerifyDrained` confirms zero objects remain.
- **CLI handling (`jita run` and `jita request`):** `jita request` prints the Secret location, key, and advertised environment variable name. `jita run` enforces I3 publication and metadata checks, rejects path-traversal keys, writes the payload to a `0600` file inside a `0700` temporary directory, and sets only `JITA_CREDENTIAL_FILE` by default so a registered provider cannot steer arbitrary local application configuration variables (such as `GIT_CONFIG_GLOBAL`). Exporting a tool-specific `status.credential.envVar` (for example `TALOSCONFIG`) requires explicit client-side opt-in via `--allow-credential-env=<NAME>` (still subject to validation rejecting process-control variables such as `LD_*`, `DYLD_*`, `PATH`, `HOME`, `SHELL`, or `JITA_CREDENTIAL_FILE`). On exit, `jita run` zeroes the original file handle and removes the temporary directory (without reopening the child-controlled path) before releasing the request.
- **Revocation limits and residual cross-object window:** Publish-then-verify (I1) catches any authorization or catalog drift that occurs before or during `Publish` and immediately tears down the binding, but Kubernetes cannot make an `AccessRequest` status check and a `RoleBinding` creation a single atomic transaction: a reader polling continuously during the narrow window between `RoleBinding` creation and post-verify rollback could still read the `Secret` once. Furthermore, deleting the Kubernetes `Secret` and `RoleBinding` only prevents future reads; any copy already read by the workload remains valid until the underlying credential's own expiry unless the target system supports active revocation. Strict zero-window revocation requires a credential read/proxy path that verifies live grant state on every read rather than direct Kubernetes `Secret` RBAC. Keep `maxDuration` short for stateless bearer credentials, and never expose credential namespaces to other workloads that can read `Secret` objects in that namespace (including namespace `admin` or `secrets-reader` grants).

## Approvals and identity source trust

`jita-web`'s `ServiceAccount` can read `AccessRequest`, `AccessCatalog`, and `AccessProvider` objects and update `accessrequests/status`, nothing else: no RBAC objects, no `bind`, and no `Secret` objects beyond the one mounted into its pod. All grant power stays with the provider controller.

The admission policy and controller cannot directly verify that a person signed in or that they signed in recently; they trust each registered `IdentitySource` `ServiceAccount` (such as `jita-web`) to attest both. Anything that holds that `ServiceAccount`'s token can approve any request allowed for its registered sources in the catalog, in the name of any listed approver and without a fresh sign-in, including `target: None` grants.

Treat the ability to run pods as `jita-web` in `jita-system`, or to read its token, as equivalent to the most powerful grant its sources can approve (often `cluster-admin`), and restrict who can create pods or read tokens in `jita-system`. Having `jita-web` pass the identity provider's signed ID token to the controller for verification is possible future work.

For browser, OIDC, session, and untrusted-text controls inside `jita-web`, see [Web interface](web.md#sessions-and-step-up-sign-in).

## Registration trust

Only cluster administrators should be allowed to create, update, or delete `AccessProvider` and `IdentitySource` objects:

- Registering an `AccessProvider` grants its `ServiceAccount` authority to write controller-owned `AccessRequest` status fields.
- Registering an `IdentitySource` grants its `ServiceAccount` authority to record approvals, denials, and revocations for identities from that source.
- Each provider's `ServiceAccount` should receive `update` and `patch` on `accessproviders/status` only for its own object via `resourceNames`.
- The `jita-accesscatalog-status` `ValidatingAdmissionPolicy` ensures only `jita-controller` writes `AccessCatalog.status`.
- Status mirroring is capped at 64 providers and 64 sources independently; exceeding either cap clears that map to fail closed while continuing to sync the other side so revocations still propagate.

## Known limits

- **Recreated `ServiceAccount` overlap window:** Kubernetes RBAC (`RoleBinding` and `ClusterRoleBinding`) binds by `ServiceAccount` namespace and name rather than UID. Checking live `ServiceAccount` UIDs against `spec.requesterUID` bounds exposure (ending requests with `RequesterChanged`), but cannot prevent a deleted-and-recreated `ServiceAccount` with the same name from briefly inheriting an active binding until the controller observes the change and revokes it. Avoid reusing `ServiceAccount` names where no overlap window is acceptable.
- **Retrospective subject checks on unrecorded claims:** Because an approval records only `by` and the minimal claims that satisfied its approver entry, retrospective controller checks can evaluate only exact `username`, deterministic `ServiceAccount` groups, single-valued `uid` when recorded, and recorded `matched`/`absent` values on other claims. Unrecorded group or extra memberships and unrecorded absences are not re-evaluated when subject entries are added or broadened later; admission control is the authoritative check against live `request.userInfo`, so if you add a subject rule that should cover existing approvers, revoke their active grants explicitly.
- **No built-in namespace floor:** The `kubernetes` provider enforces only each grant's `config.namespaceSelector`. Omitting exclusions for `jita`, `jita-system`, `kube-system`, or credential namespaces leaves them reachable if the selector matches them.
- **Custom namespace label trust:** Label-based selectors rely on RBAC preventing unauthorized edits to `Namespace` labels.
- **Identity source attestation trust:** Controllers trust registered `IdentitySource` `ServiceAccount` tokens rather than verifying OIDC ID tokens directly.
- **Per-replica web sign-out:** Signing out of `jita-web` revokes the session in that replica's memory only and does not survive restarts. Rotate `session.keyFile` and restart `jita-web` to revoke all active sessions immediately.
