# AccessCatalog reference

jita reads one cluster-scoped `AccessCatalog` named `default`. The catalog lists who may request access (`spec.subjects`), who may approve, deny, and revoke requests (`spec.approvers`), and which grants exist (`spec.grants`).

The catalog does not grant or enforce permissions on its own. Admission policies and provider controllers read it to validate `AccessRequest` objects and revoke active grants when rules change.

## Example catalog

```yaml
apiVersion: jita.axolotl.cloud/v1alpha1
kind: AccessCatalog
metadata:
  name: default
spec:
  subjects:
    - name: jita-requester
      source: kubernetes
      grants:
        - "*"
      when:
        - claim: username
          values:
            - system:serviceaccount:jita:jita-requester
    - name: agents
      source: kubernetes
      grants:
        - pod-exec
      when:
        - claim: groups
          values:
            - system:serviceaccounts:agents
  approvers:
    - name: platform-admins
      source: kubernetes
      grants:
        - "*"
      subjects:
        - "*"
      when:
        - claim: groups
          values:
            - platform-admins
    - name: sso-oncall
      source: sso
      grants:
        - pod-exec
      subjects:
        - agents
      when:
        - claim: groups
          values:
            - 11111111-1111-1111-1111-111111111111
          notValues:
            - 33333333-3333-3333-3333-333333333333
    - name: sso-admin-approvers
      source: sso
      grants:
        - namespace-admin
        - cluster-admin
      subjects:
        - "*"
      when:
        - claim: groups
          values:
            - 11111111-1111-1111-1111-111111111111
        - claim: amr
          values:
            - mfa
        - claim: auth_time
          maxAge: 5m
  grants:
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
    - name: namespace-admin
      provider: kubernetes
      defaultDuration: 1h
      maxDuration: 4h
      target: Required
      config:
        clusterRole: admin
        namespaceSelector:
          matchExpressions:
            - key: jita.axolotl.cloud/protected
              operator: DoesNotExist
            - key: kubernetes.io/metadata.name
              operator: NotIn
              values:
                - jita
                - jita-system
                - kube-system
                - kube-public
                - kube-node-lease
                - cilium-secrets
    - name: cluster-admin
      provider: kubernetes
      defaultDuration: 15m
      maxDuration: 1h
      target: None
      config:
        clusterRole: cluster-admin
```

## Top-level structure

| Field | Required | Description |
| --- | --- | --- |
| `metadata.name` | Yes | Must be `default`. |
| `spec.subjects` | Yes | Named subject entries allowed to create requests (1 to 64 entries, keyed by `name`). |
| `spec.approvers` | Yes | Named approver entries allowed to approve, deny, and revoke requests (1 to 256 entries, keyed by `name`). |
| `spec.grants` | Yes | Requestable grant definitions (up to 32 entries, keyed by `name`). |
| `status.providers` | Controller-owned | Mirrored map of registered `AccessProvider` bindings (up to 64 entries). |
| `status.sources` | Controller-owned | Mirrored map of registered external `IdentitySource` bindings (up to 64 entries). |
| `status.conditions` | Controller-owned | Sync status conditions (`ProvidersSynced` and `SourcesSynced`). |

`jita-controller` owns `AccessCatalog.status`. The `jita-accesscatalog-status` `ValidatingAdmissionPolicy` blocks status writes from any other identity.

## Subjects

```yaml
subjects:
  - name: agents
    source: kubernetes
    grants:
      - pod-exec
    when:
      - claim: groups
        values:
          - system:serviceaccounts:agents
```

`spec.subjects` lists the Kubernetes identities allowed to create `AccessRequest` objects. Listing a subject does not grant any access by itself; every grant still requires an approved `AccessRequest` and binds only to that requester.

| Field | Required | Description |
| --- | --- | --- |
| `name` | Yes | Unique identifier (1 to 40 lowercase alphanumeric or hyphen characters). Recorded in `spec.subject.entry`. |
| `source` | No | Identity source. Defaults to `kubernetes`, which is currently the only supported value. |
| `grants` | Yes | Non-empty set of grant names from `spec.grants`, or `["*"]` for all grants. |
| `when` | Yes | Claim conditions that must all hold (1 to 8 conditions, each `claim` at most once). |

Valid claims for `source: kubernetes` are `username`, `uid`, `groups`, and `extra.<key>`. Subjects cannot use `maxAge`.

Each `AccessRequest` sets `spec.requester` to a `ServiceAccountReference` (`namespace` and `name`), `spec.requesterUID` to the creating `ServiceAccount`'s UID, and `spec.subject` (`entry` and `claims`) to the matched subject entry and the claims from `SelfSubjectReview`. Generalizing `spec.requester` to arbitrary Kubernetes usernames is deferred so provider binding remains unambiguous.

The admission policy checks `spec.requester`, `spec.requesterUID`, and `spec.subject` against `request.userInfo`, and CRD validation makes all three immutable. Any identity that matches `spec.requester` or any subject entry covering the request's grant cannot approve, deny, or revoke that request.

## Approvers

```yaml
approvers:
  - name: sso-admin-approvers
    source: sso
    grants:
      - namespace-admin
      - cluster-admin
    subjects:
      - "*"
    when:
      - claim: groups
        values:
          - 11111111-1111-1111-1111-111111111111
      - claim: amr
        values:
          - mfa
      - claim: auth_time
        maxAge: 5m
```

`spec.approvers` lists who may approve, deny, and revoke requests.

| Field | Required | Description |
| --- | --- | --- |
| `name` | Yes | Unique identifier (1 to 40 lowercase alphanumeric or hyphen characters). Recorded in `status.approvals[].entry` and `status.decision.entry`. |
| `source` | Yes | `kubernetes` for direct CLI approvers, or an external `IdentitySource` name (1 to 63 characters). |
| `grants` | Yes | Non-empty set of grant names from `spec.grants`, or `["*"]` for all grants. |
| `subjects` | Yes | Non-empty set of subject names from `spec.subjects`, or `["*"]` for all subjects. |
| `when` | Yes | Claim conditions that must all hold (1 to 8 conditions, each `claim` at most once). |

### Direct Kubernetes approvers

`source: kubernetes` is built in for Kubernetes users approving with the CLI. Valid claims come from `request.userInfo`: `username`, `uid`, `groups`, and `extra.<key>`. Because Kubernetes user info carries no authentication timestamp, `source: kubernetes` entries cannot use `maxAge`.

A `ServiceAccount` matches a `source: kubernetes` approver entry only when that entry includes a `claim: username` condition with `values` naming its exact username. Groups such as `system:serviceaccounts`, `extra.*` claims, or `notValues` alone never make workloads approvers.

### External identity sources

Any `source` other than `kubernetes` (such as `sso`, `entra`, `google`, or a bot like `slack`) must be registered with an `IdentitySource` object. For `jita-web` OIDC sources, claims are top-level string or string-list claims from the verified ID token (such as `sub`, `email`, `groups`, or `amr`), plus `auth_time` normalized from OIDC `NumericDate` to an RFC 3339 UTC timestamp.

Authentication details such as OIDC issuers and client credentials belong in the identity source's own configuration, never in the `AccessCatalog`.

Use one source name per identity provider. Because recorded approvals (`status.approvals[].by`), active grants, and audit trails record the source name rather than the issuer URL, do not repoint an existing source name at a different identity provider. To migrate providers, register a new `IdentitySource` (for example `okta`), add catalog entries for the new source, and remove the old source's catalog entries so active grants from the old source are revoked cleanly.

For `target: None` grants (such as `cluster-admin`) and admin grants (such as `namespace-admin`), define a separate approver entry that requires MFA and a fresh sign-in. For example, match `claim: amr` with `values: [mfa]` and `claim: auth_time` with `maxAge: 5m`.

### Recording approvals and decisions

Approvals and decisions always record the actor as `<source>:<identity>`:

- **Approvals** are appended to `status.approvals` (up to 8 entries, keyed by `by`, at most one per identity). Each entry holds `by`, `at`, `entry`, `recordedBy` (the API client's authenticated username, verified against `request.userInfo.username`), `claims` (strictly the `{matched, absent}` evidence the entry relied on, never the person's full group list), and an optional informational `displayName`.
- **CLI approvals** append `by: kubernetes:<username>` with claims from `SelfSubjectReview`. Bind both the shipped `jita-approver` `Role` and `ClusterRole` so the CLI can read the `default` `AccessCatalog` and `AccessProvider` objects; if it cannot read the catalog, it falls back to `username` alone and explains why if admission rejects it. The admission policy checks every recorded `matched` and `absent` value directly against `request.userInfo`, and CLI approvals cannot set `displayName`.
- **External identity sources** append `by: <source>:<identity>` (for OIDC sources, `<source>:<sub>`), `entry`, `claims`, and optional `displayName`. Only the `ServiceAccount` registered in the `<source>` `IdentitySource` may record `<source>:<identity>`, and `kubernetes` and `system` cannot be registered as an `IdentitySource`.
- **`displayName`** is informational only and never used for matching or re-checks. UIs and notifications always show `by`, fall back to it when `displayName` is omitted, and display `displayName` only next to `by`; the approval confirmation screen also shows which claims matched.
- **Denials and revocations** set `status.phase` (`Denied` or `Revoked`) and `status.decision` (`by`, `at`, `entry`, and optional `reason`).
- **Automatic approvals** append `by: system:jita:auto` with a `reason`. Only the grant's provider controller can record one, and only for a grant that opts in with [`autoApprove`](#automatic-approval). No other approval may set `reason`.
- **Phase transitions** to `Approved` are owned by `jita-controller`. Neither CLI approvers nor identity sources set `status.phase: Approved`; the controller moves a `Pending` request to `Approved` once `status.approvals` satisfies the requirement (currently one valid approval).

## Claim conditions

```yaml
when:
  - claim: groups
    values:
      - 11111111-1111-1111-1111-111111111111
    notValues:
      - 33333333-3333-3333-3333-333333333333
  - claim: auth_time
    maxAge: 5m
```

Every condition in `when` must hold for a subject or approver entry to match. Each `claim` may appear at most once in a single entry's `when` list.

| Field | Required | Description |
| --- | --- | --- |
| `claim` | Yes | Top-level claim name (1 to 128 characters matching `^[A-Za-z0-9_./:-]+$`). |
| `values` | No | Set of accepted values; any single matching value satisfies this part. |
| `notValues` | No | Set of disallowed values; none may be present on the claim. |
| `maxAge` | No | Positive duration up to `24h`. Mutually exclusive with `values` and `notValues`; not allowed on `source: kubernetes`. |

Each condition must set at least one of `values`, `notValues`, or `maxAge`.

### Value matching

Value matching is exact and case-sensitive. A condition may set `values`, `notValues`, or both.

When a claim is unknown (for example, omitted from an ID token, subject to an identity provider overage signal, or an unverified `email` claim), it never satisfies `notValues`. Both admission control and the controller check every recorded approval against its named `entry`: `matched` must be in `values` when `values` is set, and every item in `notValues` must be recorded in `absent`.

### `maxAge` semantics

When a condition sets `maxAge`, the recorded `matched` value must be an RFC 3339 UTC timestamp string ending in `Z` (for example `2026-04-17T12:00:00Z`).

Both the admission policy and the controller verify two bounds against `approval.at`:

- The timestamp is at most `1m` ahead of `approval.at` (clock skew allowance).
- The timestamp is no older than `maxAge` before `approval.at`.

## Grants

```yaml
grants:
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
```

| Field | Required | Description |
| --- | --- | --- |
| `name` | Yes | Grant name requesters ask for (1 to 40 lowercase alphanumeric or hyphen characters). |
| `provider` | Yes | Registered `AccessProvider` name (1 to 63 characters). |
| `defaultDuration` | Yes | Duration used when a request omits `spec.duration`. Must be positive and at most `maxDuration`. |
| `maxDuration` | Yes | Maximum request duration. Must be positive and at most `24h`. |
| `target` | Conditional | `Required` or `None`. Optional only when the grant's `AccessProvider` supports a single target mode. |
| `autoApprove` | No | Opts a provably read-only grant in to [automatic approval](#automatic-approval). Off when omitted. |
| `config` | Provider-specific | Opaque configuration object validated by the provider controller. |

### Target mode resolution

- If `target` is omitted and the grant's `AccessProvider` supports only one target mode, the grant uses that mode automatically.
- If the `AccessProvider` supports more than one mode (such as `kubernetes`, which supports `Required` and `None`), the grant must set `target` explicitly. Omitting it causes the provider to mark the grant `Accepted=False` (`TargetModeRequired`) and the admission policy to reject requests for it.
- With `Required`, every request must set `spec.target`. With `None`, every request must omit `spec.target`. Because the binding type comes from the grant's effective `target` mode, omitting a target in a request can never widen a `Required` grant.

Each provider controller validates the `config` of every catalog grant naming it and writes an `Accepted` condition to its `AccessProvider.status`. Readers check both the catalog UID and generation (summary and per-grant) so recreating the catalog with the same generation never qualifies stale status. Grants that are not `Accepted` show as unavailable in `jita grants`, `jita approve`, and `jita-web`, and the controller denies requests for them early (`GrantNotAccepted`).

For `kubernetes` provider config options (`clusterRole` and `namespaceSelector`), see [Providers and identity sources](providers.md#the-kubernetes-provider).

### Automatic approval

A grant that only reads can opt in to automatic approval, so a request for it doesn't wait for a person:

```yaml
grants:
  - name: talos-cluster-reader
    provider: talos
    target: None
    defaultDuration: 15m
    maxDuration: 1h
    autoApprove:
      maxDuration: 30m
      subjects:
        - devbox
    config:
      roles:
        - os:reader
      endpoints:
        cp-1: 10.0.0.11  # Include every node in the signing CA and forwarding scope.
```

| Field | Required | Description |
| --- | --- | --- |
| `autoApprove.maxDuration` | Yes | Longest request duration (`spec.duration`, or `defaultDuration` when omitted) approved automatically. Positive, at most `1h`, and at most the grant's `maxDuration`. Longer requests wait for a person as usual. |
| `autoApprove.subjects` | No | Subject entry names whose requests qualify. When omitted or empty, every subject entry allowed to request the grant qualifies. Unknown names match nothing. |

The grant's provider decides whether the opt-in holds and reports it in the grant's `AutoApprove` condition on its `AccessProvider.status`:

- `AutoApproveAccepted` (`True`): the provider last verified read-only authorization on the configured Talos endpoints and their forwarding paths. The condition is informational: jita verifies again before appending an automatic approval and before delivering a credential.
- `AutoApproveRefused` (`False`): the provider refused it, with the reason in the message. Every `kubernetes` grant is refused, because its `ClusterRole` can change after validation and read verbs can still run commands (`get` on `pods/exec`). `os:admin`, `os:operator`, `os:etcd:backup`, break-glass, and `mode: controller` Talos grants are refused, as is any configuration the provider doesn't recognize.
- `AutoApproveUnsupported` (`False`): the provider doesn't implement `provider.AutoApproveValidator`, so it can't prove any grant read-only.
- `GrantNotAccepted` (`False`): the grant itself isn't `Accepted`.

A refused opt-in only turns automatic approval off. The grant keeps working with human approval, and its `Accepted` condition is unaffected.

Automatic approval requires an explicit `target: None` and a Talos `config` containing only `roles: [os:reader]`, `endpoints`, and optionally `mode: cert`, `contextName`, or `serverCA`. Omit `mode` to use the default; an explicit empty or null mode is not accepted. See [verification and rollout](security.md#automatic-approval) before enabling the opt-in.

When a request qualifies, the grant's provider controller appends one approval with `by: system:jita:auto`, `entry: auto-approve`, its own `ServiceAccount` as `recordedBy`, a `reason`, and `claims` recording the grant and subject entry. The `automatic` binding records the request UID, effective duration, and a digest of the resolved grant configuration and provider registration. The request then moves through `Approved` and `Granted`, and jita-web sends **Request approved automatically**. Admission checks the raw catalog, the caller, the subject, and the duration. Once an automatic record exists, further approval appends are refused; human deny and revoke still work. `system` is reserved: no approver entry or `IdentitySource` can use it.

Release, expiry, and the pending deadline still apply. The controller rechecks the binding and read-only authorization. Removing the opt-in or the subject, changing the approved duration or configuration, or reducing the cap below the original issued window denies an already auto-approved request or revokes its active delivery access with reason `AutoApprovalInvalid`.

## Wildcards and unknown references

In `spec.subjects[].grants`, `spec.approvers[].grants`, and `spec.approvers[].subjects`, the wildcard `"*"` means all grants or all subjects.

- When `"*"` is used, it must be the only item in the list (`["*"]`).
- Every `grants` and `subjects` list is required and non-empty; omitting a list never means "all" implicitly.
- If an entry names a grant not present in `spec.grants` or a subject not present in `spec.subjects`, `jita-controller` emits a `Warning` event on the `AccessCatalog` (`InvalidSubjectGrants`, `InvalidApproverGrants`, or `InvalidApproverSubjects`), and both the admission policy and the controller treat that entry as matching nothing.

## Limits

CRD validation enforces upper bounds so admission CEL stays well within Kubernetes cost limits.

| Resource / field | Limit |
| --- | --- |
| `AccessCatalog.spec.subjects` | 1 to 64 entries |
| `AccessCatalog.spec.approvers` | 1 to 256 entries |
| `AccessCatalog.spec.grants` | Up to 32 entries |
| `AccessCatalog.status.providers` | Up to 64 entries (fails closed if exceeded) |
| `AccessCatalog.status.sources` | Up to 64 entries (fails closed if exceeded) |
| Entry `name` (subject, approver, grant) | 1 to 40 characters |
| `provider` or `source` name | 1 to 63 characters |
| `when` conditions per subject or approver | 1 to 8 conditions |
| `claim` name length | 1 to 128 characters |
| `values` per subject condition | Up to 64 items (each 1 to 256 characters) |
| `values` per approver condition | Up to 256 items (each 1 to 256 characters) |
| `notValues` per condition | Up to 32 items (each 1 to 256 characters) |
| `grants` per subject or approver | 1 to 32 items |
| `subjects` per approver | 1 to 64 items |
| `defaultDuration`, `maxDuration`, `maxAge`, `spec.duration` | Positive, up to `24h` |
| `AccessRequest.metadata.name` | Up to 63 characters |
| `AccessRequest.spec.target` | Up to 63 printable non-space ASCII characters |
| `AccessRequest.spec.reason` and `status.decision.reason` | Up to 1,024 characters |
| `AccessRequest.status.approvals` | Up to 8 entries (keyed by `by`) |

## Catalog changes under active grants

Controllers watch the `default` `AccessCatalog` and re-reconcile every `AccessRequest` when it changes. Changes that only widen a rule, such as raising `maxDuration` or allowing more targets, leave active grants alone.

### Removing or narrowing a subject

Narrowing or removing a subject entry (removing a value, adding a condition or `notValues`, narrowing `grants`, or deleting the entry) takes effect immediately:

- The admission policy rejects new requests from that subject and rejects approving its pending requests.
- Each `Granted` request created under that entry is revoked through its provider and moves to `Revoked` with condition reason `SubjectRemoved`.
- Each `Approved` request that has not been provisioned yet moves to `Denied` with condition reason `CatalogValidationFailed`.
- The removed `ServiceAccount` can still release its own requests and still cannot write status.

Remove the `ServiceAccount` from the requester `RoleBinding` and `ClusterRoleBinding` as well so it can no longer create or patch `AccessRequest` objects.

### Removing or narrowing an approver

Before moving a request to `Approved` or provisioning a grant, the controller re-checks every recorded approval in `status.approvals` against the current catalog. If any approval no longer qualifies, the request moves to `Denied` with condition reason `ApproverNotListed`.

For active `Granted` requests, removing or renaming the approver entry, removing a claim value, adding a condition, adding a `notValues` entry, adding or lowering `maxAge`, or narrowing `grants` or `subjects` revokes the affected grants with condition reason `ApproverRemoved`. Adding a `notValues` entry or `maxAge` condition is conservative: existing approvals that did not record that evidence are denied or revoked.

### Changing or removing a grant

Controllers re-check every `Granted` request when the catalog changes and, for the `kubernetes` provider, when a target `Namespace`'s labels change. A grant is revoked immediately with condition reason `CatalogChanged` if any of these stops holding:

- The grant is still in the catalog with the same `provider`.
- The request's target still matches the grant's `target` mode and the provider's rules (such as `config.namespaceSelector`).
- The provider's active grant still matches the catalog (for the `kubernetes` provider, the binding still references `config.clusterRole`).

If `status.expiresAt` is more than the grant's current `maxDuration` after `status.grantedAt`, the grant is revoked with condition reason `MaxDurationExceeded`.

### Deleting the catalog

Controllers enforce release, revocation, and expiry before reading the catalog, so a missing or unreadable catalog never keeps a grant alive.

If the `default` `AccessCatalog` is deleted, controllers fail closed: every `Granted` request is revoked and moves to `Revoked`, and every `Approved` request moves to `Denied`, both with condition reason `CatalogMissing`. While the catalog is missing, the admission policy rejects all `AccessRequest` writes (including controller status updates), so controllers delete the underlying grants right away and the phase updates land once the catalog returns.

## AccessRequest structure

```yaml
apiVersion: jita.axolotl.cloud/v1alpha1
kind: AccessRequest
metadata:
  generateName: pod-exec-
  namespace: jita
spec:
  requester:
    namespace: jita
    name: jita-requester
  requesterUID: 00000000-0000-0000-0000-000000000000
  subject:
    entry: jita-requester
    claims:
      username:
        matched: system:serviceaccount:jita:jita-requester
  grant: pod-exec
  target: app
  duration: 30m
  reason: debug a failing pod
```

Every `spec` field except `released` is immutable after creation, and `spec.released` can only transition from `false` to `true`. `spec.requester` must match the creating `ServiceAccount` (`system:serviceaccount:<namespace>:<name>`), `spec.requesterUID` must match `request.userInfo.uid`, and `spec.subject` must satisfy a matching catalog subject entry verified against `request.userInfo`. The CLI populates all three automatically via `SelfSubjectReview`.
