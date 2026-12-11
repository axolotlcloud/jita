# jita

jita provides just-in-time access for low-privilege workloads and coding agents using four Kubernetes CRDs:

- `AccessCatalog` lists who may request access (its subjects), who may approve requests (its approvers), and what may be requested, within which limits. It doesn't grant or enforce anything by itself; the admission policies and provider controllers read it to validate requests.
- `AccessRequest` is one subject asking for one grant from the catalog, with an optional target, a duration, and a reason.
- `AccessProvider` registers a grant-fulfilling provider controller's `ServiceAccount`, the target modes its grants support, an optional target label (such as `Namespace`), and per-grant validation status (`Accepted`) in its `status`.
- `IdentitySource` registers the `ServiceAccount` trusted to speak for a group of external identities recorded as `<source>:<identity>` (such as `jita-web` for `sso`). The built-in `kubernetes` identity source needs no registration object.

After an approver approves a request, the provider controller that owns the grant moves it to `Approved`, provisions temporary access for the subject that made the request, and revokes it automatically when it expires, is released, or is revoked.

jita uses a multi-provider external-reconciler architecture: multiple in-tree or out-of-tree provider controllers can coexist on the same cluster, each reconciling only the `AccessRequest`s whose resolved grant names its provider. The built-in `kubernetes` provider manages time-limited Kubernetes `RoleBinding` and `ClusterRoleBinding` grants.

## How it works

1. A cluster administrator installs `AccessProvider` and `IdentitySource` registration objects and configures a cluster-scoped `AccessCatalog` named `default`. Each grant specifies a `provider`, duration limits, an optional `target` mode (`Required` or `None`, defaulting to the provider's single supported mode when it has only one), and an opaque `config` object owned by the provider (including any target filtering rules). `jita-controller` watches those registration objects and copies accepted bindings into `AccessCatalog.status.providers` and `AccessCatalog.status.sources` (a second `ValidatingAdmissionPolicy`, `jita-accesscatalog-status`, ensures only `jita-controller` may write `AccessCatalog` status). Each `AccessProvider` validates the `config` of the catalog grants that name it and reports an `Accepted` condition per grant in its own `status.grants[]` stamped with the `AccessCatalog` generation it validated (`observedGeneration`).
2. A subject creates an `AccessRequest` in the `jita` namespace (`jita request` or `jita run`), naming itself in `spec.requester`, recording its `ServiceAccount` UID in `spec.requesterUID`, and recording the matched subject entry and claims in `spec.subject`.
3. The provider-agnostic `jita-accessrequest` `ValidatingAdmissionPolicy` validates the request against the `default` `AccessCatalog` and its `status`: `spec.requester` must be the creating `ServiceAccount`, `spec.requesterUID` must match `request.userInfo.uid`, `spec.subject` must satisfy a catalog subject entry covering `spec.grant` verified against `request.userInfo`, the grant's provider must be registered and support the grant's target mode, and the target and duration must fit the catalog.
4. An approver reviews the pending request and appends an approval to `status.approvals` (`jita approve` or `jita-web`), recording the writer's authenticated username in `recordedBy` (verified against `request.userInfo.username`), or denies it by writing `status.decision` and `status.phase: Denied` (`jita deny` or `jita-web`). Approvers and identity sources never set `status.phase: Approved` directly and can never edit or remove another approver's entry.
5. When a pending request's `status.approvals` satisfies the requirement (currently one valid approval), `jita-controller` moves it to `Approved`, re-validates every recorded approval (including live `IdentitySource` bindings), the subject entry, the live requester `ServiceAccount` UID, the uncached `default` `AccessCatalog`, the `AccessProvider`'s `Accepted` condition for the catalog's current generation, and its provider rules, then writes immutable `status.provider`, `status.grantRef`, `status.grantedAt`, and `status.expiresAt` (`grantedAt` plus the validated duration) with optimistic concurrency and calls `Provider.Grant` only if the catalog grant still names that same provider. From then on, release, revocation, and expiry go to the provider recorded in `status.provider`, even if the catalog later names another one. The grant is bound to `spec.requester` only.
6. Access ends when the requester sets `spec.released: true` (`jita release`), when an approver revokes it (`jita revoke`), when the requester `ServiceAccount` is deleted or replaced, when the requester's subject entry, an approver's entry, or an external approval's `IdentitySource` registration is removed or changed, when the catalog or provider rules no longer allow the grant, or when `status.expiresAt` is reached. Expiration is enforced solely by the provider controller at `status.expiresAt` across all providers.

## AccessCatalog

`spec.subjects` lists who may create requests (at least one; see [Subjects](#subjects)). `spec.approvers` lists who may approve, deny, and revoke them (at least one; see [Approvers](#approvers)). Each entry in `spec.grants` defines one requestable grant:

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

A grant's `target` mode is optional:

- When `target` is omitted and the grant's `AccessProvider` supports only one target mode, the grant uses that mode automatically.
- When the `AccessProvider` supports more than one mode (such as `kubernetes`, which supports both `Required` and `None`), the grant must set `target` explicitly; omitting it causes the provider to mark the grant `Accepted=False` (`TargetModeRequired`) and the admission policy to refuse requests for it.
- `Required`: each request must name a `spec.target`. For the `kubernetes` provider, the target is the namespace to bind in (`RoleBinding`). Other providers define their own targets, such as a repository or cloud account, and set `spec.target.displayName` on their `AccessProvider` so the CLI and web UI use that label instead of "Target".
- `None`: requests must not name a `spec.target`. For the `kubernetes` provider, the grant binds cluster-wide (`ClusterRoleBinding`). Because the binding type comes from the grant's effective `target` mode rather than whether a request happens to name a target, omitting a target can never widen a `Required` grant.

Target filtering belongs solely to each provider's `config` in the catalog. For the `kubernetes` provider, `config` requires `clusterRole` and accepts an optional `namespaceSelector` (a standard Kubernetes label selector, strictly decoded with unknown fields rejected). `namespaceSelector` applies only to `Required` grants and is rejected on `None` grants; it is the only namespace filter—the provider enforces no built-in namespace floor. You can match namespaces by label or by name using the immutable `kubernetes.io/metadata.name` label (with `In` for an allowlist, or `NotIn` together with a protection label like `jita.axolotl.cloud/protected` `DoesNotExist` to exclude protected and system namespaces). Prefer allowlists (`In` or positive label matches) over exclusions: an exclusion selector lets a grant reach every other namespace, including ones created later.

> **Security note:** the catalog must keep jita's own namespaces (where the controller's `ServiceAccount` and `AccessRequest`s live, by default `jita-system` and `jita`) and system namespaces such as `kube-system` out of reach of `kubernetes` grants. A grant into jita's own namespaces can undermine jita itself (for example by reading the controller or `jita-web` `ServiceAccount` tokens or modifying `AccessRequest`s), and nothing in the provider enforces a namespace floor anymore. If you use exclusions, also exclude every namespace that holds subjects (like `agents` above) or credentials (for example `flux-system`, `cilium-secrets`, or the sealed-secrets controller's namespace). A missing namespace fails `namespaceSelector` validation.

Because the admission policy can't read other namespaces' labels, it checks only that `spec.target` presence matches the grant's `target` mode. A request for a non-matching namespace passes admission and is denied by the controller before anyone approves it. The controller watches `Namespace` objects and denies pending requests or revokes active grants right away if a namespace's labels stop matching.

A `Required` grant creates a `RoleBinding` in the target namespace; a `None` grant creates a `ClusterRoleBinding`. Either binding has a single subject: the request's `spec.requester`. Each binding is labeled with the request's namespace, name, and UID (`jita.axolotl.cloud/request-namespace`, `jita.axolotl.cloud/request`, and `jita.axolotl.cloud/request-uid`), and the provider only ever revokes, or reports as active, a binding whose labels match the request exactly. It deletes with a UID precondition, so it never touches a binding it didn't create for that request, including one belonging to another jita install.

The catalog only describes what may be requested. Listing a subject doesn't give it any access: each grant still needs an approved `AccessRequest` from that subject, and is bound to that subject alone.

### Subjects

`spec.subjects` uses the same named-entry shape as `spec.approvers` (keyed as a map by `name`, up to `64` entries, `8` conditions per entry, `64` `values` and `32` `notValues` per condition). For now, `source` must be `kubernetes`. Each entry specifies one or more `when` conditions over `username`, `uid`, `groups`, and `extra.<key>` (`values`, `notValues`, or both; no `maxAge`) and a required, non-empty `grants` list of grant names from `spec.grants` (or `["*"]`, where `"*"` means all grants and must be the only item; nothing means "all" implicitly).

- `spec.requester` remains a `ServiceAccountReference` (`namespace` and `name`), because providers bind grants to a single Kubernetes `ServiceAccount` identity. Generalizing `spec.requester` to arbitrary Kubernetes usernames is deferred to keep provider binding simple and unambiguous.
- Creating a request sets `spec.subject` (`entry` and `claims`) to the matched subject entry and the claims from `SelfSubjectReview` that satisfied it. The admission policy checks `spec.subject` against `request.userInfo` and requires the creating identity to be the `ServiceAccount` in `spec.requester`. `spec.subject` is immutable.
- Narrowing or removing a subject entry (removing a value, adding a condition or `notValues`, narrowing `grants`, or deleting the entry) revokes active grants created under that entry (`SubjectRemoved`) and denies ungranted approvals (`CatalogValidationFailed`), just like approvers.
- Any identity that matches a subject entry covering the request's grant (or matches `spec.requester`) cannot approve, deny, or revoke that request.

### Registration (`AccessProvider` and `IdentitySource`)

Grant providers and identity sources are registered with two cluster-scoped CRDs shipped in their own manifests:

- **`AccessProvider`** registers a grant provider's `spec.serviceAccount` (`namespace` and `name`) and `spec.target` (`modes`: `Required`, `None`, or both; optional `displayName`, for example `Namespace`). The provider controller validates the `config` of every grant in the `default` `AccessCatalog` that names it and writes `observedCatalogUID`, `observedCatalogGeneration`, and per-grant `observedCatalogUID` + `Accepted` conditions to its own `AccessProvider.status`. Readers check both the catalog UID and generation (summary and per-grant) so recreating the catalog with the same generation never qualifies stale status. Grants that aren't `Accepted` are shown as unavailable in `jita grants`, `jita approve`, and `jita-web`, and the controller denies requests for them early (`GrantNotAccepted`).
- **`IdentitySource`** registers the `ServiceAccount` (`namespace` and `name`) trusted to speak for a group of external identities recorded as `<source>:<identity>`. `jita-web` ships one per configured source (the sample is `sso`). The built-in `kubernetes` identity source has no object.

`jita-controller` watches `AccessProvider` and `IdentitySource` objects and copies the bindings it accepts into `AccessCatalog.status.providers` and `AccessCatalog.status.sources` independently (capped at `64` entries each). If either side exceeds `64` entries, `jita-controller` writes that map empty (fail closed), sets `ProvidersSynced=False` (`ProvidersCapExceeded`) or `SourcesSynced=False` (`SourcesCapExceeded`) on the `AccessCatalog`, and emits a `Warning` event, while continuing to sync the other side so revocations always propagate. The `jita-accessrequest` `ValidatingAdmissionPolicy` reads those status maps rather than hardcoded policy variables and fails closed if a provider or source isn't mirrored or doesn't support a grant's target mode. In addition, provider controllers directly verify each external approval's live, non-terminating `IdentitySource` and its `ServiceAccount` binding (uncached) when activating a grant and on each active reconcile.

**Cluster-admin-only registration:** only cluster administrators should be allowed to create, update, or delete `AccessProvider` and `IdentitySource` objects. Registering an `AccessProvider` grants its `ServiceAccount` authority to write controller-owned `AccessRequest` status fields; registering an `IdentitySource` grants its `ServiceAccount` authority to record approvals, denials, and revocations for identities from that source. Each provider's `ServiceAccount` should only be granted `update`/`patch` on its own `AccessProvider`'s `status` subresource via `resourceNames`.

### Approvers

Each entry in `spec.approvers` has a unique `name` (up to 40 lowercase alphanumeric/hyphen characters, keyed as a map), a `source`, one or more claim conditions in `when` (all conditions must hold, each `claim` appearing at most once), a required non-empty `grants` list (grant names from `spec.grants`, or `["*"]` for all grants), and a required non-empty `subjects` list (subject entry names from `spec.subjects`, or `["*"]` for all subjects). In both lists, `"*"` must be the only item; nothing means "all" implicitly. Each condition in `when` names a top-level `claim` and checks either value membership (`values`, `notValues`, or both) or recency (`maxAge`, a positive duration up to `24h`, mutually exclusive with `values` and `notValues`). Value matching is exact and case-sensitive. Lists are bounded (`256` approver entries, `8` conditions per entry, `256` `values` and `32` `notValues` per condition, `256`-character values, `32` grants and `64` subjects per entry) so admission CEL stays well within Kubernetes cost limits. If an entry's `grants` lists a grant name not present in `spec.grants`, or its `subjects` lists a subject name not present in `spec.subjects`, the controller emits a `Warning` event (`InvalidApproverGrants` or `InvalidApproverSubjects`) on the `AccessCatalog` and both the policy and controller treat that entry as matching nothing.

- `source: kubernetes` is built in for direct Kubernetes users approving with the CLI. Valid claims come from `request.userInfo`: `username`, `uid`, `groups`, and `extra.<key>`. A `ServiceAccount` matches a `source: kubernetes` entry only when that entry includes a condition on `claim: username` with `values` naming its exact username; groups such as `system:serviceaccounts`, extra claims, or `notValues` alone never make workloads approvers. Because Kubernetes user info has no time claims, `source: kubernetes` entries can't use `maxAge`.
- Any other `source` (such as `sso`, `entra`, `google`, or an out-of-tree approval bot like `slack`) is an external identity source registered with an `IdentitySource` object. For `jita-web` OIDC sources, claims are top-level string or string-list claims from the verified ID token (such as `sub`, `email`, `groups`, or `amr`), plus `auth_time` normalized from OIDC `NumericDate` to an RFC 3339 UTC timestamp. Authentication details (such as OIDC issuers and client credentials) live in the identity source's own config, never in the `AccessCatalog`.
- **One source name per identity provider:** a source name stands for one identity provider. Because recorded approvals (`status.approvals[].by`), active grants, and audit trails reference the source name rather than the issuer URL, don't repoint an existing source name at a different identity provider. To migrate providers, register a new `IdentitySource` (for example `okta`), add catalog entries for the new source, and remove the old source's catalog entries so any active grants from the old source are revoked cleanly.

For grants without a target (such as `cluster-admin`) and admin grants (such as `namespace-admin`), the recommended default is a separate approver entry that requires MFA and a fresh sign-in—for example, `claim: amr` with `values: [mfa]` and `claim: auth_time` with `maxAge: 5m`. When a condition sets `maxAge`, the recorded `matched` value is an RFC 3339 UTC timestamp string (for example `2026-04-17T12:00:00Z`), and both the admission policy and the controller verify that it's no more than `1m` ahead of `approval.at` (clock skew) and no older than `maxAge` at `approval.at`.

How an approval or decision is recorded (`<source>:<identity>` across all sources):

- Approvals are appended to `status.approvals` (up to `8` entries, keyed by `by`, at most one per identity). Each entry holds `by` (`<source>:<identity>`), `at` (timestamp), `entry` (matched catalog entry name), `claims` (strictly the evidence that entry relied on: per claim `{matched: "<value>", absent: [...]}`—bounded by the catalog, never the person's full group list, with RFC 3339 UTC strings for `maxAge` claims), and optional informational `displayName`.
- CLI approvals append `by: kubernetes:<username>` with claims from the user's `SelfSubjectReview` (bind both the shipped `jita-approver` `Role` and `ClusterRole` so the CLI can read the `default` `AccessCatalog` and `AccessProvider`s; if it can't read the catalog, it falls back to `username` alone and explains why if admission rejects it). The admission policy verifies every recorded `matched` and `absent` value directly against `request.userInfo`, so a user cannot claim a value they don't hold or claim a value they hold is absent. CLI approvals can't set `displayName`.
- External identity sources append `by: <source>:<identity>` (for OIDC sources, `<source>:<sub>`), `entry`, `claims`, and optionally `displayName`. Only the `ServiceAccount` registered in the `<source>` `IdentitySource` (and copied into `AccessCatalog.status.sources`) may record `<source>:<identity>`, and `kubernetes` cannot be registered as an `IdentitySource`. Direct Kubernetes users may only record `kubernetes:<username>`.
- `displayName` is optional and informational only: it is never used for matching or re-checks. UIs and notifications always show `by` and fall back to it when `displayName` is omitted; `displayName` only appears next to `by`. The approval confirmation screen also shows which claims matched.
- Denials and revocations set `status.phase` (`Denied` or `Revoked`) and `status.decision` (`by`, `at`, `entry`, and optional `reason`).
- Neither CLI approvers nor identity sources set `status.phase: Approved`. `jita-controller` moves a `Pending` request to `Approved` once `status.approvals` satisfies the requirement (currently one valid approval).

The admission policy and the controller check every recorded approval against its named entry (`approval.entry`, and `decision.entry` for denials and revocations): the entry must exist, have the approval's source, list only known grants and subjects, cover both the request's grant and `spec.subject.entry`, and be satisfied by the recorded claims (for each condition, `matched` is in `values` when set, all `notValues` are in `absent` when set, and for `maxAge`, `matched` is an RFC 3339 UTC timestamp within `maxAge` of `approval.at`). Before moving a request to `Approved` or granting it, the controller re-checks every recorded approval against the current catalog and denies the request with the reason `ApproverNotListed` if any approval no longer qualifies. Removing or renaming the entry, removing a claim value, adding a condition, adding a `notValue`, adding or lowering a `maxAge`, or narrowing `grants` or `subjects` also ends the affected active grants, with the reason `ApproverRemoved` (adding a `notValue` or `maxAge` is conservative: existing approvals that didn't record that evidence are denied or revoked).

#### Migrating from earlier pre-deployment catalogs

If upgrading from an earlier pre-deployment version:

- Replace `spec.subjects[]` `{namespace, name}` entries with named `source: kubernetes` entries including an explicit `grants` list (for example `{name: jita-requester, source: kubernetes, grants: ["*"], when: [{claim: username, values: [system:serviceaccount:jita:jita-requester]}]}`).
- Add explicit `grants` and `subjects` lists to every entry in `spec.approvers[]` (using `["*"]` where an entry covers all grants or all subjects).
- Replace hardcoded `controllerUsernames` and `approverSources` policy variables with `AccessProvider` and `IdentitySource` objects (shipped in `config/controller/accessprovider.yaml` and `config/web/identitysource.yaml`), and apply the `jita-accesscatalog-status` `ValidatingAdmissionPolicy`.
- Update OIDC client redirect URIs to `https://<host>/callback/<source>`.

### Removing a subject

When a subject is removed from `spec.subjects`:

- The admission policy rejects its new requests and rejects approving its pending ones.
- The controllers watch the `default` `AccessCatalog` and re-reconcile every `AccessRequest` when it changes. Each `Granted` request whose requester is no longer a subject is revoked through its provider and moves to `Revoked` with the condition reason `SubjectRemoved`.
- An `Approved` request that hasn't been granted yet moves to `Denied` with the reason `CatalogValidationFailed`.
- The removed `ServiceAccount` can still release its own requests, and still can't write status.

Remove the subject from the requester `RoleBinding` too, so it can no longer create or patch `AccessRequest`s at all.

### Changing the catalog under active grants

The controllers re-check every `Granted` request against the current catalog whenever the catalog changes, as well as at approval (and when a target `Namespace`'s labels change, for the `kubernetes` provider). A grant is revoked right away, moving to `Revoked` with the condition reason `CatalogChanged`, when any of these is no longer true:

- The grant is still in the catalog, with the same `provider`.
- The request's target still matches the grant's `target` mode and the provider's own checks (such as `config.namespaceSelector`).
- The request's duration is still within the grant's `maxDuration`.
- The provider's grant still matches the catalog. For the `kubernetes` provider, the binding still names the grant's `config.clusterRole`.

A grant whose `expiresAt` is more than the grant's current `maxDuration` after `grantedAt` is revoked with the reason `MaxDurationExceeded`. Changes that only widen a grant, such as raising `maxDuration` or allowing more targets, leave active grants alone.

### Deleting the catalog

The controllers enforce release, revocation, and expiry before they read the catalog, so a missing or unreadable catalog never keeps a grant alive. If the `default` `AccessCatalog` is deleted, they fail closed: every `Granted` request is revoked and moves to `Revoked`, and every `Approved` one moves to `Denied`, both with the condition reason `CatalogMissing`. While the catalog is missing, the admission policy rejects every `AccessRequest` write, including the controllers' status updates, so the phase changes land once the catalog is back; the controllers delete the grants right away regardless.

## AccessRequest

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

Every `spec` field except `released` is immutable. `spec.requester` must match the creating identity (`system:serviceaccount:<namespace>:<name>`) exactly, and `spec.subject` must name a matching subject entry in the catalog with claims verified against `request.userInfo`. The CLI fills both in from its own identity using a `SelfSubjectReview`.

## CLI

Build with Go (`go build ./cmd/jita`) or Nix (`nix build .#jita`). `jita` uses the standard `KUBECONFIG` or in-cluster configuration.

Requester commands:

```sh
jita grants
jita request <grant> [target] <duration> "<reason>"
jita run <grant> [target] <duration> "<reason>" -- <command...>
jita release <request-name>
jita ls
```

`jita grants` lists the catalog's grants together with their provider, target label, duration limits, and availability (`Available` or `Unavailable` with the `AccessProvider`'s reason when not `Accepted`).

Approver commands (require an entry in the catalog's `spec.approvers`, permission to update `accessrequests/status`, and `get` on the `default` `AccessCatalog` and `AccessProvider`s, for example through the shipped `jita-approver` `Role` and `ClusterRole`):

```sh
jita approve <request-name> [--yes]
jita deny <request-name> [--reason "<reason>"]
jita revoke <request-name> [--reason "<reason>"]
```

`jita approve` shows the request's requester, grant, target (using the `AccessProvider`'s `target.displayName` when set), duration, reason, and age, and asks for confirmation before appending an approval to `status.approvals`; `--yes` skips the question for scripts. It refuses to approve a grant that isn't `Accepted` by its `AccessProvider`. The request name is chosen by the requester, so check the grant, not the name. The CLI escapes any non-printable characters in values it prints, and `spec.target` only accepts printable ASCII characters other than space.

`jita request` and `jita run` must run as a `ServiceAccount` matching an entry in the catalog's `spec.subjects`; they set `spec.requester` and `spec.subject` from that identity. `jita run` requests a grant, waits for approval, runs the command, always releases the grant afterward, and exits with the command's exit code (128 plus the signal number if a signal killed it). On SIGINT, SIGTERM, SIGHUP, or SIGQUIT it sends the command SIGTERM, kills it if it hasn't exited after 10 seconds, and then releases the grant.

## Container image

`docker-bake.hcl` defines the image, which holds `jita-controller` and `jita-web`, and the release workflow builds from the same file. Check that it builds for `linux/amd64` and `linux/arm64` with [Docker Buildx Bake](https://docs.docker.com/build/bake/) (with no output set, the result stays in the build cache):

```sh
docker buildx bake
```

To load a single-platform image into the local Docker image store:

```sh
docker buildx bake --set default.platform=linux/amd64 --set default.tags=jita:dev --load
```

## Web interface

`jita-web` is an optional web interface where approvers sign in with any OpenID Connect provider (for example Microsoft Entra ID, Google, or Dex) and approve, deny, or revoke requests from a phone or a desktop. It has four pages:

- **Pending:** requests waiting for a decision, oldest first, with Approve and Deny behind a confirmation.
- **Active:** grants in effect, with the time left and Revoke.
- **History:** every request, searchable and filterable by phase and grant.
- **Request:** one request in full.

Pages update live over server-sent events and only show requests covered by the signed-in approver's matched catalog entries (both `grants` and `subjects`), allowing actions only on those covered requests. Grants without a target stand out on every page and require an explicit acknowledgment before approving. Grants that aren't `Accepted` by their `AccessProvider` are marked unavailable. When an approver's current session doesn't satisfy an entry covering a request (for example, a stale `auth_time` against a `maxAge` condition or a missing `amr` value), jita-web explains what's missing and offers a fresh sign-in on that source (sending `max_age=0`, `prompt=login`, and any configured `acrValues`) or prompts to switch to another configured source that covers the request. The interface follows the system's light or dark theme and works without JavaScript, falling back to a confirmation page.

`jita-web` can also post to a Discord webhook or a generic JSON webhook when a request arrives and when it's approved, denied, or revoked.

### Deploying

`config/web/` is a separate Kustomize directory, so the base in `config/` deploys without it. It holds the `jita-web` `ServiceAccount`, RBAC, sample `sso` `IdentitySource`, `Deployment`, `Service`, and an example `config.yaml`. jita-web ships in the same image as the controller (`/jita-web`).

1. Register an OIDC client (see below) for each sign-in source with the redirect URI `https://<your host>/callback/<source>` (for example `https://<your host>/callback/sso`).
2. Create the `jita-web` `Secret` in `jita-system` with the session keys, the client secret, and any webhook URLs:

   ```sh
   kubectl -n jita-system create secret generic jita-web \
     --from-literal=session-keys="$(openssl rand -base64 48)" \
     --from-file=oidc-client-secret=./client-secret \
     --from-file=discord-webhook-url=./discord-webhook-url
   ```

3. Fill in `config/web/config.yaml` in your overlay: `baseURL` and one or more `sources[]` entries (`name`, optional `displayName`, `oidc.issuer`, `oidc.clientID` or `oidc.clientIDFile`, and optional `oidc.acrValues` or `oidc.displayNameClaim`).
4. Ship an `IdentitySource` object for each configured source name (pointing `spec.serviceAccount` at `jita-web`'s `ServiceAccount`, as in `config/web/identitysource.yaml`), and add approvers for those source names to the `default` `AccessCatalog`. Multiple sources in `jita-web` share the same `ServiceAccount` by each having their own `IdentitySource` pointing to it.
5. Expose the `jita-web` `Service` with your own ingress or gateway, with TLS, at the host in `baseURL`. Metrics are on the separate `jita-web-metrics` `Service`; don't expose it. Consider a `NetworkPolicy` that admits traffic only from your ingress controller and Prometheus, and pin the image to a version or digest in your overlay. Serve jita-web at the root of its own host: its cookies use the `__Host-` prefix.

### Configuration

| Field | Default | Meaning |
| --- | --- | --- |
| `baseURL` | required | External URL, used for redirects, the `Origin` check, and links in notifications. |
| `namespace` | `jita` | Namespace of the `AccessRequest`s. |
| `sources[]` | required (at least one) | Sign-in identity sources served by jita-web. Each entry has a unique `name` (not `kubernetes`), an optional `displayName` (defaults to `name`, shown on the sign-in button), and `oidc`. Ship a matching `IdentitySource` object for each entry. |
| `sources[].oidc.issuer` | required | The OIDC provider. |
| `sources[].oidc.clientID` or `.clientIDFile` | required | The OAuth client ID, inline or from a file such as a mounted `Secret` key. |
| `sources[].oidc.clientSecretFile` | none | File with the client secret. Omit it for a public client, which relies on PKCE. |
| `sources[].oidc.scopes` | `openid`, `profile`, `email` | Scopes to request; `openid` is always added. |
| `sources[].oidc.acrValues` | none | Optional Authentication Context Class Reference values sent as the space-separated `acr_values` parameter during sign-in. |
| `sources[].oidc.displayNameClaim` | `name` | Optional ID token claim to show as the approver's informational `displayName` on the approval record, falling back to `preferred_username`, then `email`. Catalog `when` conditions always match ID token claims by their real names. |
| `sources[].oidc.requireVerifiedEmail` | `true` | Require `email_verified: true` before exposing the standard `email` claim for matching, and lowercase ASCII letters before matching since catalog matching is exact. Disable it only when the provider guarantees users can't choose their own `email` claim. An unverified `email` claim is treated as unknown, never as absent. |
| `session.keyFile` | required | Session keys, one per line, each at least 32 bytes. The first seals new cookies; all of them open existing ones, so you can rotate keys by adding a new first line. |
| `session.maxAge` | `1h` | Session length. Claims are read at sign-in, so changes at the identity provider apply within this time. |
| `clientIPHeader`, `trustedProxies` | none | The header your reverse proxy sets with the client address (such as `X-Forwarded-For`) and the CIDRs of the proxies allowed to set it. jita-web limits failed sign-ins per client address (IPv6 per /64); without these, behind a proxy, every client shares the proxy's address. |
| `notifications[]` | none | `type: discord` or `type: webhook`, `urlFile`, and for webhooks an optional `secretFile`. Webhooks carry `X-Jita-Event`, `X-Jita-Delivery` (a random ID), and `X-Jita-Timestamp` (Unix seconds); with a secret, `X-Jita-Signature-256` is `sha256=` and the hex HMAC-SHA256 of `<timestamp>.<body>`. Receivers should check the signature, reject timestamps more than a few minutes old, and ignore repeated delivery IDs. |

Flags: `--config`, `--listen-address` (`:8080`, the interface plus `/healthz` and `/readyz`), `--metrics-address` (`:9090`, Prometheus metrics), and `--log-level`. Logs are JSON. Every sign-in and decision is logged with the approver's source, identity, display name, and email, so treat the logs as personal data.

### Setting up an OIDC client

Any provider that supports the authorization code flow with PKCE works. jita-web needs the `sub` claim, `auth_time` for approver entries that check `auth_time` with `maxAge`, and whichever claims (`email`, `email_verified`, `groups`, `amr`, and so on) your catalog's `when` conditions match on. Each source uses its own callback path `https://<your host>/callback/<source>` and needs a matching `IdentitySource` object in the cluster.

**Microsoft Entra ID:**

1. In **App registrations**, create a registration with the **Web** redirect URI `https://<your host>/callback/<source>` (for example `https://<your host>/callback/sso`).
2. Under **Certificates & secrets**, create a client secret and store it in the `jita-web` `Secret` as `oidc-client-secret`.
3. Under **Token configuration**, add the optional claim `auth_time` to the ID token, and add a groups claim (security groups, or better, groups assigned to the application, emitted as group IDs).
4. Add a `sources[]` entry with `oidc.issuer` set to `https://login.microsoftonline.com/<tenant-id>/v2.0` and `oidc.clientID` set to the application (client) ID.
5. List approvers under `source: <source>` using `when` conditions on `claim: groups` (by group ID) or `claim: sub` (by subject). Entra ID doesn't send `email_verified`, so email matching doesn't work with it; leave `requireVerifiedEmail` on.

A user who signs in but isn't listed sees their exact `<source>:<subject>` identity and the catalog entry to add. Claims are read at sign-in (keeping only the claim values referenced by that source's catalog entries), so an approver added through a new claim value signs out and in again.

**Google:** create an OAuth client of type **Web application** with the redirect URI `https://<your host>/callback/<source>`, use the issuer `https://accounts.google.com`, and match approvers on `claim: sub` or `claim: email` (lowercase). **Dex:** add a static client with the redirect URI and use Dex's issuer URL; Dex can pass through upstream groups with the `groups` scope.

### Security model

- **Least privilege:** jita-web's `ServiceAccount` can read `AccessRequest`s, the `AccessCatalog`, and `AccessProvider`s, and update `accessrequests/status`, nothing else: no RBAC objects, no `bind`, and no `Secret`s beyond the one mounted into its pod. All grant power stays with the controller.
- **Admission control:** the policy lets each registered `IdentitySource` `ServiceAccount` only append an approval to `status.approvals` on a `Pending` request, deny a `Pending` request (`status.decision`), or revoke an `Approved` or `Granted` request (`status.decision`), never write spec or controller-owned fields, never edit or remove existing approvals, and only record approvals as `<source>:<identity>` for an approver in the catalog whose `source` is registered to it and whose `grants` and `subjects` lists cover the request. The controller re-checks every recorded approval against the catalog before moving a request to `Approved` or granting it.
- **Trust in identity sources:** the policy and the controller can't verify that a person signed in, or that they signed in recently: they trust each registered `IdentitySource` `ServiceAccount` (such as `jita-web`) to attest both. Anything that holds that `ServiceAccount`'s token can approve any request allowed for its registered sources in the catalog, in the name of any listed approver and without a fresh sign-in, including grants without a target. So treat the ability to run pods as `jita-web` in `jita-system`, or to read its token, as equivalent to the most powerful grant its sources can approve (often `cluster-admin`), and restrict who can create pods or read tokens there. Having `jita-web` pass the identity provider's signed ID token to the controller for verification is possible future work.
- **Sign-in:** the OIDC authorization code flow with PKCE, `state`, `nonce`, per-source callback paths (`/callback/<source>` matched against the sealed login cookie), RFC 9207 `iss` response validation (rejecting duplicate `iss` parameters and requiring `iss` when discovery advertises `authorization_response_iss_parameter_supported`), and full ID token verification. The sealed login-state cookie also records a fingerprint of the source's security-relevant configuration (issuer, client ID, `displayNameClaim`, `requireVerifiedEmail`, `acrValues`, and `scopes`), and the callback rejects a mismatch before exchanging the authorization code so an in-flight login never sends its code and PKCE verifier to a repointed provider. When a session doesn't satisfy an approver entry covering a request (such as a stale `auth_time` or missing `amr` value), jita-web offers a fresh sign-in on that source with `max_age=0` and `prompt=login` (plus any configured `acrValues`).
- **Sessions:** AES-256-GCM sealed `__Host-` cookies (`HttpOnly`, `Secure`, `SameSite=Lax`), 1 hour by default, carrying an explicit cookie format version so cookies written by older builds are rejected after an upgrade. Sign-in and approval decisions read the `AccessCatalog` directly from the API server (uncached). The cookie stores the source name, its configured issuer, the same source config fingerprint, the subject, and for each claim referenced by that source's catalog entries, the present values and the exact set of values checked at sign-in (sign-in fails closed if the catalog can't be read). For `maxAge` claims, every valid RFC 3339 UTC timestamp from the claim is stored separately from value completeness so multi-valued time claims evaluate every timestamp without counting as complete value or absence evidence. Any distributed claim listed in `_claim_names` (such as Entra's `groups` overage), the `hasgroups: true` overage signal, an unverified `email` claim, or a claim omitted from the ID token is recorded as unknown and never satisfies `notValues`. Removing a source or changing its security-relevant configuration invalidates existing sessions for it. Signing out revokes the session in the replica's memory, which doesn't survive a restart; to end every session at once, replace the session keys (drop the old key from the `Secret`) and restart jita-web. Removing someone from the catalog's approvers takes effect on their next request; adding a new `notValues` entry or claim condition requires existing sessions to sign in again before they can attest absence for it.
- **Requests from the browser:** every change is a `POST` with a per-session CSRF token and a same-origin `Origin` (or `Referer`) check. Responses carry a strict Content Security Policy (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`, `form-action 'self'`), HSTS, `X-Content-Type-Options`, and `Referrer-Policy`. All assets are embedded in the binary; there are no CDNs or third-party scripts. Sign-ins and decisions are rate-limited.
- **Untrusted text:** the request reason and every other requester-controlled field is escaped, shown as quoted text with a capped length, and stripped of control and bidirectional formatting characters. Notifications put it in Discord code blocks with mentions disabled. Live updates carry no request data.

## Deployment

jita separates the control plane from request objects across two namespaces:

- `jita-system`: control-plane `Deployment`s, controller `ServiceAccount`s, leader-election `Lease`s, and any provider credentials or secrets.
- `jita`: `AccessRequest` objects and the requester `Role`/`RoleBinding`.

`config/` is a Kustomize base containing:

- `namespaces/`: the `jita` and `jita-system` `Namespace`s
- `crd/`: `AccessRequest`, `AccessCatalog`, `AccessProvider`, and `IdentitySource` CRDs (`jita.axolotl.cloud/v1alpha1`)
- `accesscatalog/`: a default `AccessCatalog` with built-in `kubernetes` grants
- `policy/`: the provider-agnostic `jita-accessrequest` and `jita-accesscatalog-status` `ValidatingAdmissionPolicy` objects and bindings
- `rbac/`: controller (`jita-system` + `jita` + cluster `bind`, `accesscatalogs/status`, and `accessproviders/status` for `kubernetes`), requester (`jita` + `ClusterRole` for reading `default` `AccessCatalog` and `AccessProvider`s), and approver (`jita-approver` `Role` in `jita` and `ClusterRole` for `get` on the `default` `AccessCatalog` and `AccessProvider`s, for you to bind) RBAC, plus the `jita-secrets-reader`, `jita-pod-operator`, and `jita-pod-exec` `ClusterRole`s the sample catalog grants
- `controller/`: hardened `jita-controller` Deployment in `jita-system` (`--provider=kubernetes`, `--namespace=jita`, `--leader-elect=true`, `--leader-election-namespace=jita-system`) and the `kubernetes` `AccessProvider` registration

In your cluster overlay, configure each requester `ServiceAccount` in two places:

- `spec.subjects` in `config/accesscatalog/accesscatalog.yaml` (read by the provider controllers and the `ValidatingAdmissionPolicy`), and
- the subjects of the requester `RoleBinding` and `ClusterRoleBinding` in `config/rbac/requester_rbac.yaml`.

The base manifests default to a single subject, `ServiceAccount` `jita-requester` in namespace `jita`, and a single controller replica (`replicas: 1`). Leader election is enabled by default using a per-provider `Lease` (`jita-controller-<providers>`) in namespace `jita-system` with release-on-cancel, so rolling updates and multi-replica HA deployments (`replicas > 1`) work safely without separate provider Deployments colliding on the same `Lease`. Customize the `default` `AccessCatalog` and the controller's `bind` `resourceNames` list to match the exact `ClusterRole`s you want grantable in your cluster.

## Writing an out-of-tree provider

External providers run as separate Deployments in `jita-system` alongside `jita-controller` and reuse `pkg/provider` and `pkg/controller`:

1. Implement `provider.Provider` (`Name`, `Validate`, `NewGrantRef`, `Grant`, `Revoke`, `IsActive`). `Validate` wraps `provider.ErrRejected` to deny or revoke a request; any other error is treated as transient and retried with backoff. `Grant` receives a `provider.GrantContext` whose `Requester` is the only identity the grant may be bound to. `Revoke` and `IsActive` must act only on grants your provider created for that request (match the request's UID, not just `grantRef`), and `IsActive` returns an error wrapping `provider.ErrGrantChanged` when the grant no longer matches the catalog. Optionally implement `provider.GrantConfigValidator`, `provider.WatchRegistrar`, `provider.OrphanCleaner`, or `provider.CacheConfigurer` if your provider validates grant config ahead of time or watches Kubernetes resources.
2. Wire your provider into `controller.AccessRequestReconciler` and `controller.GrantStatusReconciler` with `controller.CacheOptions(namespace, myProvider)`, `LeaderElectionNamespace: "jita-system"`, and a distinct `LeaderElectionID` (for example, `jita-controller-<provider>`) in your own `main.go`.
3. Ship an `AccessProvider` object named `<your-provider-name>` pointing `spec.serviceAccount` at your provider's `ServiceAccount` (in `jita-system`) and listing its supported `spec.target.modes` and optional `spec.target.displayName`. `jita-controller` automatically copies registered `AccessProvider`s into `AccessCatalog.status.providers`; no admission policy edits are needed.
4. Grant your provider's `ServiceAccount` `get/list/watch` on `accessrequests` and `update` on `accessrequests/status` in `jita`, `get/list/watch` on core `serviceaccounts`, `accesscatalogs`, `accessproviders`, and `identitysources`, `update/patch` on `accessproviders/status` restricted with `resourceNames: [<your-provider-name>]`, namespaced `coordination.k8s.io/leases` and `events` in `jita-system` for leader election, plus only the external credentials it needs.
5. Add grants with `provider: <your-provider-name>` to the `default` `AccessCatalog`. Each controller ignores `AccessRequest`s whose grant belongs to another provider: before granting, by the catalog's `provider`; after, by `status.provider`.

## Security

### What the controller can do

- Runs in `jita-system`, isolated from `AccessRequest` objects in `jita`.
- Read and watch `AccessRequest` objects in the `jita` namespace and update only their `status` subresource. It cannot create, update, patch, or delete `AccessRequest` specs, and it uses no finalizers.
- Manage leader-election `Lease` objects (`coordination.k8s.io/leases`) and leader-election `events` strictly within `jita-system` (supporting safe rolling updates and HA replicas).
- Read and watch `AccessProvider` and `IdentitySource` registrations and copy accepted bindings into `AccessCatalog.status.providers` and `AccessCatalog.status.sources` (enforced by the `jita-accesscatalog-status` `ValidatingAdmissionPolicy`).
- Validate the config of `kubernetes` grants and write per-grant `Accepted` conditions to the `kubernetes` `AccessProvider`'s `status` only (`resourceNames: [kubernetes]`).
- Read and watch the `default` `AccessCatalog`, re-reconciling every `AccessRequest` when it changes.
- Read and watch `ServiceAccount` objects so it can verify each requester's live UID against `spec.requesterUID` before provisioning and while active.
- With the `kubernetes` provider, read and watch `Namespace` objects, create, read, watch, and delete `RoleBinding` and `ClusterRoleBinding` objects, and `bind` only the exact `ClusterRole`s listed by `resourceNames` in its `ClusterRole`.
- Re-validate every approved request against uncached API server state (the request, the requester `ServiceAccount`, the `default` `AccessCatalog`, the `AccessProvider`, any external approval's live non-terminating `IdentitySource`, and provider state), including that `spec.subject` still satisfies the catalog, `spec.requesterUID` still matches the live `ServiceAccount`, the `AccessProvider`'s `Accepted` status matches the catalog's current UID and generation (both summary and per-grant), the catalog grant still names the recorded provider before calling `Provider.Grant`, and every recorded approval in `status.approvals` still qualifies under both the catalog and its live `IdentitySource` binding. Target namespace filtering for the `kubernetes` provider is enforced solely by each grant's `config.namespaceSelector` in the `AccessCatalog`.
- Bind each grant to the request's `spec.requester` only. Kubernetes RBAC subjects (`RoleBinding` and `ClusterRoleBinding`) bind by `ServiceAccount` namespace and name rather than UID, so checking the live `ServiceAccount` UID against `spec.requesterUID` (verified against `request.userInfo.uid` at creation) bounds exposure through reconciliation (ending the request with `RequesterChanged`), but cannot prevent a deleted-and-recreated `ServiceAccount` with the same name from briefly inheriting an active RBAC binding until the controller observes the change and revokes it. Avoid reusing `ServiceAccount` names where no overlap window is acceptable.
- Revoke active grants whose requester `ServiceAccount` was deleted or replaced, whose subject entry, approver entry, or external approval's `IdentitySource` registration was removed or rebound, whose approver became a subject, or that the catalog no longer allows.
- Revoke grants itself at `status.expiresAt`, so expiration is enforced consistently across all providers.

### What a time limit can't guarantee

jita removes a grant when it ends, but a grant is only as time-limited as its role allows. Anything the role lets the requester do during the grant can outlast it:

- `admin` in a namespace can create RoleBindings and ServiceAccounts there, so it can give itself, or a new identity, lasting access to that namespace.
- `pod-exec` and `secrets-reader` can read ServiceAccount tokens in the namespace (through a pod's mounted token, or the Secrets themselves) and keep using them after the grant ends. If another subject's ServiceAccount lives in that namespace, its tokens are exposed too.
- `cluster-admin` can do anything, including deleting the admission policy, editing the catalog, or creating a permanent ClusterRoleBinding.

So treat each grant as access to everything its role can reach, for longer than its duration. Prefer purpose-built ClusterRoles without `rolebindings`, `serviceaccounts/token`, `secrets`, or impersonation, restrict targets with `config.namespaceSelector` (preferring allowlists over exclusions), and keep jita's own namespaces (where the controller's `ServiceAccount` and `AccessRequest`s live, by default `jita-system` and `jita`), `kube-system`, and any namespaces holding subjects or credentials out of reach—nothing in the `kubernetes` provider enforces a namespace floor anymore, so a grant reaching jita's own namespaces can undermine jita itself.

When you restrict targets with `config.namespaceSelector`, custom namespace labels are only as trustworthy as whoever can label `Namespace` objects. Anyone allowed to update or patch `Namespace` labels can remove a protection label or add an allowed one; Kubernetes' built-in `admin` `ClusterRole` (bound in a namespace) cannot change `Namespace` labels, and the `kubernetes.io/metadata.name` label is immutable.

### Who can write status

The `AccessRequest` `status` subresource has three kinds of writers, and the `jita-accessrequest` `ValidatingAdmissionPolicy` tells them apart using `AccessCatalog.status.providers` and `AccessCatalog.status.sources`:

- **Grant provider controllers** are the `ServiceAccount` usernames copied from `AccessProvider` objects into `AccessCatalog.status.providers` (by default `kubernetes` → `system:serviceaccount:jita-system:jita-controller`). Controller authority is scoped to the request's own provider: a registered provider's `ServiceAccount` may write controller-owned fields (`status.approvedAt`, `status.provider`, `status.grantRef`, `status.grantedAt`, `status.expiresAt`, `status.conditions`) and controller-owned phases (`Pending`, `Approved`, `Granted`, `Released`, `Expired`) only for requests whose catalog grant names that provider before provisioning, and only for requests whose recorded `status.provider` is that provider afterward. Once set, `status.provider` and `status.approvedAt` are immutable. When a request has no `status.provider` and its grant is no longer in the catalog, the built-in `jita-controller` has a narrow allowance to end it (`Denied`, `Released`, or `Expired`) with its condition without granting or setting `status.provider`. Registered providers can never modify `status.approvals`.
- **Direct Kubernetes approvers** listed under `source: kubernetes` in `spec.approvers` can append their own approval (`by: kubernetes:<username>`, `recordedBy: <username>`) to `status.approvals` on a `Pending` request, deny a `Pending` request (`status.decision`), or revoke an `Approved` or `Granted` request (`status.decision`), for grants and subjects they cover, leaving controller-owned fields and other approvals unchanged. Anyone else with `update` on `accessrequests/status` can't approve, deny, or revoke.
- **External identity sources** registered with `IdentitySource` objects and copied into `AccessCatalog.status.sources` (such as `jita-web` for `sso`) can append an approval (`by: <source>:<identity>`, `recordedBy: <source ServiceAccount username>`) to `status.approvals` on a `Pending` request, deny a `Pending` request, or revoke an `Approved` or `Granted` request, only for sources registered to them (see [Approvers](#approvers)). The `IdentitySource` must remain live (non-terminating) and bound to that same `ServiceAccount` both on the live `IdentitySource` object and in `AccessCatalog.status.sources` for its approvals to count: removing, deleting, or rebinding an `IdentitySource` causes the controller to deny pending requests and revoke active grants approved through it.

`Denied`, `Released`, `Revoked`, and `Expired` are terminal: CRD validation rejects any status write that moves a request out of them, whoever writes it. Approvals can only be appended while `status.phase` is `Pending` (or before the controller has set any phase), and each approval must record `at` before the pending deadline (`metadata.creationTimestamp` plus the policy's `pendingTimeout` variable, which must equal the controller's `--pending-timeout`, `1h` by default). The pending deadline is an approval deadline: the policy has no clock and checks `approval.at`, while the controller rechecks the deadline right before moving a request from `Pending` to `Approved` and stamps controller-owned, immutable `status.approvedAt`. Provisioning retries in `Approved` trust `status.approvedAt`, so an on-time approval continues retrying if provisioning temporarily fails past the deadline (bounded by `status.expiresAt` once prepared). Without trusted on-time `status.approvedAt` (for example, if `status.provider` or `status.grantRef` was preset), the controller falls back to its current clock, revokes any prepared grant, and expires the request with the reason `ApprovalTimedOut`.

The controller doesn't rely on the policy alone: it computes `grantRef`, `grantedAt`, and `expiresAt` itself when it grants, ignoring any values it didn't write, verifies that the recorded provider still equals the catalog grant's provider before calling `Provider.Grant`, and revokes a `Granted` request whose `expiresAt` is more than the grant's `maxDuration` after `grantedAt` (reason `MaxDurationExceeded`).

### What a subject can do

- Each subject `ServiceAccount` has a namespaced `RoleBinding` in the `jita` namespace granting `create`, `get`, `list`, `watch`, and `patch` on `accessrequests` only, plus read-only access to the `default` `AccessCatalog` and `AccessProvider`s so the CLI can build `spec.subject` and list available grants.
- It has no access to `accessrequests/status`, no `delete` permission on `accessrequests`, no permissions in `jita-system`, and no permissions on RBAC resources beyond any active, approved grant of its own.
- The `jita-accessrequest` `ValidatingAdmissionPolicy` only accepts a new request whose `spec.requester` is exactly the creating `ServiceAccount`, whose `spec.requesterUID` equals `request.userInfo.uid`, and whose `spec.subject` satisfies a catalog subject entry covering `spec.grant` verified against `request.userInfo`, so a subject can't request access for another subject.
- CRD CEL validation and the `ValidatingAdmissionPolicy` restrict a subject's updates to setting `spec.released` from `false` to `true` on its own requests. It can't release, or otherwise change, another subject's requests.

### Why a subject cannot approve requests

1. **RBAC:** Subject `ServiceAccount`s can't write to `accessrequests/status`.
2. **Admission control (authoritative):** The `jita-accessrequest` `ValidatingAdmissionPolicy` evaluates every subject entry for `spec.grant` against the caller's full live `request.userInfo` and denies any `status` subresource write from the request's requester or from any identity matching a catalog subject entry for `spec.grant`. It also requires direct Kubernetes approvals to record `by == 'kubernetes:' + request.userInfo.username` and `recordedBy == request.userInfo.username`.
3. **Controller enforcement (retrospective defense-in-depth):** The controller refuses to approve or grant any request whose `status.approvals` is empty, contains an identity proven to match a subject entry for the grant, or contains an entry that no longer satisfies the current catalog; it also revokes active grants if their approver is later matched by a subject entry, and re-checks the uncached `AccessCatalog`, `AccessProvider`, live `IdentitySource`, and provider validation before provisioning access. Because an approval records only `by` and the minimal claims that satisfied its approver entry, retrospective subject checks can only evaluate that recorded evidence (exact `username`, deterministic `ServiceAccount` groups, single-valued `uid` when recorded, and recorded matched/absent values on other claims). Unrecorded group or extra memberships and unrecorded absences are not re-evaluated when subject entries are added or broadened later—admission control is the authoritative check against full live `request.userInfo`, so if you add a subject rule that should also cover existing approvers, revoke their active grants explicitly.

## Releases

[axolotlcloud/releases](https://github.com/axolotlcloud/releases) runs [release-please](https://github.com/googleapis/release-please) for jita from the Conventional Commits on `main`, using this repository's `release-please-config.json` and `.release-please-manifest.json`. After each push to `main`, the `request-release` job in `ci.yaml` asks it to open or update a release pull request that bumps the version, updates `CHANGELOG.md`, and updates the version in `flake.nix` and the image tags in `config/controller/kustomization.yaml` and `config/web/kustomization.yaml`. While jita is below 1.0.0, `feat` commits bump the minor version and `fix` commits the patch version. Once the release pull request is merged, the next release-please run creates the `vX.Y.Z` tag and a draft GitHub release for it. Nobody tags by hand.

Releases are immutable: once published, their assets and tag can't change. So the tag push runs `release.yaml`, which builds from the tag's commit, attaches the assets to the draft, and publishes it only if it's still a draft and its assets are exactly the files that run built. Releases build one at a time. If a run fails, the release stays a draft until a re-run succeeds, and every `axolotlcloud/releases` run fails jita's job while a draft is more than two hours past its creation. Re-run the failed run; if none started, run `release.yaml` manually with the tag. Don't delete the draft, because release-please won't create the release again. Each release has:

- The container image `ghcr.io/axolotlcloud/jita:X.Y.Z` (also tagged `X.Y` when it's the highest release in that series) for `linux/amd64` and `linux/arm64`. The release notes list its digest; pin `ghcr.io/axolotlcloud/jita@sha256:...` for an immutable reference.
- The `jita` CLI for Linux and macOS on amd64 and arm64 (`jita-<os>-<arch>`), with SHA-256 checksums in `checksums.txt`, attached to the [GitHub release](https://github.com/axolotlcloud/jita/releases).

```sh
curl -fsSLO https://github.com/axolotlcloud/jita/releases/latest/download/jita-linux-amd64
curl -fsSLO https://github.com/axolotlcloud/jita/releases/latest/download/checksums.txt
sha256sum --check --ignore-missing checksums.txt
install -m 0755 jita-linux-amd64 ~/.local/bin/jita
```

### Verifying releases

Release artifacts are built and attested by the shared workflows in [`axolotlcloud/workflows`](https://github.com/axolotlcloud/workflows) using [GitHub Artifact Attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations). Each release publishes SLSA build provenance for the multi-arch container image, CLI binaries, and `checksums.txt`, plus an SPDX SBOM attestation for the container image.

Verify the container image (pinned by the digest in the release notes) and its SBOM with the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify oci://ghcr.io/axolotlcloud/jita@sha256:<digest> \
  --repo axolotlcloud/jita \
  --signer-workflow axolotlcloud/workflows/.github/workflows/container-image.yaml

gh attestation verify oci://ghcr.io/axolotlcloud/jita@sha256:<digest> \
  --repo axolotlcloud/jita \
  --signer-workflow axolotlcloud/workflows/.github/workflows/container-image.yaml \
  --predicate-type https://spdx.dev/Document/v2.3
```

Verify a downloaded CLI binary or `checksums.txt`:

```sh
gh attestation verify jita-linux-amd64 \
  --repo axolotlcloud/jita \
  --signer-workflow axolotlcloud/workflows/.github/workflows/go-binaries.yaml
```

GitHub also attests each immutable release: the tag, its commit, and the attached assets. Check that a downloaded file is one of a release's assets:

```sh
gh release verify-asset vX.Y.Z jita-linux-amd64 --repo axolotlcloud/jita
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
