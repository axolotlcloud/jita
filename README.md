# jita

jita provides just-in-time access for low-privilege workloads and coding agents using two Kubernetes CRDs:

- `AccessCatalog` lists who may request access (its subjects) and what they may request, within which limits. It doesn't grant or enforce anything by itself; the admission policy and the provider controllers read it to validate requests.
- `AccessRequest` is one subject asking for one grant from the catalog, with an optional target, a duration, and a reason.

After an approver approves a request, the provider controller that owns the grant provisions temporary access for the subject that made the request, and revokes it automatically when it expires, is released, or is revoked.

jita uses a multi-provider external-reconciler architecture: multiple in-tree or out-of-tree provider controllers can coexist on the same cluster, each reconciling only the `AccessRequest`s whose resolved grant names its provider. The built-in `kubernetes` provider manages time-limited Kubernetes `RoleBinding` and `ClusterRoleBinding` grants.

## How it works

1. A cluster administrator lists the subjects (`ServiceAccount`s) and grantable capabilities in a cluster-scoped `AccessCatalog` named `default`. Each grant specifies a `provider`, duration limits, a `target` mode (`Required` or `None`), and an opaque `config` object owned by the provider (including any target filtering rules).
2. A subject creates an `AccessRequest` in the `jita` namespace (`jita request` or `jita run`), naming itself in `spec.requester`.
3. The provider-agnostic `ValidatingAdmissionPolicy` validates the request against the `default` `AccessCatalog`: `spec.requester` must be the identity creating the request and one of the catalog's subjects, and the grant, target, and duration must fit the catalog.
4. An approver reviews the pending request and approves or denies it through the `status` subresource (`jita approve` or `jita deny`). Approving records `status.approvedBy`; denying or revoking records `status.decidedBy`. Both must name the approver.
5. On approval, the controller responsible for `grant.provider` (running in `jita-system`) re-validates the request against the uncached `default` `AccessCatalog` (including that the requester is still a subject) and its provider rules, writes `status.provider`, `status.grantRef`, `status.grantedAt`, and `status.expiresAt` (`grantedAt` plus the validated duration) with optimistic concurrency, and calls `Provider.Grant`. From then on, release, revocation, and expiry go to the provider recorded in `status.provider`, even if the catalog later names another one. The grant is bound to `spec.requester` only, never to the other subjects.
6. Access ends when the requester sets `spec.released: true` (`jita release`), when an approver revokes it (`jita revoke`), when the requester is removed from the catalog's subjects, or when `status.expiresAt` is reached. Expiration is enforced solely by the provider controller at `status.expiresAt` across all providers.

## AccessCatalog

`spec.subjects` lists the `ServiceAccount`s that may create requests (at least one). `spec.approvers` lists who may approve, deny, and revoke them (at least one; see [Approvers](#approvers)). Each entry in `spec.grants` defines one requestable grant:

```yaml
apiVersion: jita.axolotl.cloud/v1alpha1
kind: AccessCatalog
metadata:
  name: default
spec:
  subjects:
    - namespace: jita
      name: jita-requester
    - namespace: agents
      name: build-agent
  approvers:
    - name: platform-admins
      source: kubernetes
      when:
        - claim: groups
          values:
            - platform-admins
    - name: sso-oncall
      source: sso
      when:
        - claim: groups
          values:
            - 11111111-1111-1111-1111-111111111111
          notValues:
            - 33333333-3333-3333-3333-333333333333
      grants:
        - pod-exec
    - name: sso-admin-approvers
      source: sso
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
        - namespace-admin
        - cluster-admin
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

Every grant states its `target` mode explicitly:

- `Required`: each request must name a `spec.target`. For the `kubernetes` provider, the target is the namespace to bind in (`RoleBinding`). Other providers define their own targets, such as a repository or cloud account.
- `None`: requests must not name a `spec.target`. For the `kubernetes` provider, the grant binds cluster-wide (`ClusterRoleBinding`). Because the binding type comes from the grant's `target` mode rather than whether a request happens to name a target, omitting a target can never widen a `Required` grant.

Target filtering belongs to each provider's `config`. For the `kubernetes` provider, `config` requires `clusterRole` and accepts an optional `namespaceSelector` (a standard Kubernetes label selector, strictly decoded with unknown fields rejected). `namespaceSelector` applies only to `Required` grants and is rejected on `None` grants. You can match namespaces by label or by name using the immutable `kubernetes.io/metadata.name` label (with `In` for an allowlist, or `NotIn` together with a protection label like `jita.axolotl.cloud/protected` `DoesNotExist` to exclude protected and system namespaces). Prefer allowlists (`In` or positive label matches) over exclusions: an exclusion selector lets a grant reach every other namespace, including ones created later. If you use exclusions, exclude every namespace that holds subjects (like `agents` above) or credentials (for example `flux-system`, `cilium-secrets`, or the sealed-secrets controller's namespace). A missing namespace fails `namespaceSelector` validation. Whatever the catalog says, the `kubernetes` provider always refuses `kube-system`, the namespace holding `AccessRequest`s (`--namespace`), and its own namespace (`--controller-namespace`).

Because the admission policy can't read other namespaces' labels, it checks only that `spec.target` presence matches the grant's `target` mode. A request for a non-matching namespace passes admission and is denied by the controller before anyone approves it. The controller watches `Namespace` objects and denies pending requests or revokes active grants right away if a namespace's labels stop matching.

A `Required` grant creates a `RoleBinding` in the target namespace; a `None` grant creates a `ClusterRoleBinding`. Either binding has a single subject: the request's `spec.requester`. Each binding is labeled with the request's namespace, name, and UID (`jita.axolotl.cloud/request-namespace`, `jita.axolotl.cloud/request`, and `jita.axolotl.cloud/request-uid`), and the provider only ever revokes, or reports as active, a binding whose labels match the request exactly. It deletes with a UID precondition, so it never touches a binding it didn't create for that request, including one belonging to another jita install.

The catalog only describes what may be requested. Listing a subject doesn't give it any access: each grant still needs an approved `AccessRequest` from that subject, and is bound to that subject alone.

Subjects are `ServiceAccount`s for now. Users and groups could be added later.

### Approvers

Each entry in `spec.approvers` has a unique `name` (up to 40 lowercase alphanumeric/hyphen characters, keyed as a map), a `source`, one or more claim conditions in `when` (all conditions must hold, each `claim` appearing at most once), and an optional `grants` list (grant names from `spec.grants`; empty means all grants). Each condition in `when` names a top-level `claim` and checks either value membership (`values`, `notValues`, or both) or recency (`maxAge`, a positive duration up to `24h`, mutually exclusive with `values` and `notValues`). Value matching is exact and case-sensitive. Lists are bounded (`256` approver entries, `8` conditions per entry, `256` `values` and `32` `notValues` per condition, `256`-character values, `32` grants per entry) so admission CEL stays well within Kubernetes cost limits. If an entry's `grants` lists a grant name not present in `spec.grants`, the controller emits a `Warning` event (`InvalidApproverGrants`) on the `AccessCatalog` and both the policy and controller treat that entry as matching nothing.

- `source: kubernetes` is built in for direct Kubernetes users approving with the CLI. Valid claims come from `request.userInfo`: `username`, `uid`, `groups`, and `extra.<key>`. A `ServiceAccount` matches a `source: kubernetes` entry only when that entry includes a condition on `claim: username` with `values` naming its exact username; groups such as `system:serviceaccounts`, extra claims, or `notValues` alone never make workloads approvers. Because Kubernetes user info has no time claims, `source: kubernetes` entries can't use `maxAge`.
- Any other `source` (such as `sso`, `entra`, `google`, or an out-of-tree approval bot like `slack`) is an external approval service that authenticates people and records decisions on their behalf. The cluster binds each source name to the `ServiceAccount` allowed to write approvals for it in the `ValidatingAdmissionPolicy`'s `approverSources` map (by default `{'sso': 'system:serviceaccount:jita-system:jita-web'}`). For `jita-web` OIDC sources, claims are top-level string or string-list claims from the verified ID token (such as `sub`, `email`, `groups`, or `amr`), plus `auth_time` normalized from OIDC `NumericDate` to an RFC 3339 UTC timestamp. Authentication details (such as OIDC issuers and client credentials) live in the approval service's own config, never in the `AccessCatalog`.
- **One source name per identity provider:** a source name stands for one identity provider. Because recorded approvals (`status.approvedBy`), active grants, and audit trails reference the source name rather than the issuer URL, don't repoint an existing source name at a different identity provider. To migrate providers, add a new source name (for example `okta`, bound in `approverSources`), add catalog entries for the new source, and remove the old source's catalog entries so any active grants from the old provider are revoked cleanly.

For grants without a target (such as `cluster-admin`) and admin grants (such as `namespace-admin`), the recommended default is a separate approver entry that requires MFA and a fresh sign-in—for example, `claim: amr` with `values: [mfa]` and `claim: auth_time` with `maxAge: 5m`. When a condition sets `maxAge`, the recorded `matched` value is an RFC 3339 UTC timestamp string (for example `2026-04-17T12:00:00Z`), and both the admission policy and the controller verify that it's no more than `1m` ahead of `status.approvedAt` (clock skew) and no older than `maxAge` at `status.approvedAt`.

How an approval or decision names its approver (`<source>:<identity>` across all sources):

- CLI approvals set `status.approvedBy` to `kubernetes:<username>`, `status.approver.entry` to the matched catalog entry name, and `status.approver.claims` to the single matched value (`matched`) and verified-absent values (`absent`) per claim from the user's `SelfSubjectReview` (bind both the shipped `jita-approver` `Role` and `ClusterRole` so the CLI can read the `default` `AccessCatalog`; if it can't read the catalog, it falls back to `username` alone and explains why if admission rejects it). The admission policy verifies every recorded `matched` and `absent` value directly against `request.userInfo`, so a user cannot claim a value they don't hold or claim a value they hold is absent. CLI approvals can't set `status.approver.displayName`.
- External source approvals set `status.approvedBy` to `<source>:<identity>` (for OIDC sources, `<source>:<sub>`), `status.approver.entry` to the matched catalog entry name, `status.approver.claims` strictly to the evidence that entry relied on (per claim `{matched: "<value>", absent: [...]}`—bounded by the catalog, never the person's full group list, with RFC 3339 UTC strings for `maxAge` claims), and optionally `status.approver.displayName`.
- `status.approver.displayName` is optional and informational only: it is never used for matching or re-checks. UIs and notifications always show `status.approvedBy` and fall back to it when `displayName` is omitted; `displayName` only appears next to `approvedBy`. The approval confirmation screen also shows which claims matched.
- Only a `ServiceAccount` bound to `<source>` in `approverSources` may record `<source>:<identity>` (and `kubernetes` cannot be bound there). Direct Kubernetes users may only record `kubernetes:<username>`, so external identities never match `source: kubernetes` entries and Kubernetes usernames never collide with external sources.
- Denials and revocations set `status.decidedBy` (`kubernetes:<username>` from the CLI, or `<source>:<identity>` from an external source) and `status.decisionEntry` to the catalog entry authorizing the decision.

The admission policy and the controller check only the named entry (`status.approver.entry` for approvals, `status.decisionEntry` for denials and revocations): the entry must exist, have the approval's source, list only known grants, cover the request's grant, and be satisfied by the recorded claims (for each condition, `matched` is in `values` when set, all `notValues` are in `absent` when set, and for `maxAge`, `matched` is an RFC 3339 UTC timestamp within `maxAge` of `status.approvedAt`). Before granting, the controller re-checks the recorded entry and claims against the current catalog and denies the request with the reason `ApproverNotListed` if that entry no longer qualifies. Removing or renaming the entry, removing a claim value, adding a condition, adding a `notValue`, adding or lowering a `maxAge`, or narrowing `grants` also ends the affected active grants it approved, with the reason `ApproverRemoved` (adding a `notValue` or `maxAge` is conservative: existing approvals that didn't record that evidence are denied or revoked).

#### Migrating from `oidc:` and `kubernetes:` keys

Earlier pre-deployment versions keyed `spec.approvers` entries under `kubernetes:` or `oidc:` (with `issuer` in the catalog) and bound `jita-web` through `webServiceAccount`. Update manifests as follows:

- Give every entry in `spec.approvers` a unique `name`.
- Replace `kubernetes: {username: <u...>}` with `source: kubernetes` and `when: [{claim: username, values: [<u...>]}]`, and `kubernetes: {group: <g...>}` with `source: kubernetes` and `when: [{claim: groups, values: [<g...>]}]`.
- Replace `oidc: {issuer: <url>, subject|email|group: <v>}` with `source: <name>` (for example `sso`) and `when: [{claim: sub|email|groups, values: [<v>]}]` (lowercase email values, since matching is exact and `jita-web` lowercases the verified email claim), and move the OIDC issuer and client settings into `jita-web`'s `sources[]` config.
- Replace the `webServiceAccount` variable in `config/policy/validatingadmissionpolicy.yaml` with `approverSources` mapping each external source name to its `ServiceAccount` username.
- Update OIDC client redirect URIs from `https://<host>/callback` to `https://<host>/callback/<source>`.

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
  grant: pod-exec
  target: app
  duration: 30m
  reason: debug a failing pod
```

Every `spec` field except `released` is immutable. `spec.requester` must match the creating identity (`system:serviceaccount:<namespace>:<name>`) exactly. The CLI fills it in from its own identity using a `SelfSubjectReview`.

## CLI

Build with Go (`go build ./cmd/jita`) or Nix (`nix build .#jita`). `jita` uses the standard `KUBECONFIG` or in-cluster configuration.

Requester commands:

```sh
jita request <grant> [target] <duration> "<reason>"
jita run <grant> [target] <duration> "<reason>" -- <command...>
jita release <request-name>
jita ls
```

Approver commands (require an entry in the catalog's `spec.approvers`, permission to update `accessrequests/status`, and `get` on the `default` `AccessCatalog`, for example through the shipped `jita-approver` `Role` and `ClusterRole`):

```sh
jita approve <request-name> [--yes]
jita deny <request-name> [--reason "<reason>"]
jita revoke <request-name> [--reason "<reason>"]
```

`jita approve` shows the request's requester, grant, target, duration, reason, and age, and asks for confirmation before approving; `--yes` skips the question for scripts. The request name is chosen by the requester, so check the grant, not the name. The CLI escapes any non-printable characters in values it prints, and `spec.target` only accepts printable ASCII characters other than space.

`jita request` and `jita run` must run as a `ServiceAccount` listed in the catalog's subjects; they set `spec.requester` to that identity. `jita run` requests a grant, waits for approval, runs the command, always releases the grant afterward, and exits with the command's exit code (128 plus the signal number if a signal killed it). On SIGINT, SIGTERM, SIGHUP, or SIGQUIT it sends the command SIGTERM, kills it if it hasn't exited after 10 seconds, and then releases the grant.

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

Pages update live over server-sent events. Grants without a target stand out on every page and require an explicit acknowledgment before approving. When an approver's current session doesn't satisfy an entry covering a request (for example, a stale `auth_time` against a `maxAge` condition or a missing `amr` value), jita-web explains what's missing and offers a fresh sign-in on that source (sending `max_age=0`, `prompt=login`, and any configured `acrValues`) or prompts to switch to another configured source that covers the grant. The interface follows the system's light or dark theme and works without JavaScript, falling back to a confirmation page.

`jita-web` can also post to a Discord webhook or a generic JSON webhook when a request arrives and when it's approved, denied, or revoked.

### Deploying

`config/web/` is a separate Kustomize directory, so the base in `config/` deploys without it. It holds the `jita-web` `ServiceAccount`, RBAC, `Deployment`, `Service`, and an example `config.yaml`. jita-web ships in the same image as the controller (`/jita-web`).

1. Register an OIDC client (see below) for each sign-in source with the redirect URI `https://<your host>/callback/<source>` (for example `https://<your host>/callback/sso`).
2. Create the `jita-web` `Secret` in `jita-system` with the session keys, the client secret, and any webhook URLs:

   ```sh
   kubectl -n jita-system create secret generic jita-web \
     --from-literal=session-keys="$(openssl rand -base64 48)" \
     --from-file=oidc-client-secret=./client-secret \
     --from-file=discord-webhook-url=./discord-webhook-url
   ```

3. Fill in `config/web/config.yaml` in your overlay: `baseURL` and one or more `sources[]` entries (`name`, optional `displayName`, `oidc.issuer`, `oidc.clientID` or `oidc.clientIDFile`, and optional `oidc.acrValues` or `oidc.displayNameClaim`).
4. Add approvers for those source names to the `default` `AccessCatalog`, and bind every source name to `jita-web`'s `ServiceAccount` in the `ValidatingAdmissionPolicy`'s `approverSources` variable (by default `{'sso': 'system:serviceaccount:jita-system:jita-web'}`).
5. Expose the `jita-web` `Service` with your own ingress or gateway, with TLS, at the host in `baseURL`. Metrics are on the separate `jita-web-metrics` `Service`; don't expose it. Consider a `NetworkPolicy` that admits traffic only from your ingress controller and Prometheus, and pin the image to a version or digest in your overlay. Serve jita-web at the root of its own host: its cookies use the `__Host-` prefix.

The `ValidatingAdmissionPolicy` binds each external source name to its `ServiceAccount` in the `approverSources` map variable. Multiple sources in `jita-web` share the same `ServiceAccount` by listing each source name in `approverSources`. Change the value if you deploy `jita-web` under another name or namespace.

### Configuration

| Field | Default | Meaning |
| --- | --- | --- |
| `baseURL` | required | External URL, used for redirects, the `Origin` check, and links in notifications. |
| `namespace` | `jita` | Namespace of the `AccessRequest`s. |
| `sources[]` | required (at least one) | Sign-in sources served by jita-web. Each entry has a unique `name` (not `kubernetes`), an optional `displayName` (defaults to `name`, shown on the sign-in button), and `oidc`. |
| `sources[].oidc.issuer` | required | The OIDC provider. |
| `sources[].oidc.clientID` or `.clientIDFile` | required | The OAuth client ID, inline or from a file such as a mounted `Secret` key. |
| `sources[].oidc.clientSecretFile` | none | File with the client secret. Omit it for a public client, which relies on PKCE. |
| `sources[].oidc.scopes` | `openid`, `profile`, `email` | Scopes to request; `openid` is always added. |
| `sources[].oidc.acrValues` | none | Optional Authentication Context Class Reference values sent as the space-separated `acr_values` parameter during sign-in. |
| `sources[].oidc.displayNameClaim` | `name` | Optional ID token claim to show as the approver's informational `status.approver.displayName`, falling back to `preferred_username`, then `email`. Catalog `when` conditions always match ID token claims by their real names. |
| `sources[].oidc.requireVerifiedEmail` | `true` | Require `email_verified: true` before exposing the standard `email` claim for matching, and lowercase ASCII letters before matching since catalog matching is exact. Disable it only when the provider guarantees users can't choose their own `email` claim. An unverified `email` claim is treated as unknown, never as absent. |
| `session.keyFile` | required | Session keys, one per line, each at least 32 bytes. The first seals new cookies; all of them open existing ones, so you can rotate keys by adding a new first line. |
| `session.maxAge` | `1h` | Session length. Claims are read at sign-in, so changes at the identity provider apply within this time. |
| `clientIPHeader`, `trustedProxies` | none | The header your reverse proxy sets with the client address (such as `X-Forwarded-For`) and the CIDRs of the proxies allowed to set it. jita-web limits failed sign-ins per client address (IPv6 per /64); without these, behind a proxy, every client shares the proxy's address. |
| `notifications[]` | none | `type: discord` or `type: webhook`, `urlFile`, and for webhooks an optional `secretFile`. Webhooks carry `X-Jita-Event`, `X-Jita-Delivery` (a random ID), and `X-Jita-Timestamp` (Unix seconds); with a secret, `X-Jita-Signature-256` is `sha256=` and the hex HMAC-SHA256 of `<timestamp>.<body>`. Receivers should check the signature, reject timestamps more than a few minutes old, and ignore repeated delivery IDs. |

Flags: `--config`, `--listen-address` (`:8080`, the interface plus `/healthz` and `/readyz`), `--metrics-address` (`:9090`, Prometheus metrics), and `--log-level`. Logs are JSON. Every sign-in and decision is logged with the approver's source, identity, display name, and email, so treat the logs as personal data.

### Setting up an OIDC client

Any provider that supports the authorization code flow with PKCE works. jita-web needs the `sub` claim, `auth_time` for approver entries that check `auth_time` with `maxAge`, and whichever claims (`email`, `email_verified`, `groups`, `amr`, and so on) your catalog's `when` conditions match on. Each source uses its own callback path `https://<your host>/callback/<source>`.

**Microsoft Entra ID:**

1. In **App registrations**, create a registration with the **Web** redirect URI `https://<your host>/callback/<source>` (for example `https://<your host>/callback/sso`).
2. Under **Certificates & secrets**, create a client secret and store it in the `jita-web` `Secret` as `oidc-client-secret`.
3. Under **Token configuration**, add the optional claim `auth_time` to the ID token, and add a groups claim (security groups, or better, groups assigned to the application, emitted as group IDs).
4. Add a `sources[]` entry with `oidc.issuer` set to `https://login.microsoftonline.com/<tenant-id>/v2.0` and `oidc.clientID` set to the application (client) ID.
5. List approvers under `source: <source>` using `when` conditions on `claim: groups` (by group ID) or `claim: sub` (by subject). Entra ID doesn't send `email_verified`, so email matching doesn't work with it; leave `requireVerifiedEmail` on.

A user who signs in but isn't listed sees their exact `<source>:<subject>` identity and the catalog entry to add. Claims are read at sign-in (keeping only the claim values referenced by that source's catalog entries), so an approver added through a new claim value signs out and in again.

**Google:** create an OAuth client of type **Web application** with the redirect URI `https://<your host>/callback/<source>`, use the issuer `https://accounts.google.com`, and match approvers on `claim: sub` or `claim: email` (lowercase). **Dex:** add a static client with the redirect URI and use Dex's issuer URL; Dex can pass through upstream groups with the `groups` scope.

### Security model

- **Least privilege:** jita-web's `ServiceAccount` can read `AccessRequest`s and the `AccessCatalog` and update `accessrequests/status`, nothing else: no RBAC objects, no `bind`, and no `Secret`s beyond the one mounted into its pod. All grant power stays with the controller.
- **Admission control:** the policy lets each bound source `ServiceAccount` only move `Pending` requests to `Approved` or `Denied` and `Approved` or `Granted` requests to `Revoked`, never write spec or controller-owned fields, and only record approvals as `<source>:<identity>` for an approver in the catalog whose `source` is bound to it and whose `grants` list covers the request. The controller re-checks every approval against the catalog before granting.
- **Trust in approval sources:** the policy and the controller can't verify that a person signed in, or that they signed in recently: they trust each bound source `ServiceAccount` (such as `jita-web`) to attest both. Anything that holds that `ServiceAccount`'s token can approve any request allowed for its bound sources in the catalog, in the name of any listed approver and without a fresh sign-in, including grants without a target. So treat the ability to run pods as `jita-web` in `jita-system`, or to read its token, as equivalent to the most powerful grant its sources can approve (often `cluster-admin`), and restrict who can create pods or read tokens there. Having `jita-web` pass the identity provider's signed ID token to the controller for verification is possible future work.
- **Sign-in:** the OIDC authorization code flow with PKCE, `state`, `nonce`, per-source callback paths (`/callback/<source>` matched against the sealed login cookie), RFC 9207 `iss` response validation (rejecting duplicate `iss` parameters and requiring `iss` when discovery advertises `authorization_response_iss_parameter_supported`), and full ID token verification. The sealed login-state cookie also records a fingerprint of the source's security-relevant configuration (issuer, client ID, `displayNameClaim`, `requireVerifiedEmail`, `acrValues`, and `scopes`), and the callback rejects a mismatch before exchanging the authorization code so an in-flight login never sends its code and PKCE verifier to a repointed provider. When a session doesn't satisfy an approver entry covering a request (such as a stale `auth_time` or missing `amr` value), jita-web offers a fresh sign-in on that source with `max_age=0` and `prompt=login` (plus any configured `acrValues`).
- **Sessions:** AES-256-GCM sealed `__Host-` cookies (`HttpOnly`, `Secure`, `SameSite=Lax`), 1 hour by default. Sign-in and approval decisions read the `AccessCatalog` directly from the API server (uncached). The cookie stores the source name, its configured issuer, the same source config fingerprint, the subject, and for each claim referenced by that source's catalog entries, the present values and the exact set of values checked at sign-in (sign-in fails closed if the catalog can't be read). Any distributed claim listed in `_claim_names` (such as Entra's `groups` overage), the `hasgroups: true` overage signal, an unverified `email` claim, or a claim omitted from the ID token is recorded as unknown and never satisfies `notValues`. Removing a source or changing its security-relevant configuration invalidates existing sessions for it. Signing out revokes the session in the replica's memory, which doesn't survive a restart; to end every session at once, replace the session keys (drop the old key from the `Secret`) and restart jita-web. Removing someone from the catalog's approvers takes effect on their next request; adding a new `notValues` entry or claim condition requires existing sessions to sign in again before they can attest absence for it.
- **Requests from the browser:** every change is a `POST` with a per-session CSRF token and a same-origin `Origin` (or `Referer`) check. Responses carry a strict Content Security Policy (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`, `form-action 'self'`), HSTS, `X-Content-Type-Options`, and `Referrer-Policy`. All assets are embedded in the binary; there are no CDNs or third-party scripts. Sign-ins and decisions are rate-limited.
- **Untrusted text:** the request reason and every other requester-controlled field is escaped, shown as quoted text with a capped length, and stripped of control and bidirectional formatting characters. Notifications put it in Discord code blocks with mentions disabled. Live updates carry no request data.

## Deployment

jita separates the control plane from request objects across two namespaces:

- `jita-system`: control-plane `Deployment`s, controller `ServiceAccount`s, leader-election `Lease`s, and any provider credentials or secrets.
- `jita`: `AccessRequest` objects and the requester `Role`/`RoleBinding`.

`config/` is a Kustomize base containing:

- `namespaces/`: the `jita` and `jita-system` `Namespace`s
- `crd/`: `AccessRequest` and `AccessCatalog` CRDs (`jita.axolotl.cloud/v1alpha1`)
- `accesscatalog/`: a default `AccessCatalog` with built-in `kubernetes` grants
- `policy/`: the provider-agnostic `jita-accessrequest` `ValidatingAdmissionPolicy` and binding
- `rbac/`: controller (`jita-system` + `jita` + cluster `bind`), requester (`jita`), and approver (`jita-approver` `Role` in `jita` and `ClusterRole` for `get` on the `default` `AccessCatalog`, for you to bind) RBAC, plus the `jita-secrets-reader`, `jita-pod-operator`, and `jita-pod-exec` `ClusterRole`s the sample catalog grants
- `controller/`: hardened `jita-controller` Deployment in `jita-system` (`--provider=kubernetes`, `--namespace=jita`, `--controller-namespace` set to the pod's namespace, `--leader-elect=true`, `--leader-election-namespace=jita-system`)

In your cluster overlay, configure each requester `ServiceAccount` in two places:

- `spec.subjects` in `config/accesscatalog/accesscatalog.yaml` (read by the provider controllers and the `ValidatingAdmissionPolicy`), and
- the subjects of the requester `RoleBinding` in `config/rbac/requester_rbac.yaml`.

The base manifests default to a single subject, `ServiceAccount` `jita-requester` in namespace `jita`, and a single controller replica (`replicas: 1`). Leader election is enabled by default using a per-provider `Lease` (`jita-controller-<providers>`) in namespace `jita-system` with release-on-cancel, so rolling updates and multi-replica HA deployments (`replicas > 1`) work safely without separate provider Deployments colliding on the same `Lease`. Customize the `default` `AccessCatalog` and the controller's `bind` `resourceNames` list to match the exact `ClusterRole`s you want grantable in your cluster.

## Writing an out-of-tree provider

External providers run as separate Deployments in `jita-system` alongside `jita-controller` and reuse `pkg/provider` and `pkg/controller`:

1. Implement `provider.Provider` (`Name`, `Validate`, `NewGrantRef`, `Grant`, `Revoke`, `IsActive`). `Validate` wraps `provider.ErrRejected` to deny or revoke a request; any other error is treated as transient and retried with backoff. `Grant` receives a `provider.GrantContext` whose `Requester` is the only identity the grant may be bound to. `Revoke` and `IsActive` must act only on grants your provider created for that request (match the request's UID, not just `grantRef`), and `IsActive` returns an error wrapping `provider.ErrGrantChanged` when the grant no longer matches the catalog. Optionally implement `provider.WatchRegistrar`, `provider.OrphanCleaner`, or `provider.CacheConfigurer` if your provider watches Kubernetes resources.
2. Wire your provider into `controller.AccessRequestReconciler` with `controller.CacheOptions(namespace, myProvider)`, `LeaderElectionNamespace: "jita-system"`, and a distinct `LeaderElectionID` (for example, `jita-controller-<provider>`) in your own `main.go`.
3. Grant your provider's `ServiceAccount` (in `jita-system`) `get/list/watch` on `accessrequests` and `update` on `accessrequests/status` in `jita`, `get/list/watch` on `accesscatalogs`, namespaced `coordination.k8s.io/leases` and `events` in `jita-system` for leader election, plus only the external credentials it needs. Add its username to the `controllerUsernames` variable of the `jita-accessrequest` `ValidatingAdmissionPolicy`, so it can write the controller-owned status fields.
4. Add grants with `provider: <your-provider-name>` to the `default` `AccessCatalog`. Each controller ignores `AccessRequest`s whose grant belongs to another provider: before granting, by the catalog's `provider`; after, by `status.provider`.

## Security

### What the controller can do

- Runs in `jita-system`, isolated from `AccessRequest` objects in `jita`.
- Read and watch `AccessRequest` objects in the `jita` namespace and update only their `status` subresource. It cannot create, update, patch, or delete `AccessRequest` specs, and it uses no finalizers.
- Manage leader-election `Lease` objects (`coordination.k8s.io/leases`) and leader-election `events` strictly within `jita-system` (supporting safe rolling updates and HA replicas).
- Read and watch the `default` `AccessCatalog`, re-reconciling every `AccessRequest` when it changes.
- With the `kubernetes` provider, read and watch `Namespace` objects, create, read, watch, and delete `RoleBinding` and `ClusterRoleBinding` objects, and `bind` only the exact `ClusterRole`s listed by `resourceNames` in its `ClusterRole`.
- Re-validate every approved request against uncached API server state (the request, the `default` `AccessCatalog`, and provider state), including that `spec.requester` is still a subject. The `kubernetes` provider always refuses `kube-system`, the `--namespace` holding `AccessRequest`s, and its own `--controller-namespace` (by default `jita` and `jita-system`), even if the `AccessCatalog` allows them.
- Bind each grant to the request's `spec.requester` only.
- Revoke active grants whose requester is no longer a subject, whose approver became a subject, or that the catalog no longer allows.
- Revoke grants itself at `status.expiresAt`, so expiration is enforced consistently across all providers.

### What a time limit can't guarantee

jita removes a grant when it ends, but a grant is only as time-limited as its role allows. Anything the role lets the requester do during the grant can outlast it:

- `admin` in a namespace can create RoleBindings and ServiceAccounts there, so it can give itself, or a new identity, lasting access to that namespace.
- `pod-exec` and `secrets-reader` can read ServiceAccount tokens in the namespace (through a pod's mounted token, or the Secrets themselves) and keep using them after the grant ends. If another subject's ServiceAccount lives in that namespace, its tokens are exposed too.
- `cluster-admin` can do anything, including deleting the admission policy, editing the catalog, or creating a permanent ClusterRoleBinding.

So treat each grant as access to everything its role can reach, for longer than its duration. Prefer purpose-built ClusterRoles without `rolebindings`, `serviceaccounts/token`, `secrets`, or impersonation, restrict targets with `config.namespaceSelector` (preferring allowlists over exclusions), and keep subjects and credentials in namespaces that no grant can target.

When you restrict targets with `config.namespaceSelector`, custom namespace labels are only as trustworthy as whoever can label `Namespace` objects. Anyone allowed to update or patch `Namespace` labels can remove a protection label or add an allowed one; Kubernetes' built-in `admin` `ClusterRole` (bound in a namespace) cannot change `Namespace` labels, and the `kubernetes.io/metadata.name` label is immutable.

### Who can write status

The `status` subresource has two kinds of writers, and the `ValidatingAdmissionPolicy` tells them apart by username:

- **Controllers** are the usernames in the policy's `controllerUsernames` variable (by default `system:serviceaccount:jita-system:jita-controller`). Only they can set `status.provider`, `status.grantRef`, `status.grantedAt`, `status.expiresAt`, and `status.conditions`, and only they can move a request to `Pending`, `Granted`, `Released`, or `Expired`.
- **Approvers** listed under `source: kubernetes` in the catalog's `spec.approvers` can only approve or deny a `Pending` request, or revoke an `Approved` or `Granted` one, for grants they cover, and must leave the controller-owned fields unchanged. Approving sets `status.approvedBy`, `status.approvedAt`, and optionally `status.approver`; denying or revoking sets `status.decidedBy`, `status.decidedAt`, and optionally `status.decisionReason`. `approvedBy` and `decidedBy` must equal `kubernetes:<username>`. Anyone else with `update` on `accessrequests/status` can't approve, deny, or revoke.
- **Approval source services** (mapped in the policy's `approverSources` variable, such as `jita-web` for `sso`) can only approve or deny a `Pending` request or revoke an `Approved` or `Granted` one, and record approvers as `<source>:<identity>` only for sources bound to them (see [Approvers](#approvers)).

`Denied`, `Released`, `Revoked`, and `Expired` are terminal: CRD validation rejects any status write that moves a request out of them, whoever writes it. A request can only be approved from `Pending` (or before the controller has set any phase), and the approval must record `status.approvedAt` before the pending deadline (`metadata.creationTimestamp` plus the policy's `pendingTimeout` variable, which must equal the controller's `--pending-timeout`, `1h` by default). The policy has no clock, so it can only check the time the approver records; the controller also refuses to grant an approval it first sees after the deadline, and expires it with the reason `ApprovalTimedOut`.

The controller doesn't rely on the policy alone: it computes `grantRef`, `grantedAt`, and `expiresAt` itself when it grants, ignoring any values it didn't write, and revokes a `Granted` request whose `expiresAt` is more than the grant's `maxDuration` after `grantedAt` (reason `MaxDurationExceeded`).

### What a subject can do

- Each subject `ServiceAccount` has a namespaced `RoleBinding` in the `jita` namespace granting `create`, `get`, `list`, `watch`, and `patch` on `accessrequests` only.
- It has no access to `accessrequests/status`, no `delete` permission on `accessrequests`, no permissions in `jita-system`, and no permissions on `AccessCatalog` or RBAC resources beyond any active, approved grant of its own.
- The `jita-accessrequest` `ValidatingAdmissionPolicy` only accepts a new request whose `spec.requester` is exactly the creating identity and one of the catalog's subjects, so a subject can't request access for another subject.
- CRD CEL validation and the `ValidatingAdmissionPolicy` restrict a subject's updates to setting `spec.released` from `false` to `true` on its own requests. It can't release, or otherwise change, another subject's requests.

### Why a subject cannot approve requests

1. **RBAC:** Subject `ServiceAccount`s can't write to `accessrequests/status`, which is the only way to set `status.phase: Approved`.
2. **Admission control:** The `ValidatingAdmissionPolicy` denies any `status` subresource write from a subject or from a request's requester, and requires `status.approvedBy == 'kubernetes:' + request.userInfo.username` on any direct Kubernetes transition to `Approved`.
3. **Controller enforcement:** The controller refuses to grant any `Approved` request whose `status.approvedBy` is empty, is one of the catalog's subjects, or doesn't name an approver in the current catalog, revokes active grants if their approver is later added to `spec.subjects`, and re-checks the uncached `AccessCatalog` and provider validation before provisioning access.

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
