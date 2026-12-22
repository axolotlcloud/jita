# jita

jita provides just-in-time access for Kubernetes clusters. Workloads such as AI agents or CI jobs request time-limited access, people approve it from a web page or the CLI, and jita creates the access and removes it when time runs out.

- **No standing access:** workloads hold access only while a grant is active. jita removes it when the grant expires, is released, or is revoked.
- **One catalog:** a single `AccessCatalog` says who can ask, who can approve, and what can be granted, for how long, and where.
- **Approve from anywhere:** use the `jita` CLI, or the web interface with any OIDC sign-in, such as Microsoft Entra ID, Google, or Dex.
- **Flexible rules:** match people and workloads on their claims, exclude some with `notValues`, and require a recent sign-in with `maxAge`.
- **Enforced by Kubernetes:** an admission policy checks every request and approval, so a mistake in a client can't approve anything.
- **Changes apply at once:** narrowing the catalog revokes grants it no longer allows.
- **Extensible:** built-in providers manage Kubernetes RBAC (`kubernetes`) and short-lived Talos Linux client certificates (`talos`), and other providers or approval services can plug in.
- **Verifiable releases:** images and binaries ship with signed SLSA provenance and an SBOM.

## How it works

```mermaid
sequenceDiagram
    participant R as Requester
    participant A as API server and admission policy
    participant P as Approver (jita-web or CLI)
    participant C as jita-controller
    participant K as Provider / RBAC

    R->>A: Create AccessRequest (jita request / jita run)
    A-->>R: Validate requester, UID, claims, grant, target, and duration
    P->>A: Append approval to status.approvals
    A-->>P: Verify approver claims, grant, subject, and deadline
    C->>A: Re-validate catalog, provider, identity source, and UID
    C->>A: Set phase Approved and expiresAt
    C->>K: Provision RoleBinding or ClusterRoleBinding
    C->>A: Set phase Granted
    Note over C,K: On release, revoke, catalog change, or expiresAt
    C->>K: Delete binding (UID precondition)
    C->>A: Set phase Released, Revoked, or Expired
```

1. A cluster admin writes the `AccessCatalog`: who may request access, who may approve it, and which grants exist.
2. A workload asks for a grant with `jita request` or `jita run`. This creates an `AccessRequest`, and an admission policy checks it against the catalog.
3. An approver approves or denies it in the web interface or with `jita approve`. The admission policy checks that they're allowed to.
4. jita-controller checks everything again, then creates the access: for the built-in provider, a `RoleBinding` or `ClusterRoleBinding` for the workload's `ServiceAccount`.
5. The access ends when the grant expires, the workload releases it, an approver revokes it, or the catalog stops allowing it. jita-controller then deletes the binding.

## Quick start

jita needs Kubernetes 1.33 or later. Install the base manifests from a release tag:

<!-- x-release-please-start-version -->
```sh
kubectl apply -k "github.com/axolotlcloud/jita/deploy?ref=v0.4.1"
```
<!-- x-release-please-end -->

This installs jita itself: the CRDs, the admission policies, jita-controller, and the requester and approver roles. `examples/` has a sample catalog and a sample requester, `jita/jita-requester`, to try it with:

<!-- x-release-please-start-version -->
```sh
kubectl apply -k "github.com/axolotlcloud/jita/examples?ref=v0.4.1"
```
<!-- x-release-please-end -->

For real use, write your own catalog instead, such as this one with one subject, one approver, and two grants, and apply it with `kubectl apply -f catalog.yaml`:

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
  approvers:
    - name: alice
      source: kubernetes
      grants:
        - "*"
      subjects:
        - "*"
      when:
        - claim: username
          values:
            - alice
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
    - name: cluster-admin
      provider: kubernetes
      defaultDuration: 15m
      maxDuration: 1h
      target: None
      config:
        clusterRole: cluster-admin
```

Let `alice` use the CLI's approver commands by binding the shipped `jita-approver` roles:

```sh
kubectl create rolebinding jita-approver-alice -n jita --role jita-approver --user alice
kubectl create clusterrolebinding jita-approver-alice --clusterrole jita-approver --user alice
```

From a workload running as `jita/jita-requester`, request access to the `app` namespace for 30 minutes:

```sh
jita request pod-exec app 30m "debug crashloop in app"
```

As `alice`, list pending requests and approve the printed request:

```sh
jita ls
jita approve <request-name>
```

Release the grant early from the requester (or use `jita run` to request, run a command, and release automatically):

```sh
jita release <request-name>
```

## Concepts

### Access catalog

`AccessCatalog` is one cluster-scoped object named `default` holding `spec.subjects`, `spec.approvers`, and `spec.grants`. It grants nothing by itself; admission policies and controllers read it to validate requests and revoke active grants when rules narrow or disappear. See [AccessCatalog reference](docs/catalog.md).

### Subjects

```yaml
- name: agents
  source: kubernetes
  grants:
    - pod-exec
  when:
    - claim: groups
      values:
        - system:serviceaccounts:agents
```

`spec.subjects` lists Kubernetes `ServiceAccount` identities allowed to create requests and the grants they may request (`["*"]` covers all grants). Each request records `spec.requester`, `spec.requesterUID`, and `spec.subject` from `SelfSubjectReview`. Subjects cannot approve, deny, or revoke requests for grants they cover.

### Approvers and identity sources

```yaml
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
```

`spec.approvers` lists who may approve, deny, and revoke requests for specific `grants` and `subjects`. CLI approvers use built-in `kubernetes`; external approvers (`jita-web` OIDC providers or bots) register an `IdentitySource` for their `ServiceAccount`. Approvals record `<source>:<identity>` with only the claims that satisfied the matched entry.

### Claim conditions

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

All `when` conditions must hold, using exact, case-sensitive matching. Use `values` to require an allowed value, `notValues` to forbid values, or `maxAge` (up to `24h`, external sources only) to require an RFC 3339 UTC timestamp within `maxAge` of approval time. Unknown claims never satisfy `notValues`.

### Grants, providers, and target modes

Each grant names a registered `AccessProvider`, duration bounds (`defaultDuration`, `maxDuration`), a `target` mode (`Required` or `None`), and provider `config`. For `kubernetes`, `Required` creates a `RoleBinding` filtered only by `config.namespaceSelector`, and `None` creates a `ClusterRoleBinding`. Providers validate config ahead of time and report `Accepted` status; see [Providers and identity sources](docs/providers.md).

### Requests and phases

An `AccessRequest` asks for one grant for one requester, with immutable `spec` fields except `spec.released`.

| Phase | Terminal | Meaning |
| --- | --- | --- |
| `Pending` | No | Waiting for approval before the pending deadline (`1h` default). |
| `Approved` | No | Approval validated by the controller; provisioning in progress. |
| `Granted` | No | Active until `expiresAt`, release, revocation, or rule change. |
| `Denied` | Yes | Denied by an approver or failed catalog, subject, or provider checks. |
| `Released` | Yes | Ended early by the requester (`spec.released: true`). |
| `Revoked` | Yes | Ended by an approver, catalog or identity change, or UID mismatch. |
| `Expired` | Yes | Reached the pending approval deadline or `status.expiresAt`. |

## Web interface

`jita-web` (`deploy/web/`) lets approvers sign in via OIDC and manage requests across Pending, Active, History, and Request pages. Pages update live over server-sent events, filter to covered grants and subjects, and offer step-up sign-in when `maxAge` or MFA claims are missing. It also sends Discord and signed JSON webhook notifications; see [Web interface](docs/web.md).

## CLI

Build with `go build ./cmd/jita` or `nix build .#jita`, or download from [GitHub releases](https://github.com/axolotlcloud/jita/releases). Global flags: `--kubeconfig`, `--context`, and `-n`/`--namespace` (default `jita`).

| Command | Role | Description |
| --- | --- | --- |
| `jita grants` | All | List catalog grants, providers, target labels, durations, and availability. |
| `jita request <grant> [target] <duration> "<reason>"` | Requester | Create a request and wait until `Granted`, `Denied`, or `Expired`. |
| `jita run <grant> [target] <duration> "<reason>" -- <cmd...>` | Requester | Request access, run a command once granted, and always release. |
| `jita release <name>` | Requester | End a request early (`spec.released: true`). |
| `jita ls` | All | List `AccessRequest` objects in the request namespace. |
| `jita approve <name> [--yes]` | Approver | Show request details, confirm, and append an approval. |
| `jita deny <name> [--reason "<reason>"]` | Approver | Deny a `Pending` request. |
| `jita revoke <name> [--reason "<reason>"]` | Approver | Revoke an `Approved` or `Granted` request. |

`jita run` returns the command's exit code (128 plus signal number) and sends `SIGTERM` on interruption, killing after 10 seconds before releasing. When a grant delivers a short-lived credential `Secret` (`status.credential`), `jita request` prints its location and `jita run` writes it to a `0600` temporary file, sets `JITA_CREDENTIAL_FILE` (and the provider's configured environment variable, such as `TALOSCONFIG`), and removes the file before releasing. `jita approve` refuses unaccepted grants and escapes non-printable characters.

## Security at a glance

- **Isolated namespaces:** Control-plane pods, `ServiceAccount` objects, and leases run in `jita-system`; requests live in `jita`.
- **Admission and controller checks:** `ValidatingAdmissionPolicy` checks requests and approvals, and controllers re-validate uncached state before provisioning.
- **No self-approval:** Subjects cannot write `accessrequests/status`, and admission control and controllers reject approvals from subjects covering the grant.
- **Explicit namespace filtering:** The `kubernetes` provider has no namespace floor; keep `jita`, `jita-system`, `kube-system`, and credential namespaces out of `config.namespaceSelector`.
- **Time limits do not undo side effects:** Roles that create bindings or read tokens can outlast a grant; prefer narrow `ClusterRole` objects.
- **Talos admin is emergency-only:** Jita never issues `os:admin` to requesters unless a [break-glass grant](docs/providers.md#break-glass-talos-administration) explicitly allows it, with fresh sign-in and a lifetime of at most 30 minutes.
- **Cluster-admin-only registrations:** Restrict `AccessProvider` and `IdentitySource` changes to cluster admins, and protect `jita-web`'s `ServiceAccount` token.

See the full threat model and known limits in [Security model](docs/security.md).

## Documentation

- [AccessCatalog reference](docs/catalog.md): Schema, matching rules, wildcards, `maxAge`, limits, and live catalog changes.
- [Web interface](docs/web.md): Deploying `jita-web`, configuration, OIDC setup, sessions, step-up sign-in, and webhooks.
- [Providers and identity sources](docs/providers.md): Deployment layout, registrations, `kubernetes` config, and out-of-tree providers or identity sources.
- [Security model](docs/security.md): Controller capabilities, status writers, trust boundaries, subject isolation, and known limits.
- [jita-ceph-actuator](docs/ceph-actuator.md): Read-only Ceph status for the Talos provider's maintenance gates: CephX caps, caller authentication, admission, and deployment.
- [Releases and verification](docs/releases.md): Release artifacts, container builds, provenance and SBOM verification, and release automation.

## Releases

jita publishes immutable releases with multi-arch container images (`ghcr.io/axolotlcloud/jita`) and `jita` CLI binaries for Linux and macOS, attested with SLSA provenance and a container SPDX SBOM. See [Releases and verification](docs/releases.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
