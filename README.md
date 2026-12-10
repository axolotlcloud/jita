# jita

jita provides just-in-time Kubernetes RBAC access for low-privilege workloads and coding agents. A requester asks for a role from an `AccessPolicy` for a namespace, a duration, and a reason; after an approver approves the request, the controller creates a `RoleBinding` (or `ClusterRoleBinding`) that expires automatically. The requester can end a grant early, and an approver can revoke it at any time.

## How it works

1. A cluster administrator defines the requester `ServiceAccount`, allowed roles, maximum durations, and forbidden namespaces in a cluster-scoped `AccessPolicy` named `default`.
2. A low-privilege requester creates an `AccessRequest` in the `jita` namespace (for example, with `jita request` or `jita run`).
3. An approver reviews the pending request and approves or denies it through the `status` subresource (`jita approve` or `jita deny`).
4. On approval, `jita-controller` re-validates the request against the `default` `AccessPolicy`, records the binding name and expiration time in `status`, and creates a `RoleBinding` or `ClusterRoleBinding` for `spec.subject`.
5. The binding ends when the requester sets `spec.released: true` (`jita release`), when an approver revokes it (`jita revoke`), or when `status.expiresAt` is reached. Bindings also carry `cleanup.kyverno.io/ttl` so Kyverno's cleanup controller deletes them if present, and `jita-controller` enforces `status.expiresAt` itself.

## CLI

Build with Go (`go build ./cmd/jita`) or Nix (`nix build .#jita`). `jita` uses the standard `KUBECONFIG` or in-cluster configuration.

Requester commands:

```sh
jita request <role> [namespace] <duration> "<reason>"
jita run <role> [namespace] <duration> "<reason>" -- <command...>
jita release <request-name>
jita ls
```

Approver commands (require permission to update `accessrequests/status`):

```sh
jita approve <request-name>
jita deny <request-name>
jita revoke <request-name>
```

`jita run` requests a grant, waits for approval, runs the command, always releases the grant afterward, and exits with the command's exit code.

## Deployment

`config/` is a Kustomize base containing:

- `crd/`: `AccessRequest` and `AccessPolicy` CRDs (`jita.axolotl.cloud/v1alpha1`)
- `accesspolicy/`: a default `AccessPolicy`
- `policy/`: the `jita-accessrequest` `ValidatingAdmissionPolicy` and binding
- `rbac/`: controller and requester RBAC
- `controller/`: hardened `jita-controller` Deployment

In your cluster overlay, configure the requester `ServiceAccount` in two places:

- `spec.subject` (`name` and `namespace`) in the `default` `AccessPolicy` under `config/accesspolicy/accesspolicy.yaml` (read by both `jita-controller` and the `ValidatingAdmissionPolicy`), and
- the requester `RoleBinding` under `config/rbac/requester_rbac.yaml`.

The base manifests default to `ServiceAccount` `jita-requester` in namespace `jita`. Customize the `default` `AccessPolicy` and the controller's `bind` `resourceNames` list to match the exact `ClusterRole`s you want grantable in your cluster.

## Security

### What the controller can do

- Read and watch `AccessRequest` objects in the `jita` namespace and update only their `status` subresource. It cannot create, update, patch, or delete `AccessRequest` specs, and it uses no finalizers or leader-election leases.
- Read and watch the `default` `AccessPolicy`.
- Create, read, watch, and delete `RoleBinding` and `ClusterRoleBinding` objects, and `bind` only the exact `ClusterRole`s listed by `resourceNames` in its `ClusterRole`.
- Re-validate every approved request against uncached API server state (the request, the `default` `AccessPolicy`, and any existing bindings), always refusing `jita`, `kyverno`, and `kube-system` in addition to `AccessPolicy.spec.forbiddenNamespaces`.
- Delete bindings itself at `status.expiresAt`, so a grant never outlives its expiration even if Kyverno is not installed or unavailable.

### What the requester identity can do

- The requester `ServiceAccount` has a namespaced `RoleBinding` in the `jita` namespace granting `create`, `get`, `list`, `watch`, and `patch` on `accessrequests` only.
- It has no access to `accessrequests/status`, no `delete` permission on `accessrequests`, and no permissions on `AccessPolicy` or RBAC resources beyond any active, approved binding.
- CRD CEL validation and the `jita-accessrequest` `ValidatingAdmissionPolicy` restrict updates from the requester `ServiceAccount` so the only permitted change is setting `spec.released` from `false` to `true`.

### Why a requester cannot approve itself

1. **RBAC:** The requester `ServiceAccount` cannot write to `accessrequests/status`, which is the only way to set `status.phase: Approved`.
2. **Admission control:** The `ValidatingAdmissionPolicy` explicitly denies any `status` subresource write from the requester `ServiceAccount`, and requires `status.approvedBy == request.userInfo.username` on any transition to `Approved`.
3. **Controller enforcement:** The controller refuses to grant any `Approved` request whose `status.approvedBy` is empty or matches the configured requester `ServiceAccount`, and re-checks the uncached `AccessPolicy` and forbidden namespaces before creating a binding.

## License

Apache License 2.0. See [LICENSE](LICENSE).
