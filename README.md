# jita

jita gives agents on the Axolotl Cloud devbox just-in-time access to Kubernetes. An agent requests a role from a fixed catalog for a namespace, a duration, and a reason; after a human approves the request, a controller creates a RoleBinding (or a ClusterRoleBinding) that expires on its own. Agents can end a grant early, and the approver can revoke it at any time.

## Security

### What the controller can do

- Read and watch `AccessRequest` objects in the `jita` namespace, and update only their `status` subresource. It cannot create, update, patch, or delete `AccessRequest` specs, and it does not use finalizers or leader-election leases.
- Read and watch `Catalog` objects (`default`).
- Create, read, watch, and delete `RoleBinding` and `ClusterRoleBinding` objects, and `bind` only the exact five ClusterRoles listed in the catalog (`jita-secrets-reader`, `jita-pod-operator`, `jita-pod-exec`, `admin`, and `cluster-admin`) by `resourceNames`.
- Re-validate every approved request against the uncached API server state (the request, the `default` Catalog, and any existing bindings), always refusing `jita`, `kyverno`, and `kube-system` in addition to `Catalog.spec.forbiddenNamespaces`.
- Delete bindings itself at `status.expiresAt`, so a grant never outlives its expiration even if Kyverno is unavailable.

### What the devbox identity can do

- `system:serviceaccount:devbox:devbox` has a namespaced `RoleBinding` in the `jita` namespace granting `create`, `get`, `list`, `watch`, and `patch` on `accessrequests` only.
- It has no access to `accessrequests/status`, no `delete` permission on `accessrequests`, and no permissions on `Catalog` or RBAC resources unless granted by an active, approved binding.
- CRD CEL validation and the `jita-accessrequest` `ValidatingAdmissionPolicy` restrict updates from `system:serviceaccount:devbox:devbox` so the only permitted change is setting `spec.released` from `false` to `true`.

### Why the agent cannot approve itself

1. **RBAC:** `system:serviceaccount:devbox:devbox` cannot write to `accessrequests/status`, which is the only way to set `status.phase: Approved`.
2. **Admission control:** The `ValidatingAdmissionPolicy` explicitly denies any `status` subresource write from `system:serviceaccount:devbox:devbox`, and requires `status.approvedBy == request.userInfo.username` on any transition to `Approved`.
3. **Controller enforcement:** The controller refuses to grant any `Approved` request whose `status.approvedBy` is empty or matches `system:serviceaccount:devbox:devbox`, and re-checks the uncached `Catalog` and forbidden namespaces before creating a binding.
