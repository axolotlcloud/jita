# jita

jita gives agents on the Axolotl Cloud devbox just-in-time access to Kubernetes. An agent requests a role from a fixed catalog for a namespace, a duration, and a reason; after a human approves the request, a controller creates a RoleBinding (or a ClusterRoleBinding) that expires on its own. Agents can end a grant early, and the approver can revoke it at any time.
