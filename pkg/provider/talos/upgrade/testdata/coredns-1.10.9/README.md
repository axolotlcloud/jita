# Talos 1.10.9 CoreDNS and bootstrap RBAC fixtures

These JSON objects were exported from a live Talos 1.10.9 cluster (CoreDNS managed by Talos, Cilium kube-proxy replacement) and contain no Secrets.

Normalization applied to the live cluster exports:
- Removed `status`.
- Removed server-set metadata fields: `metadata.creationTimestamp`, `metadata.uid`, `metadata.resourceVersion`, `metadata.generation`, `metadata.managedFields`, `metadata.annotations["deployment.kubernetes.io/revision"]`, and `spec.template.metadata.creationTimestamp`.
- Excluded `kubeconfig-in-cluster` (skipped by manifest sync alongside `00-kubelet-bootstrapping-token`).
- Preserved `spec.clusterIP` (`10.96.0.10`) and `spec.clusterIPs` in `service_kube-dns.json` so envtest validates updates against a pre-existing `kube-dns` Service at the rendered cluster IP.
