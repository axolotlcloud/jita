# Talos maintenance check examples

These files are samples, not part of `examples/kustomization.yaml`. See
[docs/providers.md](../../docs/providers.md#read-only-maintenance-checks-specmaintenance).

- `grant.yaml`: a catalog grant with `config.maintenance`. Merge it into your
  `AccessCatalog`.
- `talosupgrade.yaml`: a maintenance check for one node.
- `kube-state-metrics.yaml`: kube-state-metrics custom resource state config
  that exports `TalosUpgrade` phase, timestamps, and predicate results, so
  alerts don't depend on jita's own processes. Give kube-state-metrics
  `list`/`watch` on `talosupgrades.jita.axolotl.cloud`.
- `prometheusrule.yaml`: alerts for a stuck or failed check and for losing
  kube-state-metrics. Verify the exported kube-state-metrics label names and
  `up{job=...}` selector against your cluster, route alerts to a channel that
  reaches you off-cluster, and test that route before relying on it.
