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
- `prometheusrule.yaml`: alerts for maintenance checks only (every rule
  selects `maintenance_check="true"`): a stuck or failed check, an observed
  gate failure, a missing custom series, and losing kube-state-metrics.
  Alerts for other `TalosUpgrade` operations live in
  [`../talos-upgrade-alerts/`](../talos-upgrade-alerts/).

Verifying these alerts end to end is an exit criterion for production use
after deployment, not for merging; the exact steps are in
[docs/providers.md](../../docs/providers.md#read-only-maintenance-checks-specmaintenance)
under "Exit criteria for production use".

These alerts are **unverified sample configuration**. No test covers the
kube-state-metrics output or the PromQL, and no off-cluster Alertmanager
delivery has been demonstrated. That verification, and a jita-web
notification for maintenance check results, are deferred to a later reviewed
phase. Verify the exported label names and the `up{job=...}` selector against
your cluster, route alerts to a channel that reaches you off-cluster, and test
that route before relying on it.
