#!/usr/bin/env bash
# The RBAC read audit for jita-ceph-actuator (docs/ceph-actuator.md).
# Admission can't deny reads, so this lists every subject whose RBAC reaches
# the namespace with a read of Secrets or Pods (get, list, or watch,
# wildcards included), or with impersonate, which reaches everything. Role
# aggregation is already materialized in ClusterRole rules, so aggregated
# grants show up under the aggregating role.
#
#   hack/ceph-actuator/rbac-read-audit.sh [namespace]
#
# Compare the output with the trust list. It reads RBAC objects only and
# needs get/list on (cluster)roles and (cluster)rolebindings. It does not see
# non-RBAC authorizers (the Node authorizer lets each kubelet read the
# Secrets its own Pods mount) or system:masters, which bypasses RBAC.
set -euo pipefail
ns="${1:-jita-ceph-actuator}"

kubectl get clusterroles,roles,clusterrolebindings,rolebindings -A -o json | jq -r --arg ns "$ns" '
  def reads($r):
    (($r.apiGroups // []) | any(. == "" or . == "*")) and
    (($r.resources // []) | any(. == "secrets" or . == "pods" or . == "*")) and
    (($r.verbs // []) | any(. == "get" or . == "list" or . == "watch" or . == "*"));
  def impersonates($r):
    (($r.verbs // []) | any(. == "impersonate" or . == "*")) and
    (($r.resources // []) | any(. == "users" or . == "groups" or . == "serviceaccounts" or . == "*"));
  def what($rules):
    [ $rules[] | select(reads(.) or impersonates(.))
      | ((.verbs | join(",")) + " " + (.resources | join(","))) ] | unique | join("; ");
  [.items[]] as $all
  | ($all | map(select(.kind == "ClusterRole")) | map({key: .metadata.name, value: (.rules // [])}) | from_entries) as $cr
  | ($all | map(select(.kind == "Role" and .metadata.namespace == $ns)) | map({key: .metadata.name, value: (.rules // [])}) | from_entries) as $r
  | $all[]
  | select(.kind == "ClusterRoleBinding" or (.kind == "RoleBinding" and .metadata.namespace == $ns))
  | . as $b
  | (if $b.roleRef.kind == "ClusterRole" then $cr[$b.roleRef.name] else $r[$b.roleRef.name] end // []) as $rules
  | what($rules) as $w
  | select($w != "")
  | ($b.subjects // [])[]
  | [ .kind, ((.namespace // "") + (if .namespace then "/" else "" end) + .name), ($b.kind + "/" + $b.metadata.name), ($b.roleRef.kind + "/" + $b.roleRef.name), $w ]
  | @tsv' | sort -u | column -t -s $'\t' -N SUBJECT-KIND,SUBJECT,BINDING,ROLE,GRANTS
