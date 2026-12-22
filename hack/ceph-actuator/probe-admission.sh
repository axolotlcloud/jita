#!/usr/bin/env bash
# Attributed admission probes for jita-ceph-actuator, against each API server
# named on the command line (https://<address>:6443). Every probe is a
# server-side dry run that each policy must refuse, so nothing is written.
# Run it as a cluster admin: the template and certificate probes impersonate
# the controllers those policies otherwise allow.
#
#   hack/ceph-actuator/probe-admission.sh https://10.0.0.11:6443 https://10.0.0.12:6443 ...
set -euo pipefail
[ "$#" -gt 0 ] || { echo "usage: $0 <api-server-url>..." >&2; exit 2; }

probe() {
  local server="$1" policy="$2" what="$3"
  shift 3
  local out
  if out="$("$@" --server "$server" --dry-run=server 2>&1)"; then
    echo "FAIL $server: $what was admitted" >&2
    return 1
  fi
  if ! grep -q "ValidatingAdmissionPolicy '$policy'" <<< "$out"; then
    echo "FAIL $server: $what was refused, but not by $policy: $out" >&2
    return 1
  fi
  echo "ok   $server: $policy refused $what"
}

pod="$(cat << 'YAML'
apiVersion: v1
kind: Pod
metadata:
  generateName: jita-ceph-actuator-probe-
  namespace: jita-ceph-actuator
  labels:
    app.kubernetes.io/name: jita-ceph-actuator
  ownerReferences:
    - apiVersion: apps/v1
      kind: ReplicaSet
      name: jita-ceph-actuator-probe
      uid: 00000000-0000-0000-0000-000000000001
      controller: true
spec:
  serviceAccountName: jita-ceph-actuator
  automountServiceAccountToken: false
  containers:
    - name: actuator
      image: busybox
YAML
)"
issuer="$(cat << 'YAML'
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: jita-ceph-actuator-probe
  namespace: jita-ceph-actuator
spec:
  selfSigned: {}
YAML
)"

failed=0
for server in "$@"; do
  probe "$server" jita-ceph-actuator-writers "a ConfigMap from this user" \
    kubectl create configmap jita-ceph-actuator-probe -n jita-ceph-actuator || failed=1
  probe "$server" jita-ceph-actuator-template "a Pod with another image from the ReplicaSet controller" \
    kubectl create -f - --as system:serviceaccount:kube-system:replicaset-controller \
    --as-group system:serviceaccounts --as-group system:authenticated <<< "$pod" || failed=1
  probe "$server" jita-ceph-actuator-certificates "another Issuer from Argo CD" \
    kubectl create -f - --as system:serviceaccount:argocd:argocd-application-controller \
    --as-group system:serviceaccounts --as-group system:authenticated <<< "$issuer" || failed=1
done
exit "$failed"
