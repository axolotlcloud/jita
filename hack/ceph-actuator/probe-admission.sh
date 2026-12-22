#!/usr/bin/env bash
# Attributed admission probes for jita-ceph-actuator, against each API server
# named on the command line. Run it after applying deploy/ceph-actuator/
# scaffolding (the policies, namespace, ServiceAccount, RBAC, Service, and
# NetworkPolicy) and before anything holding a credential exists.
#
# Every probe is a server-side dry run, so nothing is written. For each
# policy it sends a request that only that policy should refuse, and an
# otherwise identical request it must admit, so a refusal can't come from
# Pod Security or a missing object instead. Run it as a cluster admin: the
# probes impersonate the controllers the policies allow.
#
#   hack/ceph-actuator/probe-admission.sh --image ghcr.io/axolotlcloud/jita-ceph-actuator@sha256:… \
#     https://10.0.0.11:6443 https://10.0.0.12:6443 ...
set -euo pipefail

usage() { echo "usage: $0 --image <pinned image> <api-server-url>..." >&2; exit 2; }
[ "${1:-}" = --image ] && [ -n "${2:-}" ] || usage
image="$2"
shift 2
[ "$#" -gt 0 ] || usage
[[ "$image" =~ ^ghcr\.io/axolotlcloud/jita-ceph-actuator@sha256:[0-9a-f]{64}$ ]] || {
  echo "--image must be the pinned image, by digest" >&2
  exit 2
}

rsc=(--as system:serviceaccount:kube-system:replicaset-controller --as-group system:serviceaccounts --as-group system:authenticated)
argo=(--as system:serviceaccount:argocd:argocd-application-controller --as-group system:serviceaccounts --as-group system:authenticated)

# The actuator's Pod as the ReplicaSet controller creates it from the
# shipped template: valid under Pod Security's restricted profile.
pod() {
  cat << YAML
apiVersion: v1
kind: Pod
metadata:
  generateName: jita-ceph-actuator-probe-
  namespace: jita-ceph-actuator
  labels:
    app.kubernetes.io/name: jita-ceph-actuator
    app.kubernetes.io/part-of: jita
  ownerReferences:
    - apiVersion: apps/v1
      kind: ReplicaSet
      name: jita-ceph-actuator-probe
      uid: 00000000-0000-0000-0000-000000000001
      controller: true
spec:
  serviceAccountName: jita-ceph-actuator
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: actuator
      image: $1
      args:
        - --ceph-fsid=00000000-0000-0000-0000-000000000001
        - --caller-deployment-uid=00000000-0000-0000-0000-000000000001
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
      volumeMounts:
        - name: keyring
          mountPath: /etc/jita-ceph-actuator/keyring
          readOnly: true
        - name: tls
          mountPath: /etc/jita-ceph-actuator/tls
          readOnly: true
        - name: kube-api-access
          mountPath: /var/run/secrets/kubernetes.io/serviceaccount
          readOnly: true
  volumes:
    - name: keyring
      secret:
        secretName: jita-ceph-actuator-keyring
        items:
          - key: keyring
            path: keyring
    - name: tls
      secret:
        secretName: jita-ceph-actuator-tls
        items:
          - key: tls.crt
            path: tls.crt
          - key: tls.key
            path: tls.key
    - name: kube-api-access
      projected:
        sources:
          - serviceAccountToken:
              path: token
              expirationSeconds: 3600
          - configMap:
              name: kube-root-ca.crt
              items:
                - key: ca.crt
                  path: ca.crt
          - downwardAPI:
              items:
                - path: namespace
                  fieldRef:
                    fieldPath: metadata.namespace
YAML
}

issuer() {
  cat << YAML
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: $1
  namespace: jita-ceph-actuator
spec:
  selfSigned: {}
YAML
}

failed=0
refused() {
  local server="$1" policy="$2" what="$3" input="$4"
  shift 4
  local out
  if out="$(kubectl "$@" --server "$server" --dry-run=server -o name -f - <<< "$input" 2>&1)"; then
    echo "FAIL $server: $what was admitted" >&2
    failed=1
  elif ! grep -q "ValidatingAdmissionPolicy '$policy'" <<< "$out"; then
    echo "FAIL $server: $what was refused, but not by $policy: $out" >&2
    failed=1
  else
    echo "ok   $server: $policy refused $what"
  fi
}
admitted() {
  local server="$1" what="$2" input="$3"
  shift 3
  local out
  if out="$(kubectl "$@" --server "$server" --dry-run=server -o name -f - <<< "$input" 2>&1)" ||
    grep -q AlreadyExists <<< "$out"; then
    echo "ok   $server: admitted $what"
  else
    echo "FAIL $server: $what was refused: $out" >&2
    failed=1
  fi
}

configmap='{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "jita-ceph-actuator-probe", "namespace": "jita-ceph-actuator"}}'
for server in "$@"; do
  admitted "$server" "the actuator Pod from the ReplicaSet controller" "$(pod "$image")" create "${rsc[@]}"
  refused "$server" jita-ceph-actuator-template "the same Pod with another image" "$(pod busybox)" create "${rsc[@]}"
  refused "$server" jita-ceph-actuator-writers "the same Pod from this user" "$(pod "$image")" create
  refused "$server" jita-ceph-actuator-writers "a ConfigMap from this user" "$configmap" create
  admitted "$server" "the shipped self-signed Issuer from Argo CD" "$(issuer jita-ceph-actuator-selfsigned)" create "${argo[@]}"
  refused "$server" jita-ceph-actuator-certificates "another Issuer from Argo CD" "$(issuer jita-ceph-actuator-probe)" create "${argo[@]}"
done
exit "$failed"
