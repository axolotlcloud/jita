#!/usr/bin/env bash
# The Ceph v19.2.3 caps harness for jita-ceph-actuator. It starts a real
# cluster (cluster.sh), creates client.jita-observe with the caps declared in
# deploy/ceph-actuator/cephclient/cephclient.yaml, and runs TestRealCeph:
# positive controls through the actuator's own observer, compared with
# client.admin's view on three runs; EACCES, attributed in the audit log, for
# every command outside the caps; a wrong fsid; noout at every scope; an mgr
# failover; a hung monitor; and a down OSD.
#
#   nix develop .#ceph-harness -c hack/ceph-harness/run.sh
#
# Outside that shell, put Ceph 19.2.3 on PATH and set JITA_CEPH_PYTHON to an
# interpreter matching the rados binding; if `python3 -I` can't import rados
# from it, also set JITA_CEPH_PYTHON_SITE to the site-packages holding rados.
# CI runs it inside the actuator's own base image, quay.io/ceph/ceph:v19.2.3,
# with a prebuilt test binary in JITA_CEPH_HARNESS_TEST_BINARY.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
: "${JITA_CEPH_PYTHON:?set JITA_CEPH_PYTHON, or run inside nix develop .#ceph-harness}"

# Unix socket paths are limited to 107 bytes, so keep the cluster directory
# short.
work="$(mktemp -d "${TMPDIR:-/tmp}/jch.XXXXXX")"
port="${JITA_CEPH_HARNESS_MON_PORT:-$((40000 + RANDOM % 20000))}"
cleanup() {
  "$repo/hack/ceph-harness/cluster.sh" down "$work/cluster" || true
  rm -rf "$work"
}
trap cleanup EXIT

"$repo/hack/ceph-harness/cluster.sh" up "$work/cluster" "$port"

# The actuator runs `python3 -I`, which ignores PYTHONPATH. In the Ceph image
# rados is in the system site-packages; elsewhere, give the harness an
# interpreter whose own site-packages finds it.
python="$JITA_CEPH_PYTHON"
if ! "$python" -I -c 'import rados' 2> /dev/null; then
  : "${JITA_CEPH_PYTHON_SITE:?rados is not importable from JITA_CEPH_PYTHON; set JITA_CEPH_PYTHON_SITE}"
  "$JITA_CEPH_PYTHON" -m venv --without-pip "$work/venv"
  site="$("$work/venv/bin/python3" -I -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
  echo "$JITA_CEPH_PYTHON_SITE" > "$site/ceph.pth"
  python="$work/venv/bin/python3"
  "$python" -I -c 'import rados'
fi

export JITA_CEPH_HARNESS_DIR="$work/cluster"
export JITA_CEPH_HARNESS_PYTHON="$python"
export JITA_CEPH_HARNESS_MON_PORT="$port"
if [ -n "${JITA_CEPH_HARNESS_TEST_BINARY:-}" ]; then
  cd "$repo/internal/cephactuator"
  "$JITA_CEPH_HARNESS_TEST_BINARY" -test.count=1 -test.v -test.run '^TestRealCeph$'
else
  cd "$repo"
  go test -race -count=1 -v -run '^TestRealCeph$' ./internal/cephactuator/
fi
