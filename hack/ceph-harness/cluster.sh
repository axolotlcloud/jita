#!/usr/bin/env bash
# Starts or stops a throwaway Ceph cluster for the caps harness: one monitor,
# one mgr, and three memstore OSDs on three CRUSH hosts, all unprivileged on
# 127.0.0.1 and msgr2 only. It needs the Ceph binaries on PATH.
#
#   cluster.sh up <dir> [mon-port]   # prints nothing; <dir>/ceph.conf is the admin conf
#   cluster.sh down <dir>
set -euo pipefail

cmd="${1:?usage: cluster.sh up|down <dir> [mon-port]}"
dir="${2:?usage: cluster.sh up|down <dir> [mon-port]}"
mon_port="${3:-43300}"

stop_all() {
  local pidfile pid
  for pidfile in "$dir"/run/*.pid; do
    [ -e "$pidfile" ] || continue
    pid="$(cat "$pidfile")"
    kill -CONT "$pid" 2> /dev/null || true
    kill "$pid" 2> /dev/null || true
  done
  for pidfile in "$dir"/run/*.pid; do
    [ -e "$pidfile" ] || continue
    pid="$(cat "$pidfile")"
    for _ in $(seq 50); do
      kill -0 "$pid" 2> /dev/null || break
      sleep 0.1
    done
    kill -9 "$pid" 2> /dev/null || true
    rm -f "$pidfile"
  done
}

if [ "$cmd" = down ]; then
  stop_all
  exit 0
fi
[ "$cmd" = up ] || { echo "unknown command $cmd" >&2; exit 2; }

ceph-mon --version | grep -q '^ceph version 19\.2\.3 ' || {
  echo "the harness needs Ceph 19.2.3, found: $(ceph-mon --version)" >&2
  exit 1
}

mkdir -p "$dir"/{run,log,mon,mgr,osd}
fsid="$(cat /proc/sys/kernel/random/uuid)"
port_min=$((mon_port + 100))
cat > "$dir/ceph.conf" << EOF
[global]
fsid = $fsid
mon_host = [v2:127.0.0.1:$mon_port]
public_addr = 127.0.0.1
ms_bind_msgr1 = false
ms_bind_port_min = $port_min
ms_bind_port_max = $((port_min + 99))
auth_cluster_required = cephx
auth_service_required = cephx
auth_client_required = cephx
run_dir = $dir/run
pid_file = $dir/run/\$name.pid
admin_socket =
log_file = $dir/log/\$name.log
keyring = $dir/keyring
mon_data = $dir/mon/\$cluster-\$id
mgr_data = $dir/mgr/\$cluster-\$id
osd_data = $dir/osd/\$cluster-\$id
osd_objectstore = memstore
memstore_device_bytes = 268435456
osd_pool_default_size = 2
osd_pool_default_min_size = 1
mon_warn_on_pool_no_redundancy = false
mon_max_pg_per_osd = 1000
osd_crush_update_on_start = true
mgr_initial_modules = balancer
EOF

ceph-authtool --create-keyring "$dir/keyring" --gen-key -n mon. --cap mon 'allow *' > /dev/null
ceph-authtool "$dir/keyring" --gen-key -n client.admin \
  --cap mon 'allow *' --cap osd 'allow *' --cap mgr 'allow *' --cap mds 'allow *' > /dev/null
monmaptool --create --addv a "[v2:127.0.0.1:$mon_port]" --fsid "$fsid" "$dir/monmap" > /dev/null
ceph-mon -c "$dir/ceph.conf" --mkfs -i a --monmap "$dir/monmap" --keyring "$dir/keyring"
ceph-mon -c "$dir/ceph.conf" -i a

admin=(ceph -c "$dir/ceph.conf" --connect-timeout 20)
for _ in $(seq 30); do
  "${admin[@]}" -s > /dev/null 2>&1 && break
  sleep 1
done
"${admin[@]}" -s > /dev/null

mkdir -p "$dir/mgr/ceph-x"
"${admin[@]}" auth get-or-create mgr.x mon 'allow profile mgr' osd 'allow *' mds 'allow *' \
  -o "$dir/mgr/ceph-x/keyring"
ceph-mgr -c "$dir/ceph.conf" -i x --keyring "$dir/mgr/ceph-x/keyring"

for i in 0 1 2; do
  uuid="$(cat /proc/sys/kernel/random/uuid)"
  id="$("${admin[@]}" osd new "$uuid")"
  mkdir -p "$dir/osd/ceph-$id"
  ceph-authtool --create-keyring "$dir/osd/ceph-$id/keyring" --gen-key -n "osd.$id" > /dev/null
  "${admin[@]}" auth add "osd.$id" osd 'allow *' mon 'allow profile osd' mgr 'allow profile osd' \
    -i "$dir/osd/ceph-$id/keyring" > /dev/null
  ceph-osd -c "$dir/ceph.conf" -i "$id" --mkfs --osd-uuid "$uuid" \
    --keyring "$dir/osd/ceph-$id/keyring" > /dev/null 2>&1
  ceph-osd -c "$dir/ceph.conf" -i "$id" --keyring "$dir/osd/ceph-$id/keyring" \
    --crush-location "root=default host=harness-host-$i"
done

for _ in $(seq 120); do
  if "${admin[@]}" mgr dump -f json 2> /dev/null | grep -q '"available": *true' &&
    [ "$("${admin[@]}" osd stat -f json | sed -n 's/.*"num_up_osds": *\([0-9]*\).*/\1/p')" = 3 ]; then
    break
  fi
  sleep 1
done
"${admin[@]}" osd pool create harness 16 16 replicated > /dev/null 2>&1
"${admin[@]}" osd pool application enable harness rbd > /dev/null 2>&1
for _ in $(seq 120); do
  if "${admin[@]}" pg stat -f json 2> /dev/null | grep -q '"active+clean"' &&
    ! "${admin[@]}" pg stat 2> /dev/null | grep -qE 'creating|peering|unknown|activating'; then
    exit 0
  fi
  sleep 1
done
echo "the harness cluster did not become active+clean" >&2
"${admin[@]}" -s >&2 || true
exit 1
