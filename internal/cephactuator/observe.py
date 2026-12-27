"""Read-only Ceph observer for jita-ceph-actuator.

jita-ceph-actuator embeds this file and runs it as `python3 -I -c <source>`
once per observation cycle. It reads one JSON object on stdin:

    {"user": "jita-observe", "keyring": "/path/keyring",
     "mon_host": "[v2:10.0.0.1:3300],[v2:10.0.0.2:3300]", "timeout": 10}

and writes one JSON object on stdout. It takes no command input: the commands
below are the only ones it sends, all in one authenticated librados session
and all to a monitor. The monitor checks this user's exact command caps and
proxies `pg dump`, `balancer status`, and `osd ok-to-stop` to the active mgr
itself, so the user needs no mgr caps and never opens an mgr session. (Sending them directly to
the mgr would need the mgrmap subscription, which Squid grants only with
`allow service mon r`, and that also allows `config dump` and `log last`.)
The CephX user's caps, not this file, are what keep the session read-only.

It must run on the Python of the Ceph v19.2.3 image (3.9), so it avoids newer
syntax.
"""

import json
import sys
import time

ZERO_FSID = "00000000-0000-0000-0000-000000000000"
# Larger outputs are dropped, not truncated: a cut JSON document is no
# evidence.
MAX_OUTPUT_BYTES = 32 << 20
MAX_OUTS_BYTES = 1024
MAX_OK_TO_STOP_HOSTS = 64


def _client_conf(cfg):
    timeout = str(int(cfg["timeout"]))
    return {
        "mon_host": cfg["mon_host"],
        "keyring": cfg["keyring"],
        "auth_client_required": "cephx",
        # msgr2 secure mode: CephX mutual authentication plus encryption.
        "ms_client_mode": "secure",
        "ms_mon_client_mode": "secure",
        "admin_socket": "",
        "log_to_file": "false",
        "log_file": "",
        "log_to_stderr": "false",
        "err_to_stderr": "true",
        "client_mount_timeout": timeout,
        "rados_mon_op_timeout": timeout,
        "rados_osd_op_timeout": timeout,
    }


def connect(cfg):
    """Connects as cfg["user"] and returns once the session has a live monmap.

    The client conf carries no fsid. librados first bootstraps the monmap and
    this user's central config from a monitor that passed CephX mutual
    authentication, then takes the fsid from that monmap, so get_fsid() is
    evidence of which cluster answered, not an echo of local config. Options
    set here are set at override level, so central config can't replace them.
    """
    import rados  # noqa: PLC0415 - imported late so tests can load this file without librados

    cluster = rados.Rados(rados_id=cfg["user"], conffile="/dev/null", conf=_client_conf(cfg))
    cluster.connect(timeout=int(cfg["timeout"]))
    deadline = time.monotonic() + float(cfg["timeout"])
    while cluster.get_fsid() == ZERO_FSID:
        if time.monotonic() > deadline:
            cluster.shutdown()
            raise RuntimeError("no monmap from the monitors before the timeout")
        time.sleep(0.05)
    return cluster


def _text(buf, limit):
    if len(buf) > limit:
        return None
    return buf.decode("utf-8", "strict")


def mon(cluster, name, cmd, timeout):
    """Sends one command to a monitor and records when it ran."""
    rec = {"name": name, "started": time.time()}
    try:
        ret, out, outs = cluster.mon_command(json.dumps(cmd), b"", timeout=timeout)
    except Exception as e:  # noqa: BLE001 - every failure is reported, none is retried
        rec["finished"] = time.time()
        rec["ret"] = -getattr(e, "errno", 0) if getattr(e, "errno", 0) else -5
        rec["error"] = (type(e).__name__ + ": " + str(e))[:MAX_OUTS_BYTES]
        return rec
    rec["finished"] = time.time()
    rec["ret"] = ret
    rec["outs"] = (outs or "")[:MAX_OUTS_BYTES]
    text = _text(out, MAX_OUTPUT_BYTES)
    if text is None:
        rec["error"] = "output larger than %d bytes" % MAX_OUTPUT_BYTES
    else:
        rec["out"] = text
    return rec


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _host_osds_from_tree(tree_rec):
    """Returns ([(host_name, sorted_osd_ids), ...], error_str) from osd-tree."""
    if tree_rec.get("ret") != 0 or "out" not in tree_rec:
        return None, "no osd tree to determine host OSDs"
    try:
        doc = json.loads(tree_rec["out"])
    except ValueError:
        return None, "malformed osd tree JSON"
    if not isinstance(doc, dict) or not isinstance(doc.get("nodes"), list):
        return None, "osd tree missing nodes"
    by_id = {}
    for n in doc["nodes"]:
        if not isinstance(n, dict) or not _is_int(n.get("id")):
            return None, "osd tree has malformed node"
        by_id[n["id"]] = n

    def collect_osds(bucket_id, seen):
        if bucket_id in seen:
            return []
        seen.add(bucket_id)
        node = by_id.get(bucket_id)
        if not isinstance(node, dict):
            return []
        children = node.get("children")
        if not isinstance(children, list):
            return []
        out = []
        for c in children:
            if not _is_int(c):
                raise ValueError("non-integer child id in osd tree")
            if c >= 0:
                out.append(c)
            else:
                out.extend(collect_osds(c, seen))
        return out

    hosts = []
    seen_names = set()
    try:
        for n in doc["nodes"]:
            if n.get("type") != "host":
                continue
            name = n.get("name")
            if not isinstance(name, str) or not name or name in seen_names:
                return None, "malformed or duplicate host bucket in osd tree"
            seen_names.add(name)
            osd_ids = sorted(set(collect_osds(n["id"], set())))
            for osd_id in osd_ids:
                if not _is_int(osd_id) or osd_id < 0:
                    return None, "invalid OSD id in osd tree"
            hosts.append((name, osd_ids))
    except ValueError as e:
        return None, str(e)
    if not hosts:
        return None, "no host buckets in osd tree"
    if len(hosts) > MAX_OK_TO_STOP_HOSTS:
        return None, "more than %d CRUSH hosts" % MAX_OK_TO_STOP_HOSTS
    hosts.sort(key=lambda pair: pair[0])
    return hosts, ""


def observe(cluster, timeout, ok_to_stop_timeout=None):
    """Runs the fixed read-only command list. The order matters: the OSD tree
    is read at the osd dump's epoch, the mgr map is read before and after the
    mgr-served commands (pg dump, balancer status, and per-host osd
    ok-to-stop) so a failover in between is visible, and osd dump is read
    again after ok-to-stop (keeping only epoch and fsid) so an OSDMap change
    during the loop is visible."""
    if ok_to_stop_timeout is None or ok_to_stop_timeout <= 0:
        ok_to_stop_timeout = max(timeout * 2, 1)
    results = []
    results.append(mon(cluster, "status", {"prefix": "status", "format": "json"}, timeout))
    results.append(mon(cluster, "health", {"prefix": "health", "detail": "detail", "format": "json"}, timeout))
    dump = mon(cluster, "osd-dump", {"prefix": "osd dump", "format": "json"}, timeout)
    results.append(dump)
    epoch = None
    if dump.get("ret") == 0 and "out" in dump:
        try:
            e = json.loads(dump["out"]).get("epoch")
            if _is_int(e) and e > 0:
                epoch = e
        except ValueError:
            pass
    if epoch is None:
        tree = {"name": "osd-tree", "ret": -22, "error": "no osd dump epoch to read the tree at"}
    else:
        tree = mon(cluster, "osd-tree", {"prefix": "osd tree", "epoch": epoch, "format": "json"}, timeout)
    results.append(tree)
    host_osds, ok_to_stop_error = _host_osds_from_tree(tree)
    results.append(mon(cluster, "mgr-dump-before", {"prefix": "mgr dump", "format": "json"}, timeout))
    mgr_before = results[-1]
    results.append(mon(cluster, "pg-dump", {"prefix": "pg dump", "format": "json"}, timeout))
    results.append(mon(cluster, "balancer-status", {"prefix": "balancer status", "format": "json"}, timeout))
    ok_to_stop = []
    if not ok_to_stop_error and mgr_before.get("ret") != 0:
        ok_to_stop_error = "mgr dump before failed"
    if not ok_to_stop_error:
        loop_deadline = time.monotonic() + float(ok_to_stop_timeout)
        for host, osd_ids in host_osds:
            if not osd_ids:
                ok_to_stop.append(
                    {
                        "name": "osd-ok-to-stop",
                        "host": host,
                        "osds": [],
                        "ret": -22,
                        "error": "host has no OSDs",
                    }
                )
                continue
            # Strictly validate OSD IDs as non-negative integers so Ceph
            # wildcards ("any", "all", "*") or arbitrary strings can never be sent.
            ids = []
            valid_ids = True
            for osd_id in osd_ids:
                if not _is_int(osd_id) or osd_id < 0:
                    valid_ids = False
                    break
                ids.append(str(osd_id))
            if not valid_ids:
                ok_to_stop.append(
                    {
                        "name": "osd-ok-to-stop",
                        "host": host,
                        "osds": [],
                        "ret": -22,
                        "error": "invalid OSD id",
                    }
                )
                continue
            remaining = loop_deadline - time.monotonic()
            if remaining <= 0:
                ok_to_stop.append(
                    {
                        "name": "osd-ok-to-stop",
                        "host": host,
                        "osds": osd_ids,
                        "ret": -110,
                        "error": "ok-to-stop loop deadline exceeded",
                    }
                )
                continue
            call_timeout = min(timeout, max(1, int(remaining)))
            rec = mon(cluster, "osd-ok-to-stop", {"prefix": "osd ok-to-stop", "ids": ids, "format": "json"}, call_timeout)
            rec["host"] = host
            rec["osds"] = osd_ids
            ok_to_stop.append(rec)
    osd_after = mon(cluster, "osd-dump-after", {"prefix": "osd dump", "format": "json"}, timeout)
    if osd_after.get("ret") == 0 and "out" in osd_after:
        try:
            doc = json.loads(osd_after["out"])
            e = doc.get("epoch") if isinstance(doc, dict) else None
            fsid = doc.get("fsid") if isinstance(doc, dict) else None
            if _is_int(e) and e > 0 and isinstance(fsid, str):
                osd_after["out"] = json.dumps({"epoch": e, "fsid": fsid})
            else:
                osd_after.pop("out", None)
                osd_after["error"] = "osd-dump-after missing valid epoch or fsid"
        except ValueError:
            osd_after.pop("out", None)
            osd_after["error"] = "malformed osd-dump-after JSON"
    results.append(osd_after)
    results.append(mon(cluster, "mgr-dump-after", {"prefix": "mgr dump", "format": "json"}, timeout))
    return results, ok_to_stop, ok_to_stop_error


def main():
    cfg = json.loads(sys.stdin.read(65536))
    for key in ("user", "keyring", "mon_host", "timeout"):
        if key not in cfg:
            raise ValueError("missing " + key)
    started = time.time()
    cluster = connect(cfg)
    try:
        session_fsid = cluster.get_fsid()
        connected = time.time()
        ok_timeout = cfg.get("ok_to_stop_timeout")
        if ok_timeout is not None:
            ok_timeout = int(ok_timeout)
        results, ok_to_stop, ok_to_stop_error = observe(cluster, int(cfg["timeout"]), ok_timeout)
        end_fsid = cluster.get_fsid()
    finally:
        cluster.shutdown()
    out = {
        "version": 1,
        "started": started,
        "connected": connected,
        "finished": time.time(),
        "sessionFSID": session_fsid,
        "endFSID": end_fsid,
        "results": results,
        "okToStop": ok_to_stop,
    }
    if ok_to_stop_error:
        out["okToStopError"] = ok_to_stop_error
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
