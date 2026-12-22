"""Read-only Ceph observer for jita-ceph-actuator.

jita-ceph-actuator embeds this file and runs it as `python3 -I -c <source>`
once per observation cycle. It reads one JSON object on stdin:

    {"user": "jita-observe", "keyring": "/path/keyring",
     "mon_host": "[v2:10.0.0.1:3300],[v2:10.0.0.2:3300]", "timeout": 10}

and writes one JSON object on stdout. It takes no command input: the commands
below are the only ones it sends, all in one authenticated librados session
and all to a monitor. The monitor checks this user's exact command caps and
proxies `pg dump` and `balancer status` to the active mgr itself, so the user
needs no mgr caps and never opens an mgr session. (Sending them directly to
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


def observe(cluster, timeout):
    """Runs the fixed read-only command list. The order matters: the OSD tree
    is read at the osd dump's epoch, and the mgr map is read before and after
    the two mgr-served commands so a failover in between is visible."""
    results = []
    results.append(mon(cluster, "status", {"prefix": "status", "format": "json"}, timeout))
    results.append(mon(cluster, "health", {"prefix": "health", "detail": "detail", "format": "json"}, timeout))
    dump = mon(cluster, "osd-dump", {"prefix": "osd dump", "format": "json"}, timeout)
    results.append(dump)
    epoch = None
    if dump.get("ret") == 0 and "out" in dump:
        try:
            e = json.loads(dump["out"]).get("epoch")
            if isinstance(e, int) and not isinstance(e, bool) and e > 0:
                epoch = e
        except ValueError:
            pass
    if epoch is None:
        results.append({"name": "osd-tree", "ret": -22, "error": "no osd dump epoch to read the tree at"})
    else:
        results.append(mon(cluster, "osd-tree", {"prefix": "osd tree", "epoch": epoch, "format": "json"}, timeout))
    results.append(mon(cluster, "mgr-dump-before", {"prefix": "mgr dump", "format": "json"}, timeout))
    results.append(mon(cluster, "pg-dump", {"prefix": "pg dump", "format": "json"}, timeout))
    results.append(mon(cluster, "balancer-status", {"prefix": "balancer status", "format": "json"}, timeout))
    results.append(mon(cluster, "mgr-dump-after", {"prefix": "mgr dump", "format": "json"}, timeout))
    return results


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
        results = observe(cluster, int(cfg["timeout"]))
        end_fsid = cluster.get_fsid()
    finally:
        cluster.shutdown()
    json.dump(
        {
            "version": 1,
            "started": started,
            "connected": connected,
            "finished": time.time(),
            "sessionFSID": session_fsid,
            "endFSID": end_fsid,
            "results": results,
        },
        sys.stdout,
    )


if __name__ == "__main__":
    main()
