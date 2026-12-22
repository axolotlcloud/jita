Envelopes from `observe.py` against a real Ceph v19.2.3 cluster started by
`hack/ceph-harness/cluster.sh` (one monitor, one mgr, three memstore OSDs on
three CRUSH hosts):

- `squid-19.2.3-base.json`: the cluster as started.
- `squid-19.2.3-flags.json`: with `nodown` set cluster-wide, `noout` on the
  `harness-host-1` bucket, on the `hdd` device class, and on `osd.2`.

The only edit is dropping `available_modules` from the `mgr dump` outputs to
keep the files small; the parser ignores that field.
