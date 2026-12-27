Envelopes recorded from `observe.py` against a real Ceph v19.2.3 cluster started by
`hack/ceph-harness/cluster.sh` (one monitor, one mgr, three memstore OSDs on
three CRUSH hosts, size-3 / `min_size`-2 pools):

- `squid-19.2.3-base.json`: the healthy cluster as started (`ok_to_stop: true`
  for all three hosts).
- `squid-19.2.3-flags.json`: with `nodown` set cluster-wide, `noout` on the
  `harness-host-1` bucket, on the `hdd` device class, and on `osd.2`, captured
  right after the flag changes while PG rows still carry the prior epoch.
- `squid-19.2.3-oktostop-ebusy.json`: with `osd.2` killed and marked down,
  returning `-EBUSY` (`bad_become_inactive`) for `harness-host-0` and
  `harness-host-1` while `harness-host-2` evaluates with 0 PGs.

Regenerate all three with:

```sh
JITA_CEPH_UPDATE_FIXTURES=1 nix develop .#ceph-harness -c hack/ceph-harness/run.sh
```

The only edit applied by the recorder is dropping `available_modules` from the
`mgr dump` outputs to keep the files small; the parser ignores that field.
