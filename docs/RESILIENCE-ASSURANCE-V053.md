# v0.5.3 PVE resilience sources: non-mutating correctness and acceptance

## Sources and selected official endpoints

- [pve-ha-manager Status.pm](https://github.com/proxmox/pve-ha-manager/blob/master/src/PVE/API2/HA/Status.pm): GET \`/cluster/ha/status/current\`; requires \`Sys.Audit\`, includes optional quorum and HA service states.
- [pve-ha-manager Resources.pm](https://github.com/proxmox/pve-ha-manager/blob/master/src/PVE/API2/HA/Resources.pm): GET \`/cluster/ha/resources\`; requires \`Sys.Audit\`.
- [pve-manager Replication.pm](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Replication.pm): GET \`/nodes/{node}/replication\`; caller filtered by per-guest \`VM.Audit\`.
- [pve-manager Cluster/Ceph.pm](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Cluster/Ceph.pm): GET \`/cluster/ceph/status\`; requires \`Sys.Audit\` OR \`Datastore.Audit\`, and initialized Ceph.

The collector uses only these four GETs; fixed arguments are enforced by \`command.allowed()\` and no new potentially mutating command is allowed. The SafeRunner projects all four response shapes **before** writing evidence.

## Data minimization

The saved schema is limited to caller-visible counts, HA quorum boolean, explicit service/configuration/replication errors, Ceph HEALTH_OK/WARN/ERR, and OSD count fields. Usernames, node identifiers, resource IDs, VM IDs, Ceph FSIDs, URL tokens and free-text error strings never enter new evidence. Malformed response, denied permission, missing optional daemon, output overflow or mismatched shape is UNKNOWN.

## Tests and caveats

\`tests/test_v053_resilience.py\` validates GET allowlist, no mutation verbs, secret-bearing fixture isolation, explicit HA/replication/Ceph failure signals, missing-service unknown and non-string replication error treatment.

The feature is **not** a Ceph PG/object scrub, a storage replication consistency test, an HA failover test, or a comprehensive full-cluster risk certification. It cannot prove backup restore success and does not connect other cluster nodes. Real PVE 8/9 tests are pending; the GitHub Actions tests use controlled fixtures.
