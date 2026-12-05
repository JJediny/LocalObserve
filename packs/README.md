# Vendored osquery packs

`ossec-rootkit.conf` is the official osquery rootkit-detection pack, vendored
from `https://raw.githubusercontent.com/osquery/osquery/master/packs/ossec-rootkit.conf`
(pack version 1.4.5) so containerized osquery can load the path already
referenced by `osqueryd.conf` and `osqueryd-deep-forensic.conf`.

It is mounted read-only into the container by `docker-compose.yaml` (and by
`docker-compose.podman.yaml` for rootless Podman). Host systemd installs may
still download it to `/etc/osquery/packs/` as documented in `docs/osquery.md`;
the container no longer emits `Error reading the query pack named:
rootkit_detection` when the host file is absent.

Upstream source: https://github.com/osquery/osquery/tree/master/packs
