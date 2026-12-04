# The agent network

Every agent runs as a transient Podman container on one bridge,
`enclave-agents` (`10.89.7.0/24`). The bridge is created with `--internal`:
no NAT and no default route, so an agent has no route off the box. It shares
the bridge with the other agents, so agents are not isolated from each other;
the gateway on the host side (`10.89.7.1`) is the service they are meant to
reach, and `demo/vm-demo.sh` checks that path in the VM demo. `enclaved`
replaces a bridge left over from an older build that lacks `--internal`
instead of using it, because a warning is not a control.

- **Models only through the gateway.** The agent's `OPENAI_BASE_URL` points at
  `http://gateway.enclave:8088/v1`; the gateway injects the provider key, so
  an agent never holds one.
- **No egress declarations.** An agent manifest may not declare `egress`:
  there is no egress proxy for it to use, and a label nothing reads is worse
  than a refusal. A request's data class still decides whether the gateway
  may route it to a provider.
- **The gateway port is closed to the outside.** nftables accepts `:8088` only
  on a `podman*` interface from `10.89.7.0/24` (and on loopback), and drops
  `:8081` and `:8088` everywhere else. On the bridge only DNS (`:53`) and the
  gateway are reachable: everything else an agent could reach on the host (the
  fleet control plane on `:8443`, the setup wizard, the console's `:8099`) is
  dropped. The console's `:8099` (added by the console branch) is safe
  because it binds loopback only.
  The boot health check fails when `nftables.service` is not active or the
  drop rule is missing, so a ruleset that did not load rolls back instead of
  leaving the port open.
- **Cloud egress must be attested.** A cloud backend is dialled only if its
  host (`api.anthropic.com`, or `host:port`) is named in `egress.allow` in
  `/etc/enclave/gateway.json`. There is no default: with no list, no cloud
  backend is reachable, so an upgrade that needs providers must add the entry.
  A non-loopback target must also be `https` — the provider key is in the
  request headers, and over plain http it would leave the box in cleartext.
  A refusal is added to the same hash-chained audit log as an
  `egress.refused` entry, and the request is refused whether or not that
  record can be written. If the `model.route` record cannot be written, a
  cloud request is not sent at all (a local one is still served).
- **Mounts stay on the box.** A mount host must resolve (deepest existing
  ancestor and all) inside `/var/lib/enclave` or `/srv`; a symlink, including a
  dangling one, that leaves those trees is refused before Podman runs.
- **No capabilities and no privileges.** `--cap-drop=all`,
  `--security-opt=no-new-privileges`, `--read-only`, `--user=65534:65534`,
  `--pids-limit=256`, a memory cap and a CPU quota; `--runtime=runsc` when the
  manifest asks for gVisor isolation.
