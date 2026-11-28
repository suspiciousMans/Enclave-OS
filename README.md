# Enclave OS

An agentic Linux appliance OS. It runs local models, routes to provider APIs under policy, runs agents in sandboxes, and keeps a tamper-evident audit log. Built on Fedora **bootc**: the OS is a signed container image with atomic updates and rollback.

See [docs/plan.md](docs/plan.md) for the full plan and feature list.

## Template structure

Every client build is three or four layers, each a Containerfile `FROM` the one below:

```
base/                 shared core: hardening, Enclave services, systemd units
  └─ editions/<hw>/   hardware layer: generic (CPU), nvidia, amd
       └─ desktops/gnome/   optional desktop layer (workstation boxes)
            └─ clients/<name>/   per-client overlay: client.json, agents, models, branding
```

Client-specific things live **only** in `clients/<name>/`. Fixes to `base/` reach every client on their next update.

### New client

```sh
build/new-client.sh acme nvidia      # copies clients/_template -> clients/acme
$EDITOR clients/acme/client.json     # desktop ("none" = headless, "gnome"), models, policy, agents
build/build.sh acme                  # builds base -> edition -> client image
```

## Layout

| Path | What |
|---|---|
| `base/` | Base image Containerfile + rootfs overlay (systemd units, default config) |
| `editions/` | Hardware editions (drivers, inference engines) |
| `clients/_template/` | Starting point for a client overlay |
| `services/gateway/` | `enclave-gateway`: OpenAI-compatible model router (local vs provider, by data class) with hash-chained audit log |
| `services/enclaved/` | `enclaved`: agent runtime (manifests to sandboxed systemd/Podman runs) |
| `build/` | Build and scaffolding scripts |

## Develop

```sh
cd services && go test ./...
```

## Status

Early scaffold (M0). It's not bootable on real hardware yet.
