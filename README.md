# Enclave OS

An agentic Linux appliance OS. It runs local models, routes to provider APIs under policy, runs agents in sandboxes, and keeps a tamper-evident audit log. Built on **CachyOS (Arch Linux)** made image-based with **bootc**: the OS is a signed container image with atomic updates and rollback. One universal image boots on any x86-64 machine: every GPU/NPU driver is included, and `enclave-hwdetect` picks the right inference engine (CUDA, ROCm, Vulkan or CPU) at boot.

See [docs/plan.md](docs/plan.md) for the full plan and feature list.

## Template structure

Every client build is two or three layers, each a Containerfile `FROM` the one below:

```
base/                     universal image: CachyOS kernel, all drivers, Enclave services
  └─ desktops/<kde|gnome>/   optional desktop layer (workstation boxes)
       └─ clients/<name>/      per-client overlay: client.json, agents, policy, branding
```

Client-specific things live **only** in `clients/<name>/`. Fixes to `base/` reach every client on their next update.

### New client

```sh
build/new-client.sh acme kde         # copies clients/_template -> clients/acme
$EDITOR clients/acme/client.json     # desktop (none|kde|gnome), cpu_level, models, policy, fleet
build/build.sh acme                  # builds base -> desktop -> client image
```

## Layout

| Path | What |
|---|---|
| `base/` | Base image Containerfile + rootfs overlay (systemd units, default config) |
| `desktops/` | Optional KDE / GNOME layers |
| `clients/_template/` | Starting point for a client overlay |
| `services/gateway/` | `enclave-gateway`: OpenAI-compatible model router (local vs provider, by data class) with hash-chained audit log |
| `services/hwdetect/` | `enclave-hwdetect`: picks the inference engine for the GPUs/NPUs present |
| `services/enclaved/` | `enclaved`: agent runtime (manifests to sandboxed systemd/Podman runs) |
| `services/fleet*` | Fleet control plane and agent: dashboard with machine health, staged updates, remote lock/wipe ([docs/fleet.md](docs/fleet.md)) |
| `services/enclave-setup` | First-boot setup wizard ([docs/admin.md](docs/admin.md)) |
| `services/enclave-backup` | Encrypted backup and restore |
| `services/enclave-sso`, `services/oidc` | Staff sign-in: Active Directory / Google, OIDC for web |
| `services/enclave-policy` | Policy packs (baseline, HIPAA-style lockdown, air-gapped) |
| `build/` | Build and scaffolding scripts; [snapshot.md](build/snapshot.md) explains how rolling repos are pinned |

## Develop

```sh
cd services && go test ./...
```

## Status

Early scaffold (M0). It's not bootable on real hardware yet.
