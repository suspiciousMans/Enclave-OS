# Enclave OS

An agentic Linux appliance OS. It runs local models, routes to provider APIs under policy, runs agents in sandboxes, and keeps a tamper-evident audit log. Built on **CachyOS (Arch Linux)** made image-based with **bootc**: the OS is a signed container image with atomic updates and rollback. One universal image boots on any x86-64 machine: every GPU/NPU driver is included, and `enclave-hwdetect` picks the right inference engine (CUDA, ROCm, Vulkan or CPU) at boot.

See [docs/plan.md](docs/plan.md) for the full plan and feature list, [docs/console.md](docs/console.md)
for the console, and [docs/harness.md](docs/harness.md) for the Harness
contract.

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
| `services/enclave-ui` | `enclave-ui`: the box's own console — what the machine is, what it may do, what it has done ([docs/console.md](docs/console.md)) |
| `services/enclave-harness`, `services/harness` | `enclave-harness`: hashes, signs, verifies and installs Harness bundles; the bundle format shared with the console ([docs/harness.md](docs/harness.md)) |
| `harness/` | The reference Harness bundle: its manifest and two agent manifests; the demo builds the CLI into a staged copy before signing |
| `services/provider-stub` | `enclave-provider-stub`: a local stand-in for a hosted provider, used only by the demo to exercise the cloud path |
| `services/enclave-policy` | Policy packs (baseline, HIPAA-style lockdown, air-gapped) |
| `docs/harness.md` | The OS ↔ Harness contract: the four APIs, data classes, what neither side may do |
| `assets/brand/` | The wordmark, the mark and the 1920×1080 wallpaper (the SVG is the source) |
| `build/` | Build and scaffolding scripts; [snapshot.md](build/snapshot.md) explains how rolling repos are pinned |

## The console

Every image runs `enclave-ui` on loopback: **http://127.0.0.1:8099**. It shows the
machine as it is — the hardware the engine picked, the policy pack and its
checks, the agents and what they may reach, the hash-chained audit log, backups
and fleet enrolment — and it is where you talk to the local model. Sign-in is a
token generated on the box (`/var/lib/enclave/ui/admin-token`); there are no
accounts. See [docs/console.md](docs/console.md).

The desktop layers ship the Enclave wallpaper and a dark scheme (KDE
look-and-feel `com.enclave.desktop`, GNOME dconf), and open the console on
login.

## Develop

```sh
cd services && go test ./...
```

### Run it

```sh
demo/console-demo.sh up      # real services in /tmp/enclave-demo
demo/console-demo.sh seed    # a few real requests so the log has history
demo/console-demo.sh down    # stop everything
```

The demo needs llama.cpp built (`LLAMA=/path/to/llama-server`) and a small GGUF
model (`MODEL=/path/to/model.gguf`; the default is
`/tmp/models/qwen2.5-0.5b-instruct-q4_k_m.gguf`). `up` stops with a clear
message when either is missing, instead of pretending the engine answered.

The demo runs the shipped binaries: `enclave-hwdetect` sizes a model from
`/proc` and the PCI bus, llama.cpp serves it, `enclave-gateway` routes and
audits, `enclave-policy` applies and checks a pack, `enclave-backup` makes a
real encrypted archive, `enclave-fleetd` serves the device list, and the
console reads all of it. Nothing in the demo is mocked except
`enclave-provider-stub`, a loopback stand-in for a hosted provider that says
so in every answer (see [docs/console.md](docs/console.md)); the model answers
come from the local llama.cpp engine.

## Status

The code is here and every service builds and runs (the console demo runs them
in a tree under `/tmp` and needs llama.cpp for the engine); it is not bootable
on real hardware yet. Shipped: the base image
and unit files, the gateway with attested egress and an audit chain, the console,
the Harness bundle install, the policy packs, backups and fleet enrolment.
Not built yet: the installer ISO on real hardware, Secure Boot keys, AppArmor
profiles, a live desktop session, vLLM and MCP tools. Nothing above claims
those. The merge records for the two branches behind it are in
[docs/pr/](docs/pr/).

Proven on a running stack (`demo/console-demo.sh up`): local inference, the
data-class clamp, an attested cloud provider reached end to end through the
loopback stand-in, an unattested target refused before the socket, and a Harness bundle whose every file — plus
the deployed CLI and agent manifests — is hash-pinned by a pinned key, installed
through `enclave-harness install` (a tampered copy is refused) so the console's
Harness page reads 9/9 on an installed machine (with the Harness CLI on
`PATH` and `enclaved` running; a bare VM reads 6/9). Installing a bundle whose
agent declares a different
data class changes gateway enforcement on the next request, in the same gateway
process; a deployed copy that does not verify is refused with the last-known-good
policy left in force (`agents.reload` / `agents.drift` in the audit chain), and
that verified class map is persisted so a restart with the bundle gone still
enforces it rather than trusting the deployed files.

The cloud-path, data-class and Harness-verification results above need the
gateway hardening in `security/egress-hardening`, which landed on `main`
first; this branch adds the console on top, and `demo/console-demo.sh` passes
that PR's new gateway flags. The hardening also needed `egress.allow` in both
client images, which the merge added.

Not proven, and not claimed: booting on real hardware, Secure Boot keys,
AppArmor profiles, a live Plasma/GNOME session with the wallpaper, real fleet
machines (the list is `enclave-fleetd seed-demo` fixture data), and any real
hosted provider (the demo uses a loopback stand-in).
