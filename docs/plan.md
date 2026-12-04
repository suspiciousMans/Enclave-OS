# Enclave OS — Plan and Feature List

_Draft, 2026-11-28. Scaffold lives in suspiciousMans/enclave-os._

## 1. What it is

Enclave OS is a Linux distribution that ships as a sealed appliance image for running AI agents on a client's own hardware. Out of the box it serves local models, routes to provider APIs (Anthropic, OpenAI, Google, etc.) when policy allows, runs agents in sandboxes, and logs every action. It's like "Octopus OS" in spirit: an OS where agents are first-class workloads, not apps you bolt on.

Design goals, in order:
1. **Data stays put by default.** Local inference first. Cloud calls only when policy allows, and every call is logged.
2. **Can't brick, can't drift.** An image-based, read-only root with atomic updates and automatic rollback.
3. **Agents are contained.** Each agent gets least privilege, its own sandbox, and a human approval gate for risky actions.
4. **Client-controlled fleet.** The client updates, monitors and audits their own boxes with a fleet server they run. Enclave (the company) never monitors client computers and hosts no fleet service.
5. **General-purpose.** Nothing sector-specific in the OS. Per-client logic lives in Enclave Harness.

## 2. Base and component picks

_Revised 2026-11-28: James chose an Arch base like CachyOS, with all hardware supported out of the box._

| Layer | Pick | Taken from | Why |
|---|---|---|---|
| Kernel | `linux-cachyos` (BORE scheduler, sched_ext, performance patches) | CachyOS | It's fast and new: fresh GPU and NPU support lands quickly. CachyOS ships prebuilt NVIDIA modules per kernel. |
| Packages | CachyOS repos (x86-64-v3 optimised) + Arch `core`/`extra`, with a baseline x86-64 build for old CPUs | CachyOS / Arch | Huge package set, newest drivers, and CPU-optimised builds give a real speed win for inference glue code. |
| Taming rolling release | **Date-pinned repo snapshots we host**, promoted edge → candidate → stable | Arch Linux Archive idea | Clients get Arch freshness without surprise breakage: only tested snapshots reach boxes. See `build/snapshot.md`. |
| Image model / updates | **bootc** on Arch (bootc from the AUR, the same approach as bootcrew/arch-bootc), composefs, read-only `/usr` | bootc / ostree | Atomic A/B updates, instant rollback, and the OS is a signed container image. |
| Health-checked updates | `enclave-health` + `bootc rollback` | Our own (replaces Fedora's greenboot) | Three failed boots of a new image roll it back automatically. |
| Hardware support | **One universal image with every driver baked in**, plus `enclave-hwdetect` at boot | CachyOS chwd profiles | Any box boots and works without picking an edition. chwd decides which packages we include; hwdetect picks CUDA / ROCm / Vulkan / CPU at runtime. |
| Init | systemd (credentials, sandboxed units, cryptenroll) | Arch / upstream | Per-service sandboxing for agents, plus TPM-sealed secrets. |
| Package manager | pacman at image-build time only. At runtime: containers + Flatpak. Nix as an optional dev shell | Arch / Flathub / NixOS | Nobody installs packages on a live box, so changes ship as new images. |
| GPU / accel stack | NVIDIA open modules + CUDA, AMD ROCm, Intel compute-runtime/Level Zero, Mesa Vulkan for everything else, NPU drivers | CachyOS / Arch | Covers every realistic client box. Vulkan llama.cpp is the universal fallback. |
| Mandatory access control | **AppArmor + Landlock** (plus Yama and lockdown) | Arch / CachyOS / Ubuntu policy work | Arch has no maintained SELinux policy. AppArmor profiles confine Enclave services and agent containers. |
| Extra hardening | sysctl hardening, USBGuard, kernel lockdown, hardened_malloc (later) | secureblue / Kicksecure / GrapheneOS | Proven hardening sets, chosen to avoid breaking GPU workloads. |
| Boot trust | Secure Boot with our own keys via `sbctl`, TPM2 measured boot, LUKS2 unlocked by TPM2 + PIN | Arch | Disk is useless off-box, and tampering with the boot chain is detectable. |
| Containers | Podman (rootless) + Quadlet | Arch | Daemonless, rootless, integrates with systemd. |
| Strong isolation | gVisor by default for code-executing agents; Firecracker microVMs later | Google / AWS | Agent code never touches the host kernel directly. |
| Runtime security | auditd now, Tetragon (eBPF) later | Linux / Cilium | Kernel-level visibility per agent. |
| Admin UI | Cockpit + Enclave panel | Arch `extra` | Web console out of the box for headless boxes. |
| Desktop (optional) | KDE Plasma (CachyOS default) or GNOME | CachyOS / Arch | Clients choose `desktop: none / kde / gnome`. |

**Trade-offs we accept with Arch:** we run our own snapshot mirror and Secure Boot keys (Fedora gave us both for free), and we maintain AppArmor profiles instead of using ready-made SELinux policy. In return we get the newest drivers and kernels, broad hardware support and CachyOS performance.

## 3. Architecture

```
┌──────────────────────────── Enclave Harness (separate product) ─────────────────────────┐
│ per-client tools, workflows, skills, connectors, UI                                     │
└──────────────┬───────────────────────┬──────────────────────┬───────────────────────────┘
               │ Agent API             │ Model API            │ Policy/Audit API
┌──────────────▼───────────────────────▼──────────────────────▼───────────────────────────┐
│ enclaved (agent runtime)  │  enclave-gateway (model router)  │  enclave-policy + audit  │
│  scheduler, sandboxes,    │   OpenAI/Anthropic-compatible    │   OPA/Cedar rules,       │
│  MCP tool registry,       │   local ↔ provider routing,      │   approvals, hash-chained│
│  memory store, approvals  │   keys, budgets, redaction       │   log, OTel export       │
├───────────────────────────┴──────────────────────────────────┴──────────────────────────┤
│ inference: llama.cpp server · vLLM · embeddings · whisper/TTS   (Podman/Quadlet units)  │
├─────────────────────────────────────────────────────────────────────────────────────────┤
│ Podman · gVisor · Firecracker · AppArmor · Landlock · nftables · systemd                │
├─────────────────────────────────────────────────────────────────────────────────────────┤
│ bootc image on CachyOS (composefs, read-only /usr) · sbctl Secure Boot · TPM2 · LUKS2  │
├─────────────────────────────────────────────────────────────────────────────────────────┤
│ linux-cachyos + all drivers (NVIDIA / ROCm / Intel / Vulkan / NPU) · enclave-hwdetect   │
└─────────────────────────────────────────────────────────────────────────────────────────┘
        ▲ enclave-fleet agent ── WireGuard ── Enclave Control Plane (updates, health, audit)
```

### 3.1 Agent runtime (`enclaved`)
- **Agent manifest** (YAML): model class, tools (MCP servers), file/network scopes, schedule or triggers, approval rules, resource limits.
- Each agent run becomes a **transient systemd unit inside a Podman/gVisor sandbox**, with a cgroup budget, its own AppArmor profile and its own egress allowlist.
- **Triggers:** cron, file watch, webhook, email/queue, a manual run, or another agent (a multi-agent handoff).
- **Tools:** MCP is the native tool protocol, and a registry signs and pins each tool server's version.
- **Memory:** per-agent and shared stores. SQLite + sqlite-vec on single boxes, with pgvector as an option for servers. Encrypted at rest.
- **Human-in-the-loop:** risky actions (sending outside, deleting, paying, writing to prod systems) pause for approval via the panel, email or chat.
- **Checkpoints:** an agent run's state is snapshotted so a crashed or rejected run can resume or be replayed.

### 3.2 Model serving and routing (`enclave-gateway`)
- **Local engines:** llama.cpp server (GGUF; runs anywhere, including CPU and Apple-class unified memory boxes) and vLLM (high throughput on NVIDIA/ROCm). Embeddings, reranker, Whisper STT and TTS run as their own units.
- **Model catalog:** signed model bundles, pulled from our registry as OCI artifacts, with hash verification and a hardware-fit check ("this box can run X at Y tokens/s").
- **One API:** OpenAI- and Anthropic-compatible endpoints. Agents never hold provider keys; the gateway does (TPM-sealed).
- **Routing policy:** chosen per request by data classification (local-only / allowed to leave), task class, latency, cost budget and availability. Falls back local → cloud or cloud → local.
- **Outbound protection:** PII/secret redaction before any provider call, plus per-agent and per-client spend caps.
- **Observability:** tokens, latency and cost per agent, per model, per provider.

### 3.3 Security and audit
- Default deny: no agent has network, files or tools it didn't declare.
- Policy engine (Cedar or OPA) evaluates every tool call and model call.
- **Tamper-evident audit log:** append-only and hash-chained (each entry signs the previous), covering prompts, tool calls, model routes, approvals and file touches. It exports to the client's SIEM via OpenTelemetry/syslog.
- Secrets: systemd credentials + TPM2, never in env files or images.
- Supply chain: SBOM per image, cosign signatures on images, models and tool servers, and policy that refuses unsigned artifacts.

### 3.4 Updates and fleet
- Channels: `stable`, `candidate`, `edge`, with each client pinned to a channel or a specific version.
- `bootc upgrade` pulls a signed image, stages it, and reboots in a maintenance window. enclave-health rolls back on failure.
- **Fleet agent:** enrollment (a one-time token plus TPM attestation), health and inventory reports, remote config, audit log shipping, and a remote shell gated by client approval.
- **Control plane:** the client runs it, never Enclave. `fleet.mode` in client.json is `onprem` (the client's own fleetd) or `airgapped` (no link, signed offline bundles). Revised 2026-12-04: the earlier `hosted` option (Enclave-run) was removed. It covers the fleet view, rollouts in waves, alerts, licensing.
- **Air-gapped mode:** updates and models arrive on signed USB or offline bundles.

## 4. Hardware support

All of it works out of the box from one image. There's no per-hardware edition to pick.

| Hardware | Engine hwdetect picks | Notes |
|---|---|---|
| NVIDIA GPUs (Turing / RTX 20 and newer) | CUDA (llama.cpp, vLLM) | Open kernel modules prebuilt for linux-cachyos. Older NVIDIA cards fall back to Vulkan via nouveau. |
| AMD GPUs (RDNA2+ and Instinct), Strix Halo | ROCm | Unsupported AMD parts fall back to Vulkan. |
| Intel Arc / integrated graphics | Vulkan (SYCL later) | |
| Any other GPU | Vulkan | |
| No GPU | CPU | x86-64-v3 build for modern CPUs, baseline build for older ones. |
| NPUs (Intel, AMD XDNA) | Flagged for later use | Drivers included. Engine support is P2. |
| Laptops, hybrid graphics | Same rules | chwd-derived package set covers hybrid setups. |
| ARM64 (DGX Spark, Jetson, Ampere) | Later | CachyOS has no ARM build, so this needs an Arch Linux ARM variant (P2). |

Hardware we test every release: one NVIDIA box, one AMD (Strix Halo) box, one Intel-only laptop and a GPU-less VM.

## 5. Build and ISO pipeline
1. `base/Containerfile` FROM the CachyOS image, pinned to a repo snapshot: kernel, all drivers, bootc, hardening and Enclave services.
2. CI (GitHub Actions) builds the universal image in two CPU levels (`v3`, `baseline`), then any desktop and client layers.
3. Tests: boot in QEMU, run the smoke suite (gateway up, a local model answers, a sandboxed agent runs, rollback works), then GPU tests on a self-hosted runner.
4. Sign with cosign, generate an SBOM (syft), push to the registry (GHCR now, our own later).
5. Disk images: `bootc install to-disk` from a small live USB (our zero-touch installer), plus qcow2 and raw images for VMs and imaging. `bootc-image-builder` is Fedora-oriented, so ISO tooling for Arch is an M0 task.
6. Release notes plus a channel promotion step (edge → candidate → stable) gated by manual sign-off.

## 6. Prioritized feature list

**P0: needed for the first pilot**
1. Universal CachyOS bootc image that boots on NVIDIA, AMD, Intel and CPU-only boxes, with Secure Boot (sbctl), TPM2 + LUKS2 and AppArmor
2. Atomic updates with health-check auto-rollback, fed by date-pinned repo snapshots
3. Local inference via llama.cpp + vLLM, with a signed model catalog
4. Gateway with an OpenAI/Anthropic-compatible API, provider keys held by the OS, and local/cloud routing by data class
5. Agent runtime: manifests, sandboxed runs (Podman + gVisor), MCP tools, triggers
6. Approval gates for risky actions
7. Hash-chained audit log + basic export
8. Cockpit + Enclave panel: status, agents, models, approvals, logs
9. Zero-touch installer ISO + CI build/sign pipeline
10. Fleet agent: enrollment, health, pinned updates

**P1: needed for repeatable client rollouts**
11. Snapshot mirror automation and the hardware test lab
12. Policy engine (Cedar/OPA) with per-agent rules
13. PII/secret redaction and spend caps on provider calls
14. Agent memory store (encrypted, vector search)
15. Tetragon runtime monitoring + alerting
16. Fleet control plane: wave rollouts, channels, alerts
17. Backup/restore of `/var` state (agents, memory, logs) to client storage
18. SIEM export (OTel/syslog) and audit report generator
19. Hardware-fit advisor for models

**P2: scale and differentiation**
20. Multi-GPU server edition, multi-user quotas
21. Firecracker microVM isolation tier
22. Air-gapped update and model bundles
23. ARM64 images (DGX Spark, Jetson)
24. Desktop layers polish (KDE/GNOME + local agent assistant)
25. Checkpoint/replay for agent runs
26. Fine-tuning / LoRA jobs on-box
27. Long-term snapshot track (slower promotion) for cautious clients

### Where the code stands

The two branches behind this are recorded in [docs/pr/](pr/).

Implemented and running today — [docs/console.md](console.md) shows it, and
`demo/console-demo.sh up` runs it (it needs llama.cpp built and a small GGUF
model; `up` says so and stops without them):

- base image with bootc, health-check rollback and date-pinned snapshots;
- `enclave-hwdetect` sizing the model from the real PCI bus and `/proc`;
- llama.cpp serving `local/default`; the gateway routing local vs provider by a
data class taken **from the agent manifest** — a request may narrow it, never
widen it, and a refused widening is logged as `class.widen-refused`; cloud
egress fails closed if the audit entry can't be written;
- `enclaved`: manifests → sandboxed runs, on an `--internal` network, with
`egress` declarations refused and symlink-safe mount checks;
- policy packs and `enclave-policy check`, the hash-chained audit log, encrypted
backups with a printed recovery code, fleet agent and control plane, setup
wizard, staff SSO, and the console (item 8);
- **attested egress**: a cloud backend is only dialled if its host is named in
  the gateway's `egress.allow`, and the three outcomes — served, clamped,
  refused — are three different, verifiable entries in the chain;
- **Harness bundles**: `enclave-harness` hashes every bundle file into a
  manifest signed by a pinned ed25519 key, refuses any tree that does not match
  it, installs only the declared CLI and agents, and the console checks the
  result (9/9 on an installed machine, 6/9 on a bare VM); the gateway verifies
  the deployed agents and
  reloads them on change without a restart, keeping last-known-good on drift;
- the brand: wallpaper, mark, and the console itself.

Exercised on a running stack by `demo/console-demo.sh`. The cloud path there
ends at
`enclave-provider-stub`, a loopback stand-in, so a real hosted provider is
still unproven.

Gateway enforcement and attested egress landed with
`security/egress-hardening` on `main` (the merge also gave both client images
the `egress.allow` their routes need); `demo/console-demo.sh` passes that
PR's gateway flags too, so the demo runs once this branch is in.

Not built yet: the installer ISO on real hardware, `sbctl` keys, AppArmor
profiles, vLLM, MCP tools, the approval UI, Tetragon, spend caps, SIEM export,
ARM64, and the desktop agent assistant. The wallpaper has not been seen on a
live Plasma/GNOME session. Nothing above claims those.

## 7. Interface with Enclave Harness
The Harness is the per-client layer (tools, workflows, skills, connectors). The OS is the platform it runs on. The contract between them:
- **Agent API:** submit, update, start and stop agent manifests, and stream run events.
- **Model API:** the gateway endpoints. The Harness never sees provider keys.
- **Data classes:** the manifest decides, not the request. The full contract is
  [docs/harness.md](harness.md), and the console checks a box against it.
- **Tool registry:** the Harness ships its connectors as signed MCP servers (OCI images), and the OS runs and confines them.
- **Policy/Audit API:** the Harness declares the permissions it needs, the OS enforces them, and both read the same audit log.
- **Packaging:** a Harness release is a signed bundle (OCI artifact) that the fleet agent installs. It never modifies the OS image.

The Harness should also be able to run on a non-Enclave host (cloud VM) against the same APIs, with weaker guarantees.

## 8. Milestones (rough, assuming 2–3 engineers)

| Milestone | Scope | Target |
|---|---|---|
| M0 Bootable base | Arch bootc image, all drivers, hwdetect, sbctl/TPM/LUKS, snapshot mirror, installer | Weeks 1–5 |
| M1 Local inference | llama.cpp/vLLM units, model catalog, gateway v0 | Weeks 5–8 |
| M2 Agents | enclaved, manifests, sandboxing, MCP, triggers, approvals | Weeks 9–14 |
| M3 Trust | audit log, AppArmor agent profiles, redaction, policy engine | Weeks 13–18 |
| M4 Fleet | fleet agent, control plane v0, channels, rollback drills | Weeks 17–22 |
| M5 Pilot | first client box, with the Harness installed on top | Week ~24 |
| GA | hardware test lab, SIEM export, docs, support runbooks | Week ~32 |

## 9. Risks
- **bootc on Arch is young** (community-led, not distro-backed). Mitigation: pin bootc versions, follow bootcrew/arch-bootc, and keep a fallback plan of btrfs snapshots + snapper.
- **Rolling-release breakage.** Mitigation: snapshots, staged promotion and the hardware test lab.
- **Secure Boot with NVIDIA modules** needs our own signing keys enrolled via sbctl, so installs need a one-time key-enrolment step.
- **Model licensing:** check each open-weight model's license for commercial client use before it goes in the catalog.
- **Sandbox vs GPU access:** gVisor GPU passthrough is limited, so inference stays in trusted units and only agent *code execution* is sandboxed hard.
- **Scope creep:** the OS stays general. Sector logic goes in the Harness.

## 10. Assumptions
- "Octopus OS" is taken as a reference to an agent-first OS concept; I didn't copy any specific product.
- Both headless (Cockpit panel) and desktop (GNOME layer) boxes ship from the start (decided 2026-11-28).
