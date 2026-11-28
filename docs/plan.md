# Enclave OS — Plan and Feature List

_Draft, 2026-11-28. Planning only; nothing is built yet._

## 1. What it is

Enclave OS is a Linux distribution that ships as a sealed appliance image for running AI agents on a client's own hardware. Out of the box it serves local models, routes to provider APIs (Anthropic, OpenAI, Google, etc.) when policy allows, runs agents in sandboxes, and logs every action. It's like "Octopus OS" in spirit: an OS where agents are first-class workloads, not apps you bolt on.

Design goals, in order:
1. **Data stays put by default.** Local inference first. Cloud calls only when policy allows, and every call is logged.
2. **Can't brick, can't drift.** An image-based, read-only root with atomic updates and automatic rollback.
3. **Agents are contained.** Each agent gets least privilege, its own sandbox, and a human approval gate for risky actions.
4. **Fleet-managed.** We can update, monitor and audit every client box remotely.
5. **General-purpose.** Nothing sector-specific in the OS. Per-client logic lives in Enclave Harness.

## 2. Base and component picks

| Layer | Pick | Taken from | Why |
|---|---|---|---|
| Kernel | Fedora's stable kernel, plus our hardening config | Fedora | It tracks upstream closely, so new GPU and NPU support arrives fast. It's signed for Secure Boot and has sched_ext available. |
| Base / image model | **bootc** (bootable OCI container images) on a Fedora base, with a CentOS Stream build for long-term clients | Fedora CoreOS / RHEL image mode | The OS is a container image: built with a Containerfile, stored in a registry, signed, and updated atomically. It's the most practical immutable model today, with an enterprise path through RHEL. |
| Root filesystem | composefs + read-only `/usr`, writable `/etc` and `/var` | Fedora / ostree | Integrity-verified root, A/B deploys, instant rollback. |
| Health-checked updates | greenboot | Fedora IoT | If a new image fails its health checks after an update, the box rolls back automatically. |
| Init / system | systemd (systemd-boot, UKI, credentials, sysext, portable services) | Fedora / upstream | Unified kernel images, TPM-sealed credentials, and per-service sandboxing (`ProtectSystem`, `SystemCallFilter`, etc.) for agent units. |
| Package manager | dnf at image-build time only. At runtime: containers + Flatpak. Nix as an optional dev shell | Fedora / Flathub / NixOS | Nobody installs packages on a live box, so changes ship as new images. Nix gives reproducible toolchains to developers without touching the root. |
| Driver / image build | Universal Blue's approach: prebuilt NVIDIA akmods signed into the image | Universal Blue (Bluefin/Bazzite) | They've solved shipping NVIDIA drivers on bootc images with Secure Boot. We copy the pattern. |
| GPU / accel stack | NVIDIA open kernel modules + CUDA, AMD ROCm, Intel Level Zero/oneAPI, NPU drivers (`intel_vpu`, `amdxdna`) | NVIDIA / AMD / Intel upstream | Covers every realistic client box. |
| Mandatory access control | SELinux enforcing, plus custom policy for agent domains | Fedora / RHEL | Mature, enforcing by default, already confines containers. |
| Extra hardening | hardened_malloc, kernel lockdown, sysctl/module blacklist hardening, USBGuard | secureblue / Kicksecure / GrapheneOS | Proven hardening sets, cherry-picked to avoid breaking GPU workloads. |
| Boot trust | Secure Boot + UKI + TPM2 measured boot, LUKS2 unlocked by TPM2 + PIN | systemd / Fedora | Disk is useless off-box, and tampering with the boot chain is detectable. |
| Containers | Podman (rootless) + Quadlet units | Fedora / RHEL | Daemonless, rootless, integrates with systemd and SELinux. |
| Strong isolation | gVisor by default for code-executing agents; Firecracker or Kata microVMs for untrusted code | Google / AWS | Agent-run code never touches the host kernel directly. |
| Runtime security | Tetragon (eBPF) + auditd | Cilium / Linux | Kernel-level visibility into process, file and network actions per agent. |
| Network | nftables + per-agent egress allowlists, WireGuard for fleet link | Linux | Agents only reach the hosts their manifest allows. |
| Admin UI | Cockpit, plus our own Enclave panel | RHEL | Web console out of the box. Headless boxes need no desktop. |
| Desktop (Workstation edition only) | GNOME | Fedora Silverblue | Most stable on an immutable base. |

**Considered and not picked as the base:** NixOS (great reproducibility, but a steep learning curve and a small hiring pool; we borrow its dev shells instead), Ubuntu Core (snap lock-in, weaker MAC story), Talos (Kubernetes-only, no workstation story), Arch/CachyOS (rolling releases are too risky for client appliances; we may borrow scheduler tweaks).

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
│ Podman · gVisor · Firecracker · SELinux · Tetragon · nftables · systemd                 │
├─────────────────────────────────────────────────────────────────────────────────────────┤
│ bootc image (composefs, read-only /usr) · UKI · Secure Boot · TPM2 · LUKS2              │
├─────────────────────────────────────────────────────────────────────────────────────────┤
│ Linux kernel + NVIDIA / ROCm / Intel / NPU drivers                                      │
└─────────────────────────────────────────────────────────────────────────────────────────┘
        ▲ enclave-fleet agent ── WireGuard ── Enclave Control Plane (updates, health, audit)
```

### 3.1 Agent runtime (`enclaved`)
- **Agent manifest** (YAML): model class, tools (MCP servers), file/network scopes, schedule or triggers, approval rules, resource limits.
- Each agent run becomes a **transient systemd unit inside a Podman/gVisor sandbox**, with a cgroup budget, its own SELinux label and its own egress allowlist.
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
- `bootc upgrade` pulls a signed image, stages it, and reboots in a maintenance window. greenboot rolls back on failure.
- **Fleet agent:** enrollment (a one-time token plus TPM attestation), health and inventory reports, remote config, audit log shipping, and a remote shell gated by client approval.
- **Control plane:** the client chooses per box (`fleet.mode` in client.json): `hosted` (ours), `onprem` (runs at the client's site), or `airgapped` (no link, signed offline bundles). Decided 2026-11-28. It covers the: fleet view, rollouts in waves, alerts, licensing.
- **Air-gapped mode:** updates and models arrive on signed USB or offline bundles.

## 4. Hardware targets

| Tier | Box | Use |
|---|---|---|
| 1 | x86_64 workstation, NVIDIA RTX 5090 / RTX Pro 6000 | Main appliance: fast local 30–70B-class models. |
| 1 | AMD Strix Halo mini PC (128 GB unified memory) | Cheap, quiet, runs large models slowly. A good small-office box. |
| 2 | Rack server, 2–8× NVIDIA/AMD GPUs | Bigger clients and multi-user throughput (vLLM). |
| 3 | ARM64: NVIDIA DGX Spark / Jetson, Ampere | Edge and compact. Needs an aarch64 image build. |
| — | VM / cloud (qcow2, AMI) | Dev, demos, CI. No GPU required (CPU llama.cpp). |

Apple Silicon (Asahi) is out of scope: there's no GPU compute path for inference.

## 5. Build and ISO pipeline
1. `Containerfile` FROM the Fedora bootc base: add drivers, hardening, Enclave services and the default models list.
2. CI (GitHub Actions) builds per edition × arch: `server-nvidia`, `server-amd`, `workstation-nvidia`, `generic`.
3. Tests: boot in QEMU, run the smoke suite (gateway up, a local model answers, a sandboxed agent runs, rollback works), then GPU tests on a self-hosted runner.
4. Sign with cosign, generate an SBOM (syft), push to the registry (GHCR now, our own later).
5. `bootc-image-builder` produces the installer ISO (Anaconda kickstart, zero-touch), qcow2, raw (for USB/disk imaging) and AMI.
6. Release notes plus a channel promotion step (edge → candidate → stable) gated by manual sign-off.

## 6. Prioritized feature list

**P0: needed for the first pilot**
1. bootc image that boots on Tier 1 NVIDIA hardware, with Secure Boot, TPM2 + LUKS2 and SELinux enforcing
2. Atomic updates with greenboot auto-rollback
3. Local inference via llama.cpp + vLLM, with a signed model catalog
4. Gateway with an OpenAI/Anthropic-compatible API, provider keys held by the OS, and local/cloud routing by data class
5. Agent runtime: manifests, sandboxed runs (Podman + gVisor), MCP tools, triggers
6. Approval gates for risky actions
7. Hash-chained audit log + basic export
8. Cockpit + Enclave panel: status, agents, models, approvals, logs
9. Zero-touch installer ISO + CI build/sign pipeline
10. Fleet agent: enrollment, health, pinned updates

**P1: needed for repeatable client rollouts**
11. AMD (ROCm) and Strix Halo images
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
24. Workstation edition (GNOME desktop + local agent assistant)
25. Checkpoint/replay for agent runs
26. Fine-tuning / LoRA jobs on-box
27. CentOS Stream / RHEL-based LTS track

## 7. Interface with Enclave Harness
The Harness is the per-client layer (tools, workflows, skills, connectors). The OS is the platform it runs on. The contract between them:
- **Agent API:** submit, update, start and stop agent manifests, and stream run events.
- **Model API:** the gateway endpoints. The Harness never sees provider keys.
- **Tool registry:** the Harness ships its connectors as signed MCP servers (OCI images), and the OS runs and confines them.
- **Policy/Audit API:** the Harness declares the permissions it needs, the OS enforces them, and both read the same audit log.
- **Packaging:** a Harness release is a signed bundle (OCI artifact) that the fleet agent installs. It never modifies the OS image.

The Harness should also be able to run on a non-Enclave host (cloud VM) against the same APIs, with weaker guarantees.

## 8. Milestones (rough, assuming 2–3 engineers)

| Milestone | Scope | Target |
|---|---|---|
| M0 Bootable base | bootc image, drivers, Secure Boot/TPM/LUKS, CI build + ISO | Weeks 1–4 |
| M1 Local inference | llama.cpp/vLLM units, model catalog, gateway v0 | Weeks 5–8 |
| M2 Agents | enclaved, manifests, sandboxing, MCP, triggers, approvals | Weeks 9–14 |
| M3 Trust | audit log, SELinux agent policy, redaction, policy engine | Weeks 13–18 |
| M4 Fleet | fleet agent, control plane v0, channels, rollback drills | Weeks 17–22 |
| M5 Pilot | first client box, with the Harness installed on top | Week ~24 |
| GA | AMD images, SIEM export, docs, support runbooks | Week ~32 |

## 9. Risks
- **NVIDIA + Secure Boot + immutable root** is the fiddliest piece. Mitigation: follow Universal Blue's signed-akmods pattern from day one.
- **Model licensing:** check each open-weight model's license for commercial client use before it goes in the catalog.
- **Sandbox vs GPU access:** gVisor GPU passthrough is limited, so inference stays in trusted units and only agent *code execution* is sandboxed hard.
- **Scope creep:** the OS stays general. Sector logic goes in the Harness.

## 10. Assumptions
- "Octopus OS" is taken as a reference to an agent-first OS concept; I didn't copy any specific product.
- Both headless (Cockpit panel) and desktop (GNOME layer) boxes ship from the start (decided 2026-11-28).
