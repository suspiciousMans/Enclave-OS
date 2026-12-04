# PR: Harden cloud egress and agent identity

**Branch:** `security/egress-hardening` → `main`

> **Merged directly (`a8f53b6`).** No pull request was opened: at merge
> time this workspace had no GitHub API credentials, so the branch went into
> `main` without a review rather than waiting. The merge needed one thing this
> body did not list:
> both client images' gateway configs route to `api.anthropic.com` and
> `api.openai.com`, so they now have an `egress.allow` for those hosts (the
> follow-up commit `2bf395b`, which also fixes the pilot check's manifest-based
> identity and orders the health check after `nftables.service`). `1c22908`
> then closed the rest of the bridge by source and started the gateway after
> `nftables.service`.

## What this changes

- **Attested cloud egress.** A cloud backend is dialled only if its host (or
  host:port) is named in the gateway's `egress.allow`. No list means no cloud
  egress. An unattested target is refused before the socket, fail-closed, and the
  refusal is a hash-chained `egress.refused` entry. Non-loopback targets must be
  `https`: the provider key rides in the request headers, and over plain http it
  would leave the box in cleartext (loopback stays allowed for the demo's
  provider stand-in).
- **The data class comes from the manifest.** `X-Enclave-Data-Class` lived in a
  header any sandboxed agent could set; the class now comes from
  `/etc/enclave/agents/<agent>.json` and a request may only narrow it. A refused
  widening is `class.widen-refused`.
- **Harness bundles are verified before they are trusted.** A bundle is checked
  against the pinned key, installed only if every file matches, reloaded without a
  restart, and the last verified class map is persisted so a restart with the
  bundle gone keeps enforcing it instead of trusting the deployed files. The audit
  log now carries `source` (bundle, client or record) on `agents.reload` and
  `agents.drift`, so a restart on the persisted map cannot be read as a reload
  from the deployed files.
- **Sandbox hardening.** Agents run on an `--internal` Podman network with no
  route off the box; a bridge from an older build without `--internal` is
  replaced, not warned about (a flaky `inspect` retries once and then refuses
  rather than deleting a live bridge). An agent may no longer declare `egress`,
  which was a label nothing read. A mount host must resolve — its deepest
  existing ancestor and the rest of the path, symlinks included — inside
  `/var/lib/enclave` or `/srv`, so a planted symlink (or a dangling one with a
  leaf under it) cannot mount `/` or anywhere else outside those trees.
- **Recovery codes.** `enclave-backup new-code` prints a recovery code without
  storing a key, and the "last backup" stamp path is configurable so the policy
  pack and console read the real time of the last backup.
- **One new behaviour beyond the recovered work.** `base/rootfs/etc/nftables.conf`
  used to accept `:8088` for any source in `10.89.7.0/24` on any interface,
  and separately for any source on a `podman*` interface, while the gateway
  listens on `0.0.0.0:8088`; an outside sender can forge that source. The
  accept now requires both, the bridge may reach only DNS and the gateway (so
  not the fleet control plane on `:8443`), and the agent subnet is dropped by
  source as well, since an interface not named `podman*` escaped that drop.
  `enclave-gateway.service` now orders after and wants `nftables.service`. The
  boot health check and `demo/vm-demo.sh` now fail when the ruleset is not
  loaded, and CI parses it in check mode as root (`sudo nft -c -f`,
  `3e275a4`). The namespace form (`sudo unshare -rn`) needed unprivileged
  user namespaces, which Ubuntu 24.04 restricts on GitHub's runners, so the
  step was red from the merge (`a8f53b6`) until `3e275a4`; run `47254751837`
  is the first green build. Nothing of this was in the checkpoint.
- The `tmpfiles` state directories stay with systemd: `enclave-gateway.service`
  and `enclave-fleetd.service` already declare `StateDirectory=` with
  `DynamicUser=yes`, so no `tmpfiles` entry is needed for them.

## Shared code with the console branch

`services/harness/` (the bundle format: manifest, hashes, pinned-key verify) is
needed by the gateway to verify the installed bundle and by the console branch's
installer, so it was **byte-identical on both branches** while they were
separate; a change there had to be made on both or the merge would conflict.

## Merge order

It landed first. `console/harness-branding` (the `enclave-ui` console, the
bundle installer, branding and demo runner) depends on the flags and behaviour
here: `enclave-gateway -agents / -harness / -harness-pub / -policy-state`, the
data-class enforcement, attested egress, and the verified class map that the
console's Harness page reports. Its README and `docs/plan.md` say so.

The two branches had no conflicting files (the merge form of the day,
`git merge-tree --write-tree --merge-base=main`, exited 0 with no
`CONFLICT`), so the console could follow immediately. Both branches are
merged, and deleted from the remote too (from the owner's desktop with the
authenticated `gh`; the tips were `b82da78` here and `a7f96d0` for the
console, both reachable from `main`). Their commits are still read by SHA
(`b82da78` here, `a7f96d0` for the console).

## Commits

The branch history (reach it by SHA, `git log b82da78`) starts with the
hardening change (plus
`services/harness`, shared with the console branch, and the tmpfiles state
dirs); the commits after it are review repairs — mount resolution including
dangling links, the `--internal` replacement and the inspect retry, the https
rule, the restored policy and agent tests, the agent provenance field, the
nftables accept bound to both bridge and subnet, and the agent-network doc.

## Checks

- `cd services && go vet ./...` — clean.
- `gofmt -l .` — clean (`.github/workflows/build.yml` now enforces this and
  the rest of these checks; run `47254751837` is green).
- `go test ./...` — all packages pass.
- `go test -race ./gateway ./enclaved ./harness` — pass, including the new
  `TestMountEscape` (symlinked dir, missing leaf under it, dangling link, leaf
  under a dangling link refused; a new leaf inside allowed), the two
  `TestEnsureAgentNetwork` cases, `TestAttestRequiresHTTPS`, and the restored
  policy reload/persistence suite (all PASS, none skipped).
- `sudo unshare -rn nft -c -f base/rootfs/etc/nftables.conf` — parsed the
  ruleset in a throwaway network namespace on the local box; `nft -c` is
  check mode, so nothing was loaded. CI runs the check-mode form as root
  (`sudo nft -c -f`, `3e275a4`).
- Not run: the bootc image build, Secure Boot signing, a live kernel's live
  firewall, or a real GPU box. The ruleset was never applied to a running
  kernel, and `demo/console-demo.sh` needs the console branch as well, so it
  is exercised there.
