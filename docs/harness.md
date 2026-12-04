# Enclave OS ↔ Harness contract (v2)

The Harness is the per-client product: tools, workflows, skills, connectors and
its own UI. It is **not** part of the OS image. This page is the contract
between the two, and the console's Harness tab checks a live box against it.

Everything here is implemented in this repo: `harness/` is a reference bundle,
`services/enclave-harness` is the installer that puts one on a box, and
`services/harness` is the bundle format both the installer and the console use.
The console reports each line as pass or fail for the machine you are looking
at — it does not take the bundle's word for anything.

## 1. The bundle

A Harness release is a signed bundle (an OCI artifact or a tarball) whose
contents land in `/usr/share/enclave/harness/`:

```
harness/
  harness.json        # manifest: contract, version, entry, agents, and the
                      # sha256 of every other file (written by `sign`)
  harness.json.sig    # ed25519 signature over the exact bytes of harness.json
  bin/enclave         # the Harness CLI (installed onto PATH as `enclave`)
  agents/*.json       # agent manifests the bundle wants installed
```

`os_contract` is the version of *this* document. A bundle that asks for a newer
contract than the box serves is refused rather than half-run: the installer
exits non-zero and the console shows the failing check.

**The signature covers the whole bundle, not just the manifest.** `harness.json`
carries a `files` map — every other file, relative path to sha256 — and the
signature covers the exact bytes of `harness.json`. One signature therefore
covers the CLI and every agent manifest. `sign` computes the map itself, so
there is no separate hashing step to forget or get wrong:

```json
"files": {
  "agents/harness-intake.json": "0f3c…",
  "agents/harness-reports.json": "9a71…",
  "bin/enclave": "5d02…"
}
```

Verification refuses a changed file, a missing file, an extra file the manifest
does not list, and any non-regular file (a symlink is not the bytes that were
signed). It also refuses a manifest that does not name its own entry and agents
among those files.

The signature is checked against the **one public key the box pins** at
`/etc/enclave/harness.pub` (ed25519, base64, optionally prefixed
`enclave-harness:`). A bundle signed by any other key does not install. The
console names the key id and the number of files it hashed, so "signed" is a
fact you can trace, not a checkbox.

> **Format note.** The `files` map is contract v2. A bundle signed under the old
> format (no `files` map) is refused rather than installed with weaker
> guarantees; re-sign it with this tooling to move it to v2.

## 2. Installing one

```sh
# On a dev box: make a key and pin it (in production this key lives in CI and
# the public half ships in the image).
enclave-harness keygen -out /etc/enclave/harness-dev.key \
                       -pub-out /etc/enclave/harness.pub      # 0600 / 0644

# This repo's reference bundle takes the installer binary as its CLI (a release
# ships its own). Stage a copy so the checkout stays clean:
cp -r harness /tmp/harness-bundle
mkdir -p /tmp/harness-bundle/bin
(cd services && go build -o /tmp/harness-bundle/bin/enclave ./enclave-harness)

# Sign the bundle, then install it.
enclave-harness sign    -key /etc/enclave/harness-dev.key -bundle /tmp/harness-bundle
enclave-harness install -bundle /tmp/harness-bundle -root /

# What landed, and that it still verifies:
enclave-harness status -root /
```

`sign` hashes every file into `harness.json`, then signs those exact bytes.
`install` verifies the whole bundle **before it touches the box**, stages a copy
and verifies that too, then swaps it in. After installing it hashes the copies
the box actually runs — the CLI on PATH and each agent manifest the gateway
reads — against the same signed hashes. It installs only what the signed
manifest declares:

- the bundle to `/usr/share/enclave/harness` (replacing the previous one);
- `entry` (here `bin/enclave`) as `/usr/local/bin/enclave` (0755), which is what
  makes the console's "Harness CLI on PATH" check pass;
- the agents it names (`harness-intake`, `harness-reports`) from `agents/*.json`
  into `/etc/enclave/agents`, so the runtime and the gateway know the bundle's
  agents and their data classes.

There is no flag to install a binary from outside the bundle (the CLI is
whatever `entry` names, and the manifest hashed it), and no flag to point the
installer at a different trust anchor: `install` always uses the box's pinned
key. `verify -pub` exists for checking a bundle elsewhere, read-only.

`status` answers the same question as the console: it verifies the installed
tree **and** the deployed CLI and agent manifests, and exits non-zero naming
the file that drifted.

A bundle owns what it declares: installing a newer one removes the CLI or agent
manifests the previous (verified) bundle owned and the new one no longer ships,
so a stale binary cannot keep a PATH check passing. A previous bundle that no
longer verifies is left untouched rather than trusted for cleanup.

The gateway verifies the installed bundle and the agent manifests it deploys
before enforcing them, and re-checks when those files change. Installing a
bundle on a live box therefore changes enforcement on the next request: the
same gateway process picks up the new class, and the change is recorded as
`agents.reload` with the enforced classes. If the deployed agents do not match
the signed hashes (a half-copied or tampered file), the gateway keeps the
last-known-good policy and records `agents.drift` naming the file; it never
adopts an unverified manifest. If a bundle that has been verified disappears,
that is drift too: the gateway keeps the last verified set rather than falling
back to reading the deployed agent files as if no bundle had ever been
installed. The verified class map is persisted at
`/var/lib/enclave-gateway/verified-agents.json`, so that last-known-good also
survives a gateway restart while the bundle is missing or unverifiable. The
record is written only after a bundle verifies and carries a fingerprint of the
pinned key, so a stale record from another trust anchor is refused. If the
installed bundle itself is missing or does not open and the record cannot be
used, the gateway refuses the deployed agent files (reporting the drift) rather
than adopt them. If the signed tree verifies but only deployed copies drift and
the record cannot be used, it drops exactly the agents the verified manifest
declares and keeps client agent manifests. A box that has never had a verified
record keeps its client agent manifests. The console and `status` read
the same files immediately, so all four surfaces — install, `status`, console and
gateway — use one deployed-hash rule and agree about what is on the box.

## 3. What the console checks

Nine checks, all against the live machine:

| Check | Passes when |
|---|---|
| Harness bundle installed | `harness.json` is at `/usr/share/enclave/harness` |
| Contract version | the bundle's `os_contract` is ≤ v2 |
| Bundle is signed | the signature verifies against `/etc/enclave/harness.pub` and every file in the installed tree matches its signed sha256 |
| Deployed agents match | every agent manifest the gateway reads matches the signed sha256 for its bundle path |
| Harness CLI on PATH | `enclave` resolves, is executable, matches the signed entry, and answers `--version` |
| Model API (gateway) | the gateway's `/healthz` answers |
| Agent API (enclaved) | the runtime binary is present |
| Policy/audit API | a policy pack is applied and the audit chain verifies |
| Console API | this page is being served |

Each check names its own cause. A tampered installed tree fails **Bundle is
signed** and, because that tree is not trusted, **Deployed agents match** also
fails with that reason. A tampered *deployed* agent leaves the signature check
passing and fails only **Deployed agents match**, naming the deployed file. A
missing, non-executable or different `enclave` leaves both of those passing and
fails only **Harness CLI on PATH**, saying which of the three it is. The
deployed-agents and CLI rows use the same `CheckAgents`/`CheckCLI` rule as
`enclave-harness status`, so the console and `status` report the same file and
the same verdict — including a missing CLI, which both call "not installed".

## 4. Data classes are the contract's spine

Every model call carries a data class, and **the class comes from the agent's
manifest, not from the request** (the Harness's agents are installed by the
bundle, so the bundle decides them at install time):

```json
{ "name": "harness-reports", "data_class": "local-only", ... }
```

- `local-only` — may never reach a provider. A request that *claims* `public` is
  clamped back and logged as `class.widen-refused`.
- `internal` — same, unless the client's policy pack lists `internal` in
  `cloud_allowed_for`.
- `public` — may use a provider if one is configured, the pack allows it, **and
  the target is attested** (below).

An agent with no manifest is `anonymous` and gets the box default
(`local-only` unless the pack says otherwise). That is why the bundle must ship
its manifests and install them: an agent that isn't in `/etc/enclave/agents`
cannot be identified and cannot widen.

The Harness may **narrow** a class per request (`X-Enclave-Data-Class:
local-only` on a `public` agent). It may not widen.

## 5. Egress is attested, and the audit is the proof

A cloud backend's host must be named in the gateway's `egress.allow` list. If it
is not, the gateway refuses **before opening a socket** — whatever the data
class says — with

```json
{"error":{"type":"enclave_policy","message":"egress target \"10.0.0.9:443\" is not attested in egress.allow"}}
```

and the three cloud outcomes appear as three different actions in the
hash-chained log:

| Outcome | Log entries |
|---|---|
| served by a provider | `model.route` (backend, class, host) then `egress.result` (host, `status`, `served`) |
| clamped, answered locally | `class.widen-refused` then `model.route` (`rerouted:true`, `backend:"local"`) |
| target not attested | `egress.refused` (`denied`, `host`) — and nothing was dialled |

`egress.result` is written after the response comes back, so it records the
round trip rather than the intention to make one. Cloud egress also fails
closed if the audit entry cannot be written: no record, no egress.

## 6. What the OS promises the Harness

- **No provider keys in the Harness.** Keys are sealed to the box's TPM and live
  only in the gateway process, which injects them upstream.
- **A refusal is a refusal.** `403`/`503` from the gateway means policy said no;
  it is not retried around.
- **Every decision is in the log**, including refusals and refused widenings.
- **No silent egress.** The agent network is `--internal`: an agent reaches the
  gateway and nothing else; a manifest that declares `egress` is rejected at
  validation.

## 7. What the Harness must not do

- Write to `/etc/enclave/agents` at runtime; manifests are installed by the
  bundle and read-only afterwards.
- Hold long-lived credentials for anything the OS already brokers.
- Depend on a specific model name: ask for `local/default` and let
  `enclave-hwdetect`'s sizing decide what that is on this box.

## Checking a box

Open **Harness** in the console, or run `enclave-harness status -root /` — both
check the installed tree and the deployed copies with the same rules, so they
agree. The demo (`demo/console-demo.sh up`) installs `harness/` through this
exact path with a key generated on the spot, which is why its Harness page
reads 9/9. It then tries to install a copy whose agent manifest was widened
after signing: the install is refused by name, and the bundle already on the
box still verifies. The console reads 9/9 only when the installed tree, the
deployed agent manifests and the deployed CLI all match the signed hashes.

The demo also proves the live-reload rule on the running stack. It asks as
`harness-intake` while the reference bundle declares it `internal` (the public
claim is clamped, `backend=local`), signs and installs a bundle that declares
it `public`, asks again from the same gateway pid (answered by the attested
provider), then tampers only the deployed `harness-intake.json`
(public → local-only) and asks again: the request still leaves via the provider
because the last good class stays in force, and the log has `agents.drift`
naming the file. Restoring the deployed copy reloads the verified class; then
reinstalling the reference bundle brings the clamp back. The gateway log has
`agents.reload` for both installs. `demo/console-demo.sh
public|internal|tamper|restore-agent` performs just those steps, which is what
the recorded live-reload scene uses.

## Known limits

- File mode is not part of the signed hash; `install` sets the documented modes
  explicitly (CLI 0755, agent manifests 0644), so the umask cannot change them.
- The installer trusts whatever key is in `/etc/enclave/harness.pub`. Rotating
  that key is an OS update, not a bundle operation.
- The gateway's cross-restart last-known-good is local state at
  `/var/lib/enclave-gateway/verified-agents.json` (0600). It is written from a
  verified bundle and never from an unverified one; removing it drops the
  cross-restart fallback but does not change what the console or `status` see.
  Like any root-owned gateway state, it assumes root is trusted: root can also
  edit the gateway config or replace the pinned key.
- Leftover cleanup relies on the previous bundle verifying. If it does not, its
  files are replaced where they collide and otherwise left in place.
