# PR: The box console, the Harness bundle format and branding

**Branch:** `console/harness-branding` → `main`

> **Merged (`274263f`).** No pull request was opened: at merge time this
> workspace had no GitHub API credentials, so the branch merged into `main`
> without a review. `75285d3` then
> removed the screenshot scripts it still carried, `f302aa8` removed the
> `demo-output/` screenshots its CI had committed, and `c37e13b`/`a9e1b94`
> made the demo fail honestly when llama.cpp or its gateway is missing.

## What this adds

- **`enclave-ui`, the box's own console** on `127.0.0.1:8099`. It shows the
  machine as it is — the hardware and model the engine picked, the policy pack
  and its checks, the agents and their data classes, the hash-chained audit
  log, backups, fleet enrolment and a chat with the local model. Sign-in is a
  token generated on the box (`/var/lib/enclave/ui/admin-token`); there are no
  accounts. It binds the configured `listen` address (loopback by default);
  the server itself does not enforce SSO for a widened listen.
- **`enclave-harness` + `services/harness`, the Harness bundle format.** A
  bundle is a manifest hashing every file, signed by a pinned ed25519 key, plus
  the declared CLI and agent manifests and their `data_class`. The installer
  (`enclave-harness install`) refuses any tree that does not verify, and
  `harness/` is the reference bundle the demo signs and installs. The gateway
  verifies the installed bundle against the pinned key and the console
  reports the result per line.
- **`enclave-provider-stub`**, a loopback stand-in for a hosted provider,
  used only by the demo so the cloud path can be shown on one machine. It is
  deliberately not built into the image.
- **Branding and desktop layers.** The wordmark, the mark and the 1920×1080
  wallpaper (`assets/brand/`), copied to `/usr/share/enclave/brand/`; a KDE
  look-and-feel and GNOME dconf for the wallpaper and a dark scheme; the
  console is opened on login by an autostart entry and its unit is enabled.
- **The demo runner** `demo/console-demo.sh up|seed|down`, which runs the
  shipped binaries in a tree under `/tmp` — including a live bundle install
  that changes an agent's class while the gateway keeps running.
- Docs: `docs/console.md`, `docs/harness.md`, `README.md`, `docs/plan.md`.

**Screenshots and video:** the Playwright video tooling (`demo/video/*.mjs`,
`package*.json`, `setup-browser.sh`), the branding/installed evidence PNGs
and the wallpaper render script were not carried over, and every doc
reference to them was rewritten to `console-demo.sh up|seed|down`. The branch
did carry three screenshot scripts (`demo/screenshots.mjs`,
`demo/ui-screenshots.mjs`, `demo/ui-demo.sh`) and the `build.yml` `ui` job,
and its CI committed `demo-output/` (four Cockpit screenshots and a terminal
transcript image) into the merge. `75285d3` removed the scripts and the job,
`f302aa8` removed `demo-output/` and stopped the workflow committing its
output back; the merged tree ships neither.

## Dependency and merge order

`security/egress-hardening` landed first. The console's demo passes that PR's
gateway flags (`-agents`, `-harness`, `-harness-pub`, `-policy-state`), the
Harness page needs the gateway's verified-agent enforcement, and
`docs/harness.md` documents the OS ↔ Harness contract that PR enforces. The
two branches share only `services/harness/` and `docs/harness.md`, which are
byte-identical on both so each builds alone and the merge is a no-op for them
(the doc landed on `main` first, so the bundle code there does not cite a
missing file); while both branches existed, a change there had to be made on
both. It merged without conflicts.

## Checks

- `cd services && go vet ./...` — clean; `gofmt -l .` — clean.
- `go test ./...` and `go test -race ./gateway ./enclaved ./harness` — pass
  (includes the console's own tests and the bundle-format tests).
- `bash -n demo/console-demo.sh base/scripts/40-configure.sh` — clean.
- Not run: the bootc image build or a live Plasma/GNOME session, so the
  wallpaper on a real desktop is unverified. The console was not clicked
  through here; `console-demo.sh` is how to see it.
