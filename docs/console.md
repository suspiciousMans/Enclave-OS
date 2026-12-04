# The console

`enclave-ui` is the machine's own page: one place that answers *what is this
box, what may it do, and what has it done*. It runs as a systemd service on
every image and listens on **loopback only**. The merge record for the branch
that added it is [pr/console-harness-branding.md](pr/console-harness-branding.md).

```
http://127.0.0.1:8099
```

On a desktop box the session opens it for you. On a headless box, tunnel it:

```sh
ssh -L 8099:127.0.0.1:8099 admin@box
```

## Signing in

There are no accounts and no cloud identity. At first start the console makes a
64-character admin token, keeps it at `/var/lib/enclave/ui/admin-token` (0600),
and shows it on the machine's own console (TTY1) — like a first-boot password.

```sh
sudo cat /var/lib/enclave/ui/admin-token     # or: enclave-ui -print-token
```

The session is a sealed cookie, `HttpOnly`, `SameSite=Strict`, 12 hours.
Wrong tokens are refused after a deliberate 400 ms pause, and every failed
attempt is logged. Writes must come from this origin; a page on another site
cannot drive the console even with a valid session.

## The pages

| Page | What it reads (no copies, all live) |
|---|---|
| **Overview** | `enclave-hwdetect`'s `hardware.env`, the applied policy pack, the audit chain, agent manifests, backup stamp, the client's `client.json` |
| **Ask the box** | Streams from `/v1/chat/completions` on the gateway, and shows the decision headers the gateway returns: which backend answered, and whether policy rerouted the request |
| **Agents** | `/etc/enclave/agents/*.json`; "run plan" is `enclaved -dry-run run <agent>`, i.e. the exact sandbox command |
| **Models** | `/var/lib/enclave/models` and `/usr/share/enclave/models.json`, plus whether llama.cpp answers |
| **Audit log** | Every configured `audit_logs` file, re-hashed from genesis on each read |
| **Policy** | The pack, its checks (`enclave-policy check`), and the classes it allows to leave |
| **Backups** | The configured destination and stamp, and the archives on disk |
| **Fleet** | The control plane's `/api/devices`, if this box is enrolled |
| **Harness** | `docs/harness.md`: the installed bundle, its signature and per-file hashes against the pinned key (including the deployed CLI and agent manifests), and the four APIs |
| **About** | Image, kernel, uptime, versions, the brand |

## Its own security posture

The console is the operator's egress path, so it is held to the same rule as an
agent: **nothing but this machine**, unless a host is named in `allow_hosts`.
A config typo, a poisoned DNS answer or a redirect cannot turn it into a data
path off the box:

- only loopback and names in `allow_hosts` may be dialled (no address literals);
- a named host must resolve before it is used;
- `POST`/`DELETE` require same-origin;
- CSP `default-src 'none'`, no inline script, no frames, `nosniff`, no referrer.

Unit hardening (`enclave-ui.service`): `User=root` with exactly one
capability, `CAP_DAC_READ_SEARCH`, so it can read the gateway's 0600 audit log
without gaining write access; `ProtectSystem=full`, `ProtectHome`, `PrivateTmp`,
`PrivateDevices`, `MemoryDenyWriteExecute`; read-only `/etc/enclave`,
`/usr/share/enclave`, `/var/lib/enclave-gateway`, `/var/lib/enclave-fleetd`.

## Branding

The image carries the wordmark, the mark and a 1920×1080 wallpaper at
`/usr/share/enclave/brand/`. `assets/brand/wallpaper.svg` is the source;
`assets/brand/wallpaper.png` is the copy the desktop layers ship. The desktop layers set it as the
wallpaper (KDE look-and-feel `com.enclave.desktop`, GNOME `picture-uri`), and
the console draws a watermark from the same mark.

Every signed-in page and the sign-in surface also end in a reserved brand band:
the mark, **Enclave** and **Operating System** on a strip that the main column
scrolls above. The large watermark stays decorative behind cards; the band is
the part that is always visible, so content can never cover the company name.
On a phone the ten navigation labels wrap instead of scrolling sideways.

## Config

`/etc/enclave/ui.json` — every path is overridable, which is how the demo runs
the console against a directory tree instead of an installed machine:

```json
{
  "listen": "127.0.0.1:8099",
  "gateway": "http://127.0.0.1:8088",
  "agents_dir": "/etc/enclave/agents",
  "allow_hosts": ["gateway.enclave", "fleet.enclave"],
  "harness_dir": "/usr/share/enclave/harness",
  "harness_key": "/etc/enclave/harness.pub"
}
```

`listen` is loopback on purpose. A client overlay that needs remote access
should widen it behind SSO (`enclave-sso`), not by publishing 8099.

## Seeing it work

```sh
demo/console-demo.sh up        # real services in a tree under /tmp/enclave-demo
demo/console-demo.sh seed      # a few real requests so the log has history
demo/console-demo.sh down      # stop everything
```

It needs llama.cpp built (`LLAMA=/path/to/llama-server`) and a small GGUF model
(`MODEL=/path/to/model.gguf`; the default is
`/tmp/models/qwen2.5-0.5b-instruct-q4_k_m.gguf`). `up` stops with a clear
message when either is missing.

The demo is not a mock: `enclave-hwdetect` sizes the model from `/proc` and the
PCI bus, llama.cpp serves it, the gateway routes and audits, `enclave-policy`
applies and checks the pack, `enclave-backup` makes a real encrypted archive,
`enclave-harness` installs a hash-pinned signed bundle through the real install
path (and refuses a tampered copy), and `enclave-fleetd` serves the device list. The one stand-in is
`enclave-provider-stub`, a local provider on loopback, so the cloud path can be
shown end to end on one machine; its answers say so. The demo shows those
processes, including a live bundle install that changes `harness-intake` from
internal to public while the gateway keeps running: the same gateway pid answers
the next request from the provider, and the audit page shows `agents.reload`.

### What the cloud path looks like in the log

With an attested provider, the same model, and three different agents, the
audit chain records three different things:

```
agent:digest   model.route     {backend:provider, host:127.0.0.1:8082, data_class:public}
agent:digest   egress.result   {host:127.0.0.1:8082, status:200, served:true}
agent:analyst  class.widen-refused {asked:public, enforced:local-only}
agent:analyst  model.route     {backend:local, rerouted:true}
agent:digest   egress.refused  {host:127.0.0.1:8083, denied:"egress target ... is not attested"}
```
