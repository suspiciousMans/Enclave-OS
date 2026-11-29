# Fleet updates and management

Two binaries, both in every image:

- `enclave-fleet-agent` runs on each box (enabled when the client image ships `/etc/enclave/fleet.json`).
- `enclave-fleetd` is the control plane. We host it for `hosted` clients; `onprem` clients run it
  themselves (`systemctl enable --now enclave-fleetd`); `airgapped` clients don't run it at all.

## Modes (client.json `fleet.mode`)

| Mode | How a box gets updates |
|---|---|
| hosted | Agent polls our control plane every 5 min |
| onprem | Same, against the client's own fleetd |
| airgapped | Agent reads `/var/lib/enclave-fleet/offline/desired.json` (+ an `oci-archive:` image) from USB |

## What the agent does each cycle

1. Enrolls once with the token at `/var/lib/enclave-fleet/enroll-token` (deleted after use).
2. Sends a heartbeat: bootc booted/staged image, hardware (accel from enclave-hwdetect), failed units.
3. Ships new audit lines (gateway + enclaved) by sequence number.
4. Gets the desired image. If it differs, `bootc switch` stages it, and it reboots only inside the
   maintenance window (or never, with `reboot_policy: never`). Bad boots roll back via enclave-health.

## Rollouts

Channels `stable`, `candidate`, `edge`. `POST /admin/release {channel,image,percent}` sends the new image
to that percent of devices (stable hash bucket per device); the rest stay on the previous image.
`POST /admin/devices/{id}` pins one device. The dashboard is at `/` (admin token).

```
enclave-fleetd enroll-token acme          # prints a one-time enroll token
curl -H "Authorization: Bearer $ADMIN" -d '{"channel":"stable","image":"ghcr.io/…:2026-12-01","percent":10}' https://fleet/admin/release
```

## Dashboard

`/` lists every machine with its state (healthy, needs attention, offline after 15 min, locked, wiped) and why, CPU, memory,
disk, GPU memory, model and policy pack; filter by state or client. Each machine has a page with 24 h charts, services, GPUs,
backups held here, and lock/wipe. Admins sign in with the admin token or SSO (`-sso`, see [admin.md](admin.md)).
`enclave-fleetd -data DIR seed-demo` fills an empty store with made-up machines to try it.

TODO: signed airgapped bundles, mTLS device certs from the TPM.
