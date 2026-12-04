# Running Enclave boxes: setup, sign-in, rules, models, backups, lock and wipe

Each section says what it does, where it lives, and what we have not verified yet.

## First-boot setup wizard (`enclave-setup`)

A new box serves a setup page on port 8090 until someone finishes it. On the box's own screen it opens
without a PIN; from another computer, the console shows the address and a 6-digit PIN.
Steps: machine name and time zone, administrator account, staff sign-in (local, Active Directory or Google
Workspace), connection code for the fleet, cloud keys (only if the client and policy pack allow cloud models),
backups with the recovery code, and the model download. Steps the policy pack requires can't be skipped.
Finishing writes `/var/lib/enclave/setup.json` and the service never starts again.
Secrets go to commands on stdin, never on the command line, and are dropped from memory after finishing.
Try it without changing anything: `enclave-setup -dry-run -root <dir>`.

Desktop (GNOME/KDE) boxes show the wizard full-screen on the box itself at first boot (`enclave-setup-kiosk`, a locked-down browser with no login), then switch to the normal login screen once setup is finished. Untested on real display hardware so far; if the screen stays blank, set the box up from another computer with the PIN.
The page is plain HTTP on the local network during setup only.

## Staff sign-in (`enclave-sso`, `/etc/enclave/sso.json`)

- Computer sign-in (console, desktop, Cockpit): Active Directory via sssd + Samba (net ads join) (`enclave-sso join-ad USER`, password on stdin),
  or Google Workspace via Secure LDAP (needs the client certificate from the Admin console). Local accounts keep working.
  `allowed_groups` limits who may sign in; `admin_groups` get sudo.
- Web sign-in (OIDC: Google, Microsoft Entra ID, or any OIDC provider): the fleet dashboard (`enclave-fleetd -sso sso.json`)
  and the gateway (`auth` in gateway.json, set from client.json `sso.web`). The gateway records the person in the audit log
  and, with `require: remote`, refuses unsigned requests from other machines (agents on the box are unaffected).
  The gateway port is still closed to the network by the base firewall; a client overlay opens it when it wants LAN users.

If the site's DNS doesn't serve the domain's SRV records, list the domain controllers in `login.servers`
(`["dc1.corp.acme.com"]`); sssd, Kerberos and the join then use those names.

Tested: the pilot VM test runs a throwaway Samba AD domain controller (`demo/samba-ad`), joins the box, and checks
that a member of the allowed group signs in (PAM and real SSH with her directory password), a wrong password and a user
outside the group are refused, and the admin group gets sudo (`demo/ad-check.sh`). Not yet tried against a Windows
Server DC or a Google Workspace tenant; the OIDC flow is tested against a fake provider.

## Policy packs (`enclave-policy`, `/usr/share/enclave/policy-packs`)

`client.json` names a pack (`baseline`, `hipaa-lockdown`, `airgapped`). When the client image builds, `enclave-policy apply`
writes it into config: which data may use cloud models, USB storage, SSH, screen lock, idle logout, offline lock, gVisor for
every agent (enclaved refuses manifests that don't comply). `enclave-policy check` runs hourly, checks the live machine
(Secure Boot, TPM, disk encryption, backups, directory sign-in, fleet enrolment and the above) and reports to the dashboard.
The HIPAA-style pack covers technical safeguards only; it says so on the setup page. `enclave-policy check PACK` shows how
the machine would fare against another pack without changing anything.

## Trying it from the USB stick (live mode)

Booting the installer stick asks on the console: **T** to try Enclave OS from the stick, or **I** to install it onto
the largest internal disk (erasing it). Nothing typed for 30 seconds means Try, so a stick left in a PC never wipes
it. Try mode runs the whole OS from the stick; the installer exits before it looks at any other disk, and CI checks
that a PC disk is byte-for-byte unchanged after a live boot. Your changes stay on the stick.

`install.json` on the stick's payload partition controls the menu: `default` (`live` or `install`) is what happens
when nobody answers, and `"menu_timeout": 0` skips the menu for zero-touch installs. `build/usb-default.sh <usb.img>
install` flips a stick's default; `ENCLAVE_USB_DEFAULT=install` does it at build time. The kernel argument
`enclave.live` forces Try with no menu. Untested on real hardware: if the console shows no menu, wait 30 seconds
and the stick starts in Try mode.

## Disk encryption (installer, `enclave-disk`)

The USB installer puts the system on LUKS2 when the machine has a TPM 2.0 (`install.json` `encrypt`: `auto`, the default;
`tpm` to refuse machines without one; `none`). The only key at first is the TPM, bound to the Secure Boot state (PCR 7),
so the disk opens by itself on that machine and nowhere else. The setup wizard shows a disk recovery key next to the backup
recovery code and adds it on Finish; that key is what the machine asks for at boot if the TPM can't unlock (motherboard
replaced, Secure Boot turned off or re-keyed). `enclave-disk status` shows the state; `enclave-disk new-recovery-key`
replaces the recovery key. If the TPM is off in the firmware, `auto` installs unencrypted and says so on screen, and the
HIPAA pack's disk check fails. VM images built with `build/disk.sh` are not encrypted.

## Model sizing (`enclave-hwdetect`, `/usr/share/enclave/models.json`, `enclave-models`)

At boot hwdetect measures GPU memory (nvidia-smi, amdgpu sysfs) or RAM, picks the largest model tier that fits with an 8k
context (longer if there's room), and writes `/run/enclave/llama.env` for the engine. If that model isn't downloaded it runs
the largest one that is (or `default.gguf`) and says so; `enclave-models pull` fetches it. CPU-only boxes are capped at 14B for speed.
The memory figures are estimates for Q4_K_M files; check them on real cards when we do the hardware test.

## Backups (`enclave-backup`, `/etc/enclave/backup.json`)

Nightly, encrypted on the box with AES-256-GCM in 1 MB chunks (any edit, reordering or truncation fails). The key is sealed to the
TPM; the person who set up the box holds it as a 14-group recovery code. Destinations: a folder (USB, network share) or the fleet
control plane, which stores but can't read them (keeps 7). Restore: `enclave-backup restore -code ... FILE` on a new box, then reboot.
Provider API keys sealed to the old TPM must be entered again.

## Lock and wipe (dashboard, `/usr/libexec/enclave/lockdown`)

From a machine's page in the dashboard (or `POST /admin/devices/{id}/command`): **lock** stops the AI services, ends staff sessions,
blocks sign-in (root and the fleet agent still work) and shows a message; it survives reboots; **unlock** undoes it.
**Wipe** needs the device id typed back; the box reports first, then erases LUKS keyslots (if encrypted), sealed keys and the TPM,
deletes data, models and home folders, and powers off. On an encrypted install that makes the whole disk unreadable at once
(the installer test checks no key slots are left); without encryption, deleted data may be recoverable from the disk.
A box can also lock itself after `offline_lock_days` without contact, and unlocks on the next contact.
