# Run the Enclave OS demo VM on Windows

The `demo` workflow exports the VM it just tested as **enclave-os-demo-vm**, on the run's
Actions page under *Artifacts*. The VM comes with the demo model already in it.

- **Login:** `enclave` / `enclave-demo` (demo build only)
- **Needs:** 8 GB RAM for the VM, about 25 GB free disk, virtualization turned on in BIOS

## Hyper-V (Windows 10/11 Pro or Enterprise)
1. Unzip the artifact and keep `enclave-os-demo.vhdx`.
2. Hyper-V Manager → New → Virtual Machine → **Generation 2**, 8192 MB memory (untick dynamic),
   network **Default Switch**, *Use an existing virtual hard disk* → the `.vhdx`.
3. Before starting: VM Settings → Security → **untick Enable Secure Boot** (demo images aren't signed yet).
   Processor → 4 virtual processors.
4. Start → Connect. Log in at the console, run `ip -4 addr` to get the IP.
5. In your browser, open `https://<that IP>:9090` for the web panel (accept the self-signed certificate).

## VirtualBox (any Windows edition)
1. Unzip, keep `enclave-os-demo.vmdk`.
2. New VM → Type *Linux*, Version *Arch Linux (64-bit)*, 8192 MB, 4 CPUs,
   **System → Enable EFI**, use existing disk → the `.vmdk`.
3. Network: NAT with port forwards 9090→9090 and 2222→22 (Settings → Network → Port Forwarding).
4. Start, log in, then open `https://localhost:9090`.

## Try it inside the VM
```sh
sudo -i
cat /run/enclave/hardware.env           # what hardware detection chose
curl -s localhost:8088/v1/chat/completions -H 'Content-Type: application/json' \
  -H 'X-Enclave-Data-Class: local-only' \
  -d '{"model":"local/default","messages":[{"role":"user","content":"Hello!"}]}' | jq -r '.choices[0].message.content'
enclave-gateway -verify-audit /var/lib/enclave-gateway/audit.jsonl
```
