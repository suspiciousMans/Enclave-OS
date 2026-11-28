# Client overlay template

Copy with `build/new-client.sh <name> <edition>`, then edit:

- `client.json`: edition, update channel, models, which providers are allowed, Harness bundle
- `rootfs/etc/enclave/gateway.json`: model routing and data-class policy
- `rootfs/etc/enclave/agents/*.json`: one manifest per agent
- `rootfs/`: anything else to drop onto the image (branding, CA certs, extra config)

Provider API keys are **never** committed here. They're loaded at install time as TPM-sealed systemd credentials.
