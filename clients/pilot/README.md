# Pilot client

The first client image made from `clients/_template` (`build/new-client.sh pilot none`).
Headless, local model by default, Anthropic and OpenAI allowed for `public` data only,
managed by an on-prem fleet control plane at `fleet.pilot.internal:8443`.

Tested end to end by `.github/workflows/pilot.yml`: build, install, boot, fleet enroll +
heartbeat + audit shipping, an over-the-air update through the fleet, the Harness CLI
against the gateway, and (when the repo has `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`
secrets) real cloud model calls with the keys sealed into the VM's TPM.

Keys on a real box: `echo -n "$KEY" | sudo enclave-set-key anthropic`.
