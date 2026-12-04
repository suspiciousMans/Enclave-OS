# Merge records

The pull-request bodies for the two branches behind the agent-network,
console and Harness work. Neither could be opened as a GitHub pull request
from this workspace (no API credentials), so both were merged into `main`
directly, and their records live here.

1. [security-egress-hardening.md](security-egress-hardening.md) — attested
   cloud egress, the data class from the agent manifest, verified Harness
   bundles, the sandbox/network rules and the checked firewall. Merged as
   `a8f53b6`, with follow-ups `2bf395b` (client images need an
   `egress.allow`, and the pilot check stages its demo identity) and
   `1c22908` (the agent subnet is dropped by source, the gateway starts
   after nftables).
2. [console-harness-branding.md](console-harness-branding.md) — the box
   console, the Harness bundle format and installer, the provider stub,
   branding/desktops, the console demo and its docs. Merged as `274263f`;
   `75285d3` then removed the screenshot tooling the branch still carried,
   `f302aa8` dropped the committed `demo-output/` cockpit screenshots and
   stopped CI committing demo output back to the branch, and
   `c37e13b`/`a9e1b94` made the demo fail honestly when llama.cpp or the
   gateway is missing.

The hardening branch landed first; the console builds on it. The two share
only `services/harness/` and a byte-identical `docs/harness.md`, so either
builds alone.
