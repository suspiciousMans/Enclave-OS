# Merge records

The pull-request bodies for the two branches behind the agent-network,
console and Harness work. Neither could be opened as a GitHub pull request
from this workspace (no API credentials), so both were merged into `main`
directly, and their records live here.

1. [security-egress-hardening.md](security-egress-hardening.md) — attested
   cloud egress, the data class from the agent manifest, verified Harness
   bundles, the sandbox/network rules and the checked firewall. Merged as
   `a8f53b6`; follow-ups `2bf395b`, `1c22908`.
2. [console-harness-branding.md](console-harness-branding.md) — the box
   console, the Harness bundle format and installer, the provider stub,
   branding/desktops, the console demo and its docs. Merged as `274263f`;
   follow-ups `75285d3`, `f302aa8`, `c37e13b`, `a9e1b94`.

The hardening branch landed first; the console builds on it.

Branch state: `main` carries both records. The two merged branches are
deleted locally and still wait for deletion on the remote; the remote also
carries two old `claude/*` branches (the default is
`claude/project-thread-2qo7qv`), and there is no `demo-assets` or `verify/*`
branch.
