# Merge records

The pull-request bodies for the two branches behind the agent-network,
console and Harness work. Neither was opened as a GitHub pull request from
this workspace (at merge time it had no API credentials), so both were
merged into `main` directly, and their records live here.

1. [security-egress-hardening.md](security-egress-hardening.md) — attested
   cloud egress, the data class from the agent manifest, verified Harness
   bundles, the sandbox/network rules and the checked firewall. Merged as
   `a8f53b6`; follow-ups `2bf395b`, `1c22908`.
2. [console-harness-branding.md](console-harness-branding.md) — the box
   console, the Harness bundle format and installer, the provider stub,
   branding/desktops, the console demo and its docs. Merged as `274263f`;
   follow-ups `75285d3`, `f302aa8`, `c37e13b`, `a9e1b94`.

The hardening branch landed first; the console builds on it.

Branch state: `main` carries both records, is the default branch, and is the
only branch left. The two merged branches were deleted locally and on the
remote (from the owner's desktop, with the authenticated `gh`; tips
`a7f96d0` and `b82da78`, both fully merged), and the two old `claude/*`
branches (`claude/project-thread-2qo7qv`, `claude/project-thread-8xbwqg`,
both fully merged) were then deleted the same way; their closed pull
requests #1 and #2 remain readable, but their head branch is gone. There
is no `demo-assets` or `verify/*` branch.
