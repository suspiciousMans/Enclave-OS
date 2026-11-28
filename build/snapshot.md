# Repo snapshots (taming a rolling release)

CachyOS and Arch roll continuously. Client boxes must not. So:

1. Nightly, mirror the CachyOS (`cachyos-v3`, `cachyos-core-v3`, `cachyos-extra-v3`, baseline `cachyos`) and Arch (`core`, `extra`) repos into a date folder: `mirror.enclave.example/2026-11-28/...`. That's like the Arch Linux Archive, but ours.
2. CI builds the image with `SNAPSHOT=<date>` and runs the smoke + hardware test matrix.
3. Passing images get the `edge` tag. After a week with no regressions they're promoted to `candidate`, then to `stable` by manual sign-off.
4. Client boxes follow their channel tag via `bootc upgrade`. They never run `pacman -Syu` themselves (and can't: `/usr` is read-only).

Security fixes can be fast-tracked by cutting a snapshot out of cycle.
