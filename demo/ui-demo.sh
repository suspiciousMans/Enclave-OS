#!/usr/bin/env bash
# Screenshots of the fleet dashboard (demo machines) and the first-boot setup
# wizard (dry run: nothing on this computer changes). Needs Go and Node with
# Playwright.   demo/ui-demo.sh [out-dir]
set -euo pipefail
out=$(realpath -m "${1:-ui-output}"); mkdir -p "$out"
work=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT
here=$(cd "$(dirname "$0")/.." && pwd)
(cd "$here/services" && go build -o "$work/fleetd" ./fleetd && go build -o "$work/setup" ./enclave-setup)

"$work/fleetd" -data "$work/fleet" seed-demo
ENCLAVE_FLEET_ADMIN_TOKEN=demo-token "$work/fleetd" -listen 127.0.0.1:18443 -data "$work/fleet" > "$work/fleetd.log" 2>&1 &

r=$work/root
mkdir -p "$r/usr/share/enclave" "$r/etc/enclave" "$r/run/enclave" "$r/usr/share/zoneinfo"
cat > "$r/usr/share/enclave/client.json" <<'J'
{"client":"northside","display_name":"Northside Family Clinic","providers":{"anthropic":true,"openai":false},"fleet":{"mode":"hosted"}}
J
cp "$here/base/rootfs/usr/share/enclave/policy-packs/${PACK:-hipaa-lockdown}.json" "$r/etc/enclave/policy.json"
echo '{"login":{"provider":"ad","domain":"corp.northside.org"}}' > "$r/etc/enclave/sso.json"
cat > "$r/run/enclave/hardware.env" <<'J'
ENCLAVE_ACCEL=cuda
ENCLAVE_RAM_GB=62.7
ENCLAVE_VRAM_GB=24.0
ENCLAVE_MODEL_RECOMMENDED=qwen2.5-32b-instruct-q4_k_m.gguf
ENCLAVE_MODEL_MISSING=true
ENCLAVE_MODEL_REASON="qwen2.5-32b fits 24 GB GPU memory (needs 22.5 of 23.0 GB at 8k context); no model on disk yet"
J
[[ -d /usr/share/zoneinfo/America ]] && cp -r /usr/share/zoneinfo/America /usr/share/zoneinfo/Europe "$r/usr/share/zoneinfo/" 2>/dev/null || true
"$work/setup" -dry-run -root "$r" -listen 127.0.0.1:18090 -pin 424242 > "$work/setup.log" 2>&1 &
sleep 2
node "$here/demo/ui-screenshots.mjs" "$out"
cp "$work/setup.log" "$out/setup-dry-run.log"
