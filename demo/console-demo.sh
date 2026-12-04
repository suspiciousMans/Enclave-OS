#!/usr/bin/env bash
# Run the Enclave OS services for real, in a directory tree, so the console can
# be looked at and recorded without an installed machine.
#
#   demo/console-demo.sh up        start everything (default)
#   demo/console-demo.sh seed      make some real requests so the log has history
#   demo/console-demo.sh down      stop everything
#
# Everything here is the shipped binary: enclave-hwdetect sizes a model from the
# real /proc and PCI bus, llama.cpp serves it, enclave-gateway routes and audits,
# enclave-policy checks the pack, enclave-backup encrypts a real archive,
# enclave-harness installs a hash-pinned signed bundle through its own install
# path (and refuses a tampered copy), and enclave-ui is the console. The only
# thing that is a stand-in is
# enclave-provider-stub, which stands in for a hosted model provider so the
# cloud path can be exercised on one machine; it says so in every answer.
set -euo pipefail
cd "$(dirname "$0")/.."

ROOT=${ROOT:-/tmp/enclave-demo}
BIN=$ROOT/bin
MODEL=${MODEL:-/tmp/models/qwen2.5-0.5b-instruct-q4_k_m.gguf}
LLAMA=${LLAMA:-/tmp/llama/build/bin/llama-server}
GOCACHE=${GOCACHE:-/tmp/gocache}
export PATH=${GOROOT_BIN:-/tmp/go/bin}:$PATH

# Ports, all loopback: the engine, the attested provider stand-in, and the
# unattested target that must never be dialled.
PORT_ENGINE=8081
PORT_PROVIDER=8082
PORT_SHADOW=8083
PORT_GATEWAY=8088
PORT_UI=8099
PORT_FLEET=8443

say() { printf '\033[1;34m==\033[0m %s\n' "$*"; }
step() { printf '   %s\n' "$*"; }

build() {
  mkdir -p "$BIN"
  say "building the services"
  ( cd services && for pair in gateway:enclave-gateway enclave-ui:enclave-ui fleetd:enclave-fleetd \
      hwdetect:enclave-hwdetect enclave-policy:enclave-policy enclave-backup:enclave-backup \
      enclaved:enclaved provider-stub:enclave-provider-stub enclave-harness:enclave-harness; do
      go build -o "$BIN/${pair#*:}" "./${pair%%:*}"
    done )
}

tree() {
  say "laying out $ROOT"
  mkdir -p "$ROOT"/{etc/enclave/agents,run/enclave,var/lib/enclave/{models,backup,work},var/lib/enclave/ui,var/lib/enclave-gateway,var/lib/enclave-fleetd,var/backups}
  mkdir -p "$ROOT"/usr/share/enclave/policy-packs "$ROOT"/usr/local/bin
  cp base/rootfs/usr/share/enclave/policy-packs/*.json "$ROOT"/usr/share/enclave/policy-packs/
  cp base/rootfs/usr/share/enclave/models.json "$ROOT/usr/share/enclave/"
  jq --arg dest "dir:$ROOT/var/backups" --arg stamp "$ROOT/var/lib/enclave/backup/last" \
    '.destination = $dest | .stamp = $stamp' \
    base/rootfs/etc/enclave/backup.json > "$ROOT/etc/enclave/backup.json"

  cat > "$ROOT/usr/share/enclave/client.json" <<'JSON'
{
  "client": "acme-dental",
  "display_name": "Acme Dental",
  "cpu_level": "baseline",
  "desktop": "none",
  "update_channel": "stable",
  "models": ["local/default"],
  "providers": { "anthropic": true, "openai": false },
  "policy_pack": "baseline",
  "fleet": { "mode": "onprem", "control_plane": "http://127.0.0.1:8443", "offline_lock_days": 0 }
}
JSON

  # The provider stand-in insists on this key, so a successful answer proves the
  # gateway injected its own and the caller never carried one.
  head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$ROOT/var/lib/enclave/provider.key"

  # Three ways a cloud model can end: served by the attested provider, clamped
  # back to local by the manifest, or refused because the target is not
  # attested. "shadow" is a healthy endpoint that is deliberately not on the
  # egress list, so nothing but the allowlist can stop it.
  cat > "$ROOT/etc/enclave/gateway.json" <<JSON
{
  "listen": "127.0.0.1:$PORT_GATEWAY",
  "audit_log": "$ROOT/var/lib/enclave-gateway/audit.jsonl",
  "default_data_class": "local-only",
  "cloud_allowed_for": ["public"],
  "fallback_model": "local/default",
  "backends": {
    "local": { "base_url": "http://127.0.0.1:$PORT_ENGINE/v1", "local": true, "strip_prefix": "local/" },
    "provider": { "base_url": "http://127.0.0.1:$PORT_PROVIDER/v1", "api_key_file": "$ROOT/var/lib/enclave/provider.key" },
    "shadow": { "base_url": "http://127.0.0.1:$PORT_SHADOW/v1" }
  },
  "routes": [
    { "model": "local/*", "backend": "local" },
    { "model": "claude-*", "backend": "provider" },
    { "model": "gpt-*", "backend": "shadow" }
  ],
  "egress": { "allow": ["127.0.0.1:$PORT_PROVIDER"] }
}
JSON

  # Three agents with different rights: this is what the gateway enforces.
  cat > "$ROOT/etc/enclave/agents/intake.json" <<'JSON'
{
  "name": "intake",
  "image": "ghcr.io/acme/agent-intake@sha256:6f1c2a9d4b8e5f0a7c3d1e2b4a5f6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b",
  "command": ["agent", "--queue", "/work/inbox"],
  "model": "local/default",
  "data_class": "internal",
  "isolation": "gvisor",
  "tools": ["filesystem"],
  "egress": [],
  "mounts": [{ "host": "/var/lib/enclave/work/intake", "path": "/work", "read_only": false }],
  "triggers": [{ "type": "schedule", "schedule": "Mon..Fri 07:30" }],
  "approval_required": ["email.send"],
  "limits": { "cpu": "2", "memory": "4G", "timeout": "20m" }
}
JSON
  cat > "$ROOT/etc/enclave/agents/analyst.json" <<'JSON'
{
  "name": "analyst",
  "image": "ghcr.io/acme/agent-analyst@sha256:1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f901",
  "command": ["agent", "--reports", "/work/reports"],
  "model": "local/default",
  "data_class": "local-only",
  "isolation": "gvisor",
  "tools": ["filesystem"],
  "mounts": [{ "host": "/var/lib/enclave/work/analyst", "path": "/work", "read_only": true }],
  "triggers": [{ "type": "manual" }],
  "limits": { "cpu": "1", "memory": "2G", "timeout": "10m" }
}
JSON
  cat > "$ROOT/etc/enclave/agents/digest.json" <<'JSON'
{
  "name": "digest",
  "image": "ghcr.io/acme/agent-digest@sha256:9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0",
  "command": ["agent", "--news"],
  "model": "local/default",
  "data_class": "public",
  "isolation": "gvisor",
  "tools": ["web"],
  "triggers": [{ "type": "schedule", "schedule": "daily 06:00" }],
  "approval_required": ["email.send", "payment.send"],
  "limits": { "cpu": "1", "memory": "2G", "timeout": "15m" }
}
JSON

  ln -sfn "$MODEL" "$ROOT/var/lib/enclave/models/$(basename "$MODEL")"
}

# Install the reference Harness bundle the way an operator (or the fleet) would:
# the OS generates/accepts a pinned key, the bundle is signed, and only then does
# `enclave-harness install` put it under /usr/share/enclave/harness.
install_harness() {
  say "installing the reference Harness bundle"
  local key=$ROOT/etc/enclave/harness-dev.key
  local bundle=$ROOT/var/lib/enclave/harness-src
  rm -rf "$bundle"
  cp -r harness "$bundle"
  mkdir -p "$bundle/bin"
  cp "$BIN/enclave-harness" "$bundle/bin/enclave"

  "$BIN/enclave-harness" keygen -out "$key" -pub-out "$ROOT/etc/enclave/harness.pub" | sed 's/^/   /'
  "$BIN/enclave-harness" sign -key "$key" -bundle "$bundle" | sed 's/^/   /'
  "$BIN/enclave-harness" install -bundle "$bundle" -root "$ROOT" | sed 's/^/   /'
  "$BIN/enclave-harness" status -root "$ROOT" | sed 's/^/   /'

  # The signature pins every file, not just harness.json: a copy whose agent
  # manifest was widened after signing must not install, and the bundle that is
  # already installed must stay untouched.
  local bad=$ROOT/var/lib/enclave/harness-tampered
  rm -rf "$bad"
  cp -r "$bundle" "$bad"
  sed -i 's/"data_class": "internal"/"data_class": "public"/' "$bad/agents/harness-intake.json"
  if "$BIN/enclave-harness" install -bundle "$bad" -root "$ROOT" >"$ROOT/run/harness-tamper.log" 2>&1; then
    echo "a tampered bundle was installed — this is a bug" >&2
    exit 1
  fi
  step "refused a tampered bundle: $(tail -n 1 "$ROOT/run/harness-tamper.log" | sed 's|^[0-9/]* [0-9:]* ||')"
  "$BIN/enclave-harness" status -root "$ROOT" | sed 's/^/   /'
}

hwdetect() {
  say "sizing a model for this hardware (real PCI + /proc)"
  "$BIN/enclave-hwdetect" \
    -pci /sys/bus/pci/devices -out "$ROOT/run/enclave/hardware.env" \
    -catalog "$ROOT/usr/share/enclave/models.json" -models "$ROOT/var/lib/enclave/models" \
    -meminfo /proc/meminfo -llama-env "$ROOT/run/enclave/llama.env" | sed 's/^/   /'
}

policy() {
  say "applying the client's policy pack"
  "$BIN/enclave-policy" -root "$ROOT" -client /usr/share/enclave/client.json apply | sed 's/^/   /'
  say "checking this machine against it"
  "$BIN/enclave-policy" -root "$ROOT" check | sed 's/^/   /' || true
}

start() {
  local model ctx
  # shellcheck disable=SC1090
  source <(grep -E '^LLAMA_ARG_(MODEL|CTX_SIZE)' "$ROOT/run/enclave/llama.env")
  # Name the model the engine is actually launched with, not the one llama.env
  # proposes, so the console readout cannot describe a different model.
  model=$MODEL
  ctx=${LLAMA_ARG_CTX_SIZE:-2048}
  # The demo is not a mock: without llama.cpp or a model there is no engine, so
  # say that and stop instead of printing one that never answers.
  if [[ ! -x $LLAMA ]]; then
    say "engine not available: build llama.cpp and pass LLAMA=... (this script looked for $LLAMA)" >&2
    exit 1
  fi
  if [[ ! -f $MODEL ]]; then
    say "model not available: put a GGUF at $MODEL or pass MODEL=..." >&2
    exit 1
  fi
  say "engine: llama.cpp on 127.0.0.1:$PORT_ENGINE (${model##*/}, ${ctx} ctx)"
  nohup "$LLAMA" -m "$MODEL" --host 127.0.0.1 --port "$PORT_ENGINE" --alias default \
    -c "$ctx" -t 2 -b 256 --no-warmup > "$ROOT/run/llama.out" 2>&1 &
  echo $! > "$ROOT/run/llama.pid"

  say "provider stand-in on 127.0.0.1:$PORT_PROVIDER (LOCAL STAND-IN, not a hosted provider)"
  nohup "$BIN/enclave-provider-stub" -listen "127.0.0.1:$PORT_PROVIDER" \
    -key-file "$ROOT/var/lib/enclave/provider.key" -name provider.enclave \
    > "$ROOT/run/provider.log" 2>&1 &
  echo $! > "$ROOT/run/provider.pid"

  say "gateway on 127.0.0.1:$PORT_GATEWAY (egress allow: 127.0.0.1:$PORT_PROVIDER)"
  nohup "$BIN/enclave-gateway" -config "$ROOT/etc/enclave/gateway.json" -agents "$ROOT/etc/enclave/agents" \
    -harness "$ROOT/usr/share/enclave/harness" -harness-pub "$ROOT/etc/enclave/harness.pub" \
    -policy-state "$ROOT/var/lib/enclave-gateway/verified-agents.json" \
    > "$ROOT/run/gateway.log" 2>&1 &
  echo $! > "$ROOT/run/gateway.pid"

  say "control plane on 127.0.0.1:$PORT_FLEET (demo fleet)"
  "$BIN/enclave-fleetd" -data "$ROOT/var/lib/enclave-fleetd" seed-demo >/dev/null 2>&1 || true
  nohup "$BIN/enclave-fleetd" -listen "127.0.0.1:$PORT_FLEET" -data "$ROOT/var/lib/enclave-fleetd" \
    > "$ROOT/run/fleetd.log" 2>&1 &
  echo $! > "$ROOT/run/fleetd.pid"

  cat > "$ROOT/etc/enclave/ui.json" <<JSON
{
  "listen": "127.0.0.1:$PORT_UI",
  "gateway": "http://127.0.0.1:$PORT_GATEWAY",
  "fleet": "http://127.0.0.1:$PORT_FLEET",
  "agents_dir": "$ROOT/etc/enclave/agents",
  "models_dir": "$ROOT/var/lib/enclave/models",
  "hardware_env": "$ROOT/run/enclave/hardware.env",
  "audit_logs": ["$ROOT/var/lib/enclave-gateway/audit.jsonl", "$ROOT/var/lib/enclave/audit.jsonl"],
  "policy_root": "$ROOT",
  "packs_dir": "/usr/share/enclave/policy-packs",
  "backup_stamp": "$ROOT/var/lib/enclave/backup/last",
  "backup_config": "$ROOT/etc/enclave/backup.json",
  "client_json": "$ROOT/usr/share/enclave/client.json",
  "harness_dir": "$ROOT/usr/share/enclave/harness",
  "harness_key": "$ROOT/etc/enclave/harness.pub",
  "allow_hosts": ["gateway.enclave", "fleet.enclave"],
  "admin_token_file": "$ROOT/var/lib/enclave/ui/admin-token",
  "session_key_file": "$ROOT/var/lib/enclave/ui/session-key",
  "fleet_admin_token_file": "$ROOT/var/lib/enclave-fleetd/admin-token"
}
JSON
  say "console on http://127.0.0.1:$PORT_UI"
  # PATH includes the tree's /usr/local/bin, where `enclave-harness install` put
  # the bundle's CLI, exactly as it is on an installed image.
  nohup env PATH="$ROOT/usr/local/bin:$BIN:$PATH" "$BIN/enclave-ui" -config "$ROOT/etc/enclave/ui.json" \
    > "$ROOT/run/ui.log" 2>&1 &
  echo $! > "$ROOT/run/ui.pid"

  # Wait for the pieces that make the console truthful.
  for i in $(seq 1 90); do curl -fsS "http://127.0.0.1:$PORT_UI/healthz" >/dev/null 2>&1 && break; sleep 1; done
  for i in $(seq 1 120); do curl -fsS "http://127.0.0.1:$PORT_ENGINE/health" >/dev/null 2>&1 && break; sleep 1; done
  # The console shows this engine; if it never answered, the demo must fail
  # rather than exit 0 and let the console report a model nobody can reach.
  if ! curl -fsS "http://127.0.0.1:$PORT_ENGINE/health" >/dev/null 2>&1; then
    say "engine did not answer: see $ROOT/run/llama.out" >&2
    tail -n 5 "$ROOT/run/llama.out" >&2 || true
    exit 1
  fi
  for i in $(seq 1 30); do curl -fsS "http://127.0.0.1:$PORT_GATEWAY/healthz" >/dev/null 2>&1 && break; sleep 1; done
  for i in $(seq 1 15); do curl -fsS "http://127.0.0.1:$PORT_PROVIDER/healthz" >/dev/null 2>&1 && break; sleep 1; done
  curl -fsS "http://127.0.0.1:$PORT_UI/healthz" >/dev/null && say "console is up"
  curl -fsS "http://127.0.0.1:$PORT_ENGINE/health" >/dev/null && say "engine is up"
  curl -fsS "http://127.0.0.1:$PORT_PROVIDER/healthz" >/dev/null && say "provider stand-in is up"
  curl -fsS "http://127.0.0.1:$PORT_GATEWAY/healthz" >/dev/null && say "gateway is up"
  printf '%s\n' "$("$BIN/enclave-ui" -config "$ROOT/etc/enclave/ui.json" -print-token)" > "$ROOT/run/console-token"
  say "console token: $(cat "$ROOT/run/console-token")"
}

# The last ask's outcome, so the live-reload proof can assert rather than print.
ASK_BACKEND=""
ASK_REROUTED=""
ask() { # agent class model prompt
  local gw=http://127.0.0.1:$PORT_GATEWAY/v1/chat/completions
  local agent=$1 class=$2 model=$3 prompt=$4 code backend rerouted=false
  code=$(curl -sS -o /tmp/enclave-b -D /tmp/enclave-h -w '%{http_code}' "$gw" \
    -H 'Content-Type: application/json' \
    -H "X-Enclave-Agent: $agent" -H "X-Enclave-Data-Class: $class" \
    -d "$(jq -nc --arg m "$model" --arg p "$prompt" '{model:$m,max_tokens:60,messages:[{role:"user",content:$p}]}')")
  # A refused request carries no backend header, so neither lookup may abort.
  backend=$(grep -i '^x-enclave-backend:' /tmp/enclave-h 2>/dev/null | tr -d '\r' | awk '{print $2}') || true
  if grep -qi '^x-enclave-rerouted:' /tmp/enclave-h; then rerouted=true; fi
  ASK_BACKEND=$backend
  ASK_REROUTED=$rerouted
  local note=""
  [[ $rerouted == true ]] && note=' (policy rerouted)'
  printf '   %-10s %-10s %-17s HTTP %-3s backend=%-9s%s\n' \
    "$agent" "$class" "$model" "$code" "${backend:-—}" "$note"
  if [[ $code != 200 ]]; then head -c 200 /tmp/enclave-b | sed 's/^/      /'; echo; fi
}

require_backend() {
  if [[ ${ASK_BACKEND:-} != "$1" ]]; then
    echo "live reload proof failed: expected backend=$1, got ${ASK_BACKEND:-none}" >&2
    exit 1
  fi
}

# One console Harness check's detail, through the same signed-in API the browser
# uses. Used to prove the console and `status` agree on the exact failure.
console_check() { # name
  local tok jar out
  tok=$(cat "$ROOT/run/console-token")
  jar=$(mktemp)
  curl -fsS -c "$jar" -b "$jar" -H 'Content-Type: application/json' \
    -H 'Origin: http://127.0.0.1:8099' -d "{\"token\":\"$tok\"}" \
    http://127.0.0.1:8099/api/session >/dev/null
  out=$(curl -fsS -b "$jar" http://127.0.0.1:8099/api/harness | \
    jq -r --arg n "$1" '.checks[] | select(.name==$n) | .detail')
  rm -f "$jar"
  printf '%s\n' "$out"
}

# Tamper with the deployed agent only: the signed bundle still verifies, so the
# gateway must keep the class it last verified and report the drift.
tamper_agent() {
  local f=$ROOT/etc/enclave/agents/harness-intake.json
  local signed=$ROOT/usr/share/enclave/harness/agents/harness-intake.json
  sed -i 's/"data_class": "public"/"data_class": "local-only"/' "$f"
  if cmp -s "$f" "$signed"; then
    echo "tamper: deployed harness-intake is not public; install the public bundle first" >&2
    exit 1
  fi
  step "tampered the deployed harness-intake.json (public → local-only); the bundle is untouched"
}

restore_agent() {
  cp "$ROOT/usr/share/enclave/harness/agents/harness-intake.json" "$ROOT/etc/enclave/agents/harness-intake.json"
  step "restored the deployed harness-intake.json from the installed bundle"
}

# Re-sign the reference bundle with one agent's class changed, through the same
# install path an operator uses. Used by the live-reload proof and the recording.
install_variant() { # public|internal
  local class=$1 dir
  if [[ ! -f $ROOT/etc/enclave/harness-dev.key || ! -d $ROOT/var/lib/enclave/harness-src ]]; then
    echo "no signed source bundle; run '$0 harness' first" >&2
    return 1
  fi
  dir=$ROOT/var/lib/enclave/harness-$class
  rm -rf "$dir"
  cp -r "$ROOT/var/lib/enclave/harness-src" "$dir"
  if [[ $class == public ]]; then
    sed -i 's/"data_class": "internal"/"data_class": "public"/' "$dir/agents/harness-intake.json"
  fi
  "$BIN/enclave-harness" sign -key "$ROOT/etc/enclave/harness-dev.key" -bundle "$dir" | sed 's/^/   /'
  "$BIN/enclave-harness" install -bundle "$dir" -root "$ROOT" | sed 's/^/   /'
}

# The promise under test: installing a bundle on a live box changes enforcement
# in the running gateway (same pid), and restoring it changes it back.
reload_demo() {
  if [[ ! -f $ROOT/etc/enclave/harness-dev.key || ! -d $ROOT/var/lib/enclave/harness-src || ! -f $ROOT/run/gateway.pid ]]; then
    step "skipping the live reload proof: run the harness and start steps first"
    return 0
  fi
  local pid aud start
  pid=$(cat "$ROOT/run/gateway.pid")
  aud=$ROOT/var/lib/enclave-gateway/audit.jsonl
  say "live policy reload: the gateway is already running as pid $pid"
  step "before the install: harness-intake is internal, so a public claim is clamped"
  ask harness-intake public claude-haiku-4-5 "Summarise the intake queue for a public release note."
  require_backend local
  [[ $ASK_REROUTED == true ]] || { echo "expected the clamp to be recorded as rerouted" >&2; exit 1; }

  step "signing and installing a bundle that declares harness-intake public"
  install_variant public
  [[ $(cat "$ROOT/run/gateway.pid") == "$pid" ]] || { echo "the gateway restarted; this proof is void" >&2; exit 1; }
  start=$(wc -l < "$aud")
  step "same gateway pid $pid; the next request must use the new class"
  	ask harness-intake public claude-haiku-4-5 "Draft the public release note from the intake queue."
  require_backend provider
  if ! tail -n +$((start + 1)) "$aud" | jq -e 'select(.action=="agents.reload") | .data.agents["harness-intake"] == "public"' >/dev/null; then
    echo "expected agents.reload with harness-intake public" >&2
    exit 1
  fi
  "$BIN/enclave-harness" status -root "$ROOT" | sed 's/^/   /'

  step "tampering only the deployed copy: the gateway must keep the last good class"
  tamper_agent
  local status_line console_line
  status_line=$("$BIN/enclave-harness" status -root "$ROOT" 2>&1 || true)
  console_line=$(console_check "Deployed agents match")
  for line in "$status_line" "$console_line"; do
    [[ $line == *harness-intake.json* ]] || { echo "a verdict does not name the tampered file: $line" >&2; exit 1; }
    [[ $line == *"does not match"* ]] || { echo "a verdict does not report the mismatch: $line" >&2; exit 1; }
  done
  step "console and status agree: ${console_line:0:104}…"
  ask harness-intake public claude-haiku-4-5 "Draft the public release note from the intake queue."
  require_backend provider
  if ! tail -n +$((start + 1)) "$aud" | jq -e 'select(.action=="agents.drift") | .data.reason | contains("harness-intake.json")' >/dev/null; then
    echo "expected an agents.drift entry naming harness-intake.json" >&2
    exit 1
  fi
  step "the gateway kept the verified class; the audit names the drift"

  step "restoring the deployed copy and the reference bundle"
  restore_agent
  ask harness-intake public claude-haiku-4-5 "Draft the public release note from the intake queue."
  require_backend provider
  install_variant internal
  	ask harness-intake public claude-haiku-4-5 "Summarise the intake queue."
  require_backend local
  if ! tail -n +$((start + 1)) "$aud" | jq -e 'select(.action=="agents.reload") | .data.agents["harness-intake"] == "internal"' >/dev/null; then
    echo "expected agents.reload with harness-intake internal after the restore" >&2
    exit 1
  fi
  [[ $(cat "$ROOT/run/gateway.pid") == "$pid" ]] || { echo "the gateway restarted; this proof is void" >&2; exit 1; }
  step "same gateway pid $pid; install → provider → drift/last-good → restore → clamp, all live"
}

seed() {
  # `seed` makes real requests, so without the gateway there is nothing to ask.
  if ! curl -fsS "http://127.0.0.1:$PORT_GATEWAY/healthz" >/dev/null 2>&1; then
    say "gateway is not up: run demo/console-demo.sh up first" >&2
    exit 1
  fi
  say "making real requests so the log has history"
  ask intake internal local/default "Summarise this morning's intake queue."
  ask analyst local-only local/default "Which patients are overdue for a recall?"

  say "cloud path (an attested provider, a clamped agent, an unattested target)"
  ask digest public claude-haiku-4-5 "Write the public release note for this week."
  ask analyst public claude-haiku-4-5 "Send these patient records to the cloud for sorting."
  ask digest public gpt-4o "Draft the newsletter in the cloud."

  say "an unknown agent claiming public, for the record"
  ask unknown-bot public local/default "hello"

  reload_demo

  say "encrypted backup"
  local code
  code=$("$BIN/enclave-backup" new-code)
  printf '%s\n' "$code" > "$ROOT/run/backup-code"
  "$BIN/enclave-backup" create -config "$ROOT/etc/enclave/backup.json" -root "$ROOT" \
    -code "$code" -to "$ROOT/var/backups" | sed 's/^/   /'
  "$BIN/enclave-backup" list -config "$ROOT/etc/enclave/backup.json" "$ROOT/var/backups" | sed 's/^/   /'
  "$BIN/enclave-backup" verify -config "$ROOT/etc/enclave/backup.json" -code "$code" \
    "$(ls -t "$ROOT"/var/backups/*.ebk | head -1)" | sed 's/^/   /'
}

down() {
  for p in ui fleetd gateway provider llama; do
    if [[ -f $ROOT/run/$p.pid ]]; then
      kill "$(cat "$ROOT/run/$p.pid")" 2>/dev/null || true
      rm -f "$ROOT/run/$p.pid"
    fi
  done
  say "stopped"
}

case ${1:-up} in
  up) build; tree; install_harness; hwdetect; policy; start; seed ;;
  harness) install_harness ;;
  seed) seed ;;
  public|internal) install_variant "$1" ;;
  tamper) tamper_agent ;;
  restore-agent) restore_agent ;;
  down) down ;;
  start) start ;;
  *) echo "usage: demo/console-demo.sh [up|harness|seed|public|internal|tamper|restore-agent|down]" >&2; exit 2 ;;
esac
