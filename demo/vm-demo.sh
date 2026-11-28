#!/usr/bin/env bash
# Runs inside a booted Enclave OS VM (as root over SSH). Output is the demo transcript.
set -u
GW=http://127.0.0.1:8088/v1/chat/completions
step() { printf '\n━━━ %s ━━━\n' "$*"; }
ask() { # model class prompt
  curl -sS -D /tmp/h -o /tmp/b -w '%{http_code}' "$GW" -H 'Content-Type: application/json' \
    -H "X-Enclave-Agent: demo-agent" -H "X-Enclave-Data-Class: $2" \
    -d "$(jq -nc --arg m "$1" --arg p "$3" '{model:$m,max_tokens:80,messages:[{role:"user",content:$p}]}')" > /tmp/code
  echo "HTTP $(cat /tmp/code)   backend=$(grep -i '^x-enclave-backend' /tmp/h | cut -d' ' -f2 | tr -d '\r')$(grep -qi '^x-enclave-rerouted' /tmp/h && echo '   (rerouted to local)')"
  jq -r '.choices[0].message.content // .error.message // .' /tmp/b 2>/dev/null | head -8 || head -c 400 /tmp/b
}

step "Enclave OS"
grep -E '^(NAME|ID|BUILD_ID)=' /etc/os-release; echo "kernel: $(uname -r)"

step "Image-based, atomic OS (bootc)"
bootc status 2>&1 | head -15

step "System files are read-only"
touch /usr/bin/tamper 2>&1 | sed 's/^/  /'

step "Hardware auto-detect"
enclave-hwdetect -out /run/enclave/hardware.env
cat /run/enclave/hardware.env

step "Starting the local model engine picked for this hardware"
systemctl restart enclave-hwdetect.service
for i in $(seq 1 120); do curl -fsS http://127.0.0.1:8081/health >/dev/null 2>&1 && break; sleep 5; done
systemctl --no-pager --lines=0 status 'enclave-llama-*' enclave-gateway 2>&1 | grep -E '^●|Active:'

step "1. Local model, confidential data (never leaves the box)"
ask local/default local-only "In one sentence: why would a business run AI models on its own hardware?"

step "2. Agent asks for a cloud model but the data is confidential"
ask claude-sonnet-4-5 local-only "Summarise this confidential client note in one line: Q3 revenue down 4%, new hire starts Monday."

step "3. Public data may use a provider API (no key on this demo box)"
ask claude-sonnet-4-5 public "Say hello."

step "4. Unknown model is refused by policy"
ask mystery-model public "hi"

step "Tamper-evident audit log (last 4 entries)"
LOG=/var/lib/enclave-gateway/audit.jsonl
tail -n 4 "$LOG" | jq -c '{seq,actor,action,model:.data.model,class:.data.data_class,backend:.data.backend,denied:.data.denied,hash:(.hash[0:12]+"…")}'
enclave-gateway -verify-audit "$LOG"

step "Someone edits the log…"
cp "$LOG" /tmp/forged.jsonl && sed -i '2s/"local-only"/"public"/' /tmp/forged.jsonl
enclave-gateway -verify-audit /tmp/forged.jsonl 2>&1 | sed 's/^.*FAILED/FAILED/'

step "Sandboxed agent: what enclaved launches for a manifest"
mkdir -p /tmp/agents && cp /tmp/example-agent.json /tmp/agents/
enclaved -agents /tmp/agents list
enclaved -agents /tmp/agents -dry-run run example-agent | tr ' ' '\n' | grep -E 'cap-drop|read-only|runsc|MemoryMax|CPUQuota|no-new-priv|OPENAI_BASE_URL' | sed 's/^/  /'

step "Failed systemd units"
systemctl --failed --no-pager --no-legend || true
echo "(done)"
