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

echo "subordinate IDs for agent user namespaces: $(grep -c '^containers:' /etc/subuid 2>/dev/null || echo 0) range(s)"
for iso in container gvisor; do
  step "Running a real sandboxed agent (isolation: $iso)"
  mkdir -p /tmp/agents-$iso && sed "s/ISOLATION/$iso/" /tmp/hello-agent.json > /tmp/agents-$iso/hello-agent.json
  timeout 300 enclaved -agents /tmp/agents-$iso run hello-agent 2>&1 | tail -n 5
  echo "exit code: ${PIPESTATUS[0]}"
done

step "Agent network path (bridge, listener, reachability)"
ip -br addr | grep -E 'podman|veth' || echo "no podman bridge"
ss -ltnH 'sport = :8088' | awk '{print "gateway listening on", $4}'
podman run --rm --network enclave-agents docker.io/curlimages/curl:8.11.1 -sS -m 5 -o /dev/null -w 'container -> 10.89.7.1:8088/healthz HTTP %{http_code}\n' http://10.89.7.1:8088/healthz 2>&1 | tail -n 1
networkctl list --no-legend 2>/dev/null | awk '{print "networkd:", $2, $3, $4}'

step "Agent runs in the audit log"
podman network inspect enclave-agents --format '{{range .Subnets}}network {{.Subnet}} gateway {{.Gateway}}{{end}}' 2>/dev/null
tail -n 4 /var/lib/enclave/audit.jsonl | jq -c '{seq,actor,action,agent:.data.agent,isolation:.data.isolation,error:.data.error}'
enclave-gateway -verify-audit /var/lib/enclave/audit.jsonl

step "Gateway port is closed to the outside network"
nft list table inet enclave | grep -E 'dport' | sed 's/^ */  /'
nft list table inet enclave | grep -q 'dport { 8081, 8088 } drop' \
  || { echo "the firewall is not loaded: :8088 and :8081 are open to the network" >&2; exit 1; }

step "Post-boot health check"
systemctl is-active enclave-health.service >/dev/null 2>&1 || systemctl show -p ActiveState,Result enclave-health.service
journalctl -u enclave-health.service --no-pager -o cat | tail -n 3

step "Failed systemd units"
systemctl --failed --no-pager --no-legend || true
echo "(done)"
