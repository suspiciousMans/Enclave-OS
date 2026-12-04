#!/usr/bin/env bash
# Runs inside the pilot VM. Phase "boot": client config, local model, Harness,
# cloud keys if given. Phase "updated": after the fleet update.
phase=${1:-boot}; fail=0
step() { echo; echo "== $*"; }
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
GW=http://127.0.0.1:8088/v1/chat/completions
ask() { # model class prompt
  curl -sS -D /tmp/h -o /tmp/b -w '%{http_code}' "$GW" -H 'Content-Type: application/json' \
    -H "X-Enclave-Agent: pilot-check" -H "X-Enclave-Data-Class: $2" \
    -d "{\"model\":\"$1\",\"max_tokens\":40,\"messages\":[{\"role\":\"user\",\"content\":\"$3\"}]}"
}
# The pilot image ships no provider-capable agent, and the manifest on the box
# is the authority for an identity and its data class. A check that wants the
# cloud path (or the Harness CLI's identity) stages a manifest and removes it
# again; a real client gets these from its Harness bundle.
demo_agent() { # name class
  cat > "/etc/enclave/agents/$1.json" <<JSON
{"name":"$1","image":"ghcr.io/suspiciousmans/enclave-agent-base:latest","data_class":"$2"}
JSON
}
cleanup_agents() { rm -f /etc/enclave/agents/pilot-check.json /etc/enclave/agents/enclave-harness.json; }
trap cleanup_agents EXIT
cleanup_agents  # a killed run may have left a public manifest behind

if [[ $phase == boot ]]; then
  step "Client image"
  jq -c '{client, display_name, fleet}' /usr/share/enclave/client.json
  cat /etc/enclave/fleet.json
  check "fleet config generated from client.json" '[[ $(jq -r .control_plane /etc/enclave/fleet.json) == http://fleet.pilot.internal:8443 ]]'
  step "Local model"
  systemctl restart enclave-hwdetect.service; sleep 10
  for i in $(seq 1 120); do curl -fsS http://127.0.0.1:8081/health >/dev/null 2>&1 && break; sleep 5; done
  # The engine may still be loading the model just after its health check answers.
  for i in 1 2 3 4 5 6; do code=$(ask local/default internal "Say hello in five words."); [[ $code == 200 ]] && break; sleep 10; done; echo "HTTP $code $(jq -r '.choices[0].message.content' /tmp/b 2>/dev/null)"
  check "local model answers" '[[ $code == 200 ]]'
  step "Model sizing"
  cat /run/enclave/hardware.env; cat /run/enclave/llama.env
  check "hwdetect sized a model" 'grep -q "^ENCLAVE_MODEL_REASON=" /run/enclave/hardware.env && grep -q "^LLAMA_ARG_MODEL=/models/" /run/enclave/llama.env'
  enclave-models status
  step "Policy pack"
  enclave-policy check; rc=$?
  check "policy pack checks pass" '[[ $rc == 0 ]]'
  check "policy result written for the fleet" 'jq -e ".pack == \"baseline\"" /run/enclave/policy-check.json >/dev/null'
  step "First-boot setup wizard"
  code=$(curl -s -o /tmp/setup.html -w '%{http_code}' -L http://127.0.0.1:8090/step/welcome)
  check "setup wizard is up on first boot" '[[ $code == 200 ]] && grep -q "set up this machine" /tmp/setup.html'
  grep -A3 "Set up this machine" /run/issue.d/40-enclave-setup.issue 2>/dev/null | sed 's/PIN [0-9]*/PIN ******/'
  step "Encrypted backup and restore"
  enclave-backup init | grep -v -- '-.*-.*-' ; rm -rf /var/tmp/bk
  enclave-backup create -to /var/tmp/bk && enclave-backup list /var/tmp/bk
  f=$(ls /var/tmp/bk/*.ebk | head -1)
  check "backup verifies" 'enclave-backup verify "$f"'
  check "backup is encrypted" '! grep -q "fleet.pilot.internal" "$f"'
  check "restore dry run lists files" 'enclave-backup restore -dry-run "$f" | grep -q etc/enclave/gateway.json'
  step "Cloud policy: internal data may not leave the box"
  code=$(ask claude-haiku-5-5 internal "hi"); grep -i '^x-enclave' /tmp/h
  check "internal request to a cloud model is kept local" 'grep -qi "x-enclave-rerouted: true" /tmp/h && grep -qi "x-enclave-backend: local" /tmp/h'
  if [[ -x /tmp/enclave ]]; then
    step "Enclave Harness CLI -> OS gateway"
    demo_agent enclave-harness public
    NO_PROXY=127.0.0.1,gateway.enclave ENCLAVE_BIN=/tmp/enclave bash /tmp/enclave-os-e2e.sh; rc=$?
    check "Harness end to end script" '[[ $rc == 0 ]]'
    check "gateway audit shows the Harness" 'grep -q "\"actor\":\"agent:enclave-harness\"" /var/lib/enclave-gateway/audit.jsonl'
  else echo; echo "SKIP  Harness (no binary provided)"; fi
  demo_agent pilot-check public
  for p in anthropic openai; do
    [[ -s /tmp/key.$p ]] || { echo "SKIP  $p (no key provided)"; continue; }
    step "Cloud model: $p"
    enclave-set-key "$p" < /tmp/key.$p; shred -u /tmp/key.$p
    sleep 3
    m=$([[ $p == anthropic ]] && echo "${ANTHROPIC_MODEL:-claude-haiku-5-5}" || echo "${OPENAI_MODEL:-gpt-5-mini}")
    code=$(ask "$m" public "Reply with the word ready."); grep -i '^x-enclave' /tmp/h
    echo "HTTP $code $(jq -r '.choices[0].message.content // .error.message' /tmp/b 2>/dev/null)"
    check "$p answers through the gateway" '[[ $code == 200 ]] && grep -qi "x-enclave-backend: $p" /tmp/h'
  done
  step "Audit"
  enclave-gateway -verify-audit /var/lib/enclave-gateway/audit.jsonl
else
  step "After fleet update"
  cat /usr/share/enclave/release 2>/dev/null || echo "no release marker"
  check "booted the new image" '[[ $(cat /usr/share/enclave/release 2>/dev/null) == next ]]'
  bootc status 2>&1 | head -n 25
  check "old image kept for rollback" 'bootc status --json | jq -e ".status.rollback.image" >/dev/null'
fi
step "Units"
systemctl --failed --no-legend
check "no failed units" '[[ -z $(systemctl --failed --no-legend) ]]'
echo; [[ $fail == 0 ]] && echo "RESULT: PASS" || echo "RESULT: FAIL"
