#!/bin/bash
# greenboot: if the gateway isn't healthy after an update, roll back.
for i in $(seq 1 30); do
  curl -fsS http://127.0.0.1:8088/healthz >/dev/null && exit 0
  sleep 2
done
echo "enclave-gateway not healthy" >&2
exit 1
