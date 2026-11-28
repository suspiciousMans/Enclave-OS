#!/usr/bin/env bash
# Scaffold a client overlay from clients/_template.
#   build/new-client.sh <name> [generic|nvidia|amd]
set -euo pipefail
cd "$(dirname "$0")/.."
name=${1:?client name}; edition=${2:-nvidia}
[[ $name =~ ^[a-z][a-z0-9-]{1,40}$ ]] || { echo "name: lowercase letters, digits, dashes" >&2; exit 1; }
[[ -d editions/$edition ]] || { echo "unknown edition $edition" >&2; exit 1; }
[[ ! -e clients/$name ]] || { echo "clients/$name exists" >&2; exit 1; }
cp -r clients/_template "clients/$name"
python3 - "$name" "$edition" <<'PY'
import json, sys
name, edition = sys.argv[1:]
p = f"clients/{name}/client.json"
c = json.load(open(p))
c.update(client=name, display_name=name, edition=edition)
json.dump(c, open(p, "w"), indent=2); open(p, "a").write("\n")
PY
sed -i "s#enclave-os-nvidia#enclave-os-$edition#" "clients/$name/Containerfile"
echo "created clients/$name ($edition). Edit client.json and rootfs/etc/enclave/."
