#!/usr/bin/env bash
# Scaffold a client overlay from clients/_template.
#   build/new-client.sh <name> [none|kde|gnome]
set -euo pipefail
cd "$(dirname "$0")/.."
name=${1:?client name}; desktop=${2:-none}
[[ $name =~ ^[a-z][a-z0-9-]{1,40}$ ]] || { echo "name: lowercase letters, digits, dashes" >&2; exit 1; }
[[ $desktop == none || -d desktops/$desktop ]] || { echo "unknown desktop $desktop" >&2; exit 1; }
[[ ! -e clients/$name ]] || { echo "clients/$name exists" >&2; exit 1; }
cp -r clients/_template "clients/$name"
python3 - "$name" "$desktop" <<'PY'
import json, sys
name, desktop = sys.argv[1:]
p = f"clients/{name}/client.json"
c = json.load(open(p))
c.update(client=name, display_name=name, desktop=desktop)
json.dump(c, open(p, "w"), indent=2); open(p, "a").write("\n")
PY
echo "created clients/$name (desktop: $desktop). Edit client.json and rootfs/etc/enclave/."
