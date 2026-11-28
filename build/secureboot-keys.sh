#!/usr/bin/env bash
# Make a Secure Boot key set (PK, KEK, db) for one owner, as files bootc and
# systemd-boot understand.  build/secureboot-keys.sh <out-dir> [owner-name]
#
# Keep *.key off the build machines in production (HSM / GitHub secret).
# Put Microsoft's UEFI CA certs (*.crt) in build/secureboot/microsoft/ to add
# them to db: real PCs need them for GPU and NIC option ROMs.
set -euo pipefail
out=${1:?out-dir}; owner=${2:-Enclave OS}
mkdir -p "$out"; cd "$out"
guid=$(uuidgen)
echo "$guid" > GUID.txt
for k in PK KEK db; do
  openssl req -newkey rsa:2048 -nodes -keyout "$k.key" -new -x509 -sha256 -days 3650 \
    -subj "/CN=$owner $k/" -out "$k.crt" 2>/dev/null
  openssl x509 -outform DER -in "$k.crt" -out "$k.cer"
  cert-to-efi-sig-list -g "$guid" "$k.crt" "$k.esl"
done
ms=$(dirname "$0")/secureboot/microsoft
if compgen -G "$ms/*.crt" >/dev/null; then
  for c in "$ms"/*.crt; do cert-to-efi-sig-list -g 77fa9abd-0359-4d32-bd60-28f4e78f784b "$c" "ms-$(basename "$c").esl"; done
  cat db.esl ms-*.esl > db-all.esl && mv db-all.esl db.esl
fi
sign-efi-sig-list -g "$guid" -k PK.key -c PK.crt PK PK.esl PK.auth
sign-efi-sig-list -g "$guid" -k PK.key -c PK.crt KEK KEK.esl KEK.auth
sign-efi-sig-list -g "$guid" -k KEK.key -c KEK.crt db db.esl db.auth
ls -1 "$PWD"
