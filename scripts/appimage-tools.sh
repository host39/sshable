#!/usr/bin/env bash
# Seed a fresh Tauri tool cache. Install nothing unless every checksum matches.
set -euo pipefail

cache=$1
manifest=$2
test ! -e "$cache"
mkdir -p "$(dirname "$cache")"
stage=$(mktemp -d "$(dirname "$cache")/sshable-tools.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

while read -r digest relative url; do
  if [[ -z "$digest" || "$digest" == \#* ]]; then
    continue
  fi
  [[ "$digest" =~ ^[0-9a-f]{64}$ && "$relative" =~ ^[a-zA-Z0-9_-][a-zA-Z0-9_./-]*$ && "$relative" != *..* && "$url" == https://github.com/* ]]
  destination="$stage/$relative"
  mkdir -p "$(dirname "$destination")"
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 2 --max-time 120 "$url" -o "$destination"
  printf '%s  %s\n' "$digest" "$destination" | sha256sum --check --status || {
    printf 'AppImage tool checksum mismatch: %s\n' "$relative" >&2
    exit 1
  }
  chmod 0700 "$destination"
done < "$manifest"

test -x "$stage/AppRun-x86_64"
test -x "$stage/runtime-x86_64"
test -x "$stage/linuxdeploy-07333c6-x86_64/linuxdeploy-07333c6-x86_64.AppImage"
test -x "$stage/linuxdeploy-plugin-appimage-x86_64/linuxdeploy-plugin-appimage.AppImage"
mv -T -- "$stage" "$cache"
