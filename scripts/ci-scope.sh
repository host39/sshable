#!/usr/bin/env bash
# Only skip checks for positively identified paths. Include both sides of renames.
set -eu

classify() (
  case "$1" in
    push|pull_request) ;;
    *) return 1 ;;
  esac
  [[ "$2" =~ ^[0-9a-f]{40}$ ]] || return 1
  git merge-base --is-ancestor "$2" HEAD 2>/dev/null || return 1

  paths=$(mktemp) || return 1
  trap 'rm -f -- "$paths"' EXIT
  git diff --no-renames --name-only -z "$2" HEAD -- > "$paths" || return 1
  [[ -s "$paths" ]] || return 1
  rust=false web=false markdown=false
  while IFS= read -r -d '' path; do
    case "$path" in
      *.md) markdown=true ;;
      apps/web/*) web=true ;;
      apps/dca/package.json|apps/dmg/package.json) rust=true web=true ;;
      apps/dca/*|apps/dmg/*|packages/macos/*|packages/native/*|scripts/tests/*|Cargo.lock|Cargo.toml|rust-toolchain.toml|rustfmt.toml|.cargo/*)
        rust=true ;;
      *) return 1 ;;
    esac
  done < "$paths"
  printf 'rust=%s\nweb=%s\nmarkdown=%s\n' "$rust" "$web" "$markdown"
)

classify "${1-}" "${2-}" || printf 'rust=true\nweb=true\nmarkdown=true\n'
