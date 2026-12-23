#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/ci-scope.sh"
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"
git init -q
git config user.name 'Scope test'
git config user.email 'scope@example.test'
git config commit.gpgsign false

commit() {
  git add -A
  git commit -qm fixture
}
expect() {
  local actual
  actual=$(bash "$script" "$1" "$2" | cut -d= -f2 | paste -sd ' ')
  if [[ "$actual" != "$3" ]]; then
    printf 'Expected rust, web and markdown flags %s, got %s\n' "$3" "$actual" >&2
    exit 1
  fi
}

mkdir -p apps/dap apps/dmg packages/macos apps/web/src packages/native scripts/tests
touch README.md
commit
base=$(git rev-parse HEAD)
full='true true true'
expect workflow_dispatch "$base" "$full"
expect push invalid "$full"
expect pull_request "$base" "$full"
touch apps/dap/main.rs
commit
expect pull_request "$base" 'true false false'
git mv apps/dap/main.rs apps/web/src/page.tsx
commit
expect push HEAD "$full"
expect push "$(git rev-parse HEAD^)" 'true true false'
git rm -q apps/web/src/page.tsx
commit
expect push "$(git rev-parse HEAD^)" 'false true false'
touch packages/native/lib.rs
commit
expect push "$(git rev-parse HEAD^)" 'true false false'
touch apps/dmg/main.rs packages/macos/lib.rs
commit
expect push "$(git rev-parse HEAD^)" 'true false false'
touch apps/dap/package.json
commit
expect push "$(git rev-parse HEAD^)" 'true true false'
touch scripts/tests/sshd.sh
commit
expect push "$(git rev-parse HEAD^)" 'true false false'
touch 'new notes.md'
commit
expect push "$(git rev-parse HEAD^)" 'false false true'
touch Cargo.lock
commit
expect push "$(git rev-parse HEAD^)" 'true false false'
touch unknown
commit
expect push "$(git rev-parse HEAD^)" "$full"
