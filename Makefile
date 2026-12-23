.PHONY: help install update update-latest dev dev-web desktop-window web-dist test audit check build deb dmg clean

.DEFAULT_GOAL := help

# The app folder of this system.
APP := $(if $(filter Darwin,$(shell uname -s)),dmg,dap)

help:
	@echo "Targets:"
	@echo "  install        Install pnpm and Cargo dependencies"
	@echo "  update         Update dependencies within semver ranges"
	@echo "  update-latest  Update pnpm dependencies to latest stable and Cargo within semver ranges"
	@echo "  dev            Run the desktop app against the web dev server (:4000), with hot reload"
	@echo "  dev-web        Run the web dev server only"
	@echo "  test           Rust and TypeScript unit tests"
	@echo "  audit          Dependency advisories, licenses, and sources (needs cargo-deny and the network)"
	@echo "  check          Format, lint, type-check, test, and check dependency boundaries"
	@echo "  build          The packages of this system: deb on Linux, dmg on macOS"
	@echo "  deb            The Linux .deb and AppImage into target/release/bundle/"
	@echo "  dmg            The macOS disk image into target/$(DMG_TARGET)/release/bundle/dmg/"
	@echo "  clean          Wipe build output and dependencies"
	@echo "On Linux the Rust targets need WebKitGTK (apps/dap/README.md)."

install:
	pnpm install
	cargo fetch

update:
	pnpm update
	cargo update

update-latest:
	pnpm update-latest
	cargo update

dev:
	$(MAKE) --no-print-directory -j 2 dev-web desktop-window

dev-web:
	pnpm --filter @sshable/web dev

desktop-window:
	pnpm --filter @sshable/$(APP) tauri dev

# Tauri embeds `apps/web/dist` at compile time, so the Rust targets need the folder to exist.
web-dist:
	mkdir -p apps/web/dist

test: web-dist
	cargo test --workspace
	pnpm test

check: web-dist
	cargo fmt --all
	pnpm check:fix:all
	pnpm check:markdown:fix
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	bash scripts/lint-rust-imports.sh
	pnpm type-check
	$(MAKE) --no-print-directory test
	pnpm boundaries

# The Security workflow runs the same checks; `deny.toml` holds the rules.
audit:
	@command -v cargo-deny >/dev/null || (echo "Install cargo-deny first: cargo install --locked cargo-deny" && false)
	cargo deny --all-features check
	pnpm audit --prod

build: $(if $(filter dmg,$(APP)),dmg,deb)

deb:
	pnpm --filter @sshable/web build
	pnpm --filter @sshable/dap tauri build

# Apple silicon only for now; `DMG_TARGET=universal-apple-darwin` adds Intel (apps/dmg/README.md).
DMG_TARGET ?= aarch64-apple-darwin
dmg:
	pnpm --filter @sshable/web build
	pnpm --filter @sshable/dmg tauri build --target $(DMG_TARGET)

clean:
	cargo clean
	rm -rf apps/*/gen/schemas
	find . -name node_modules -type d -prune -exec rm -rf {} +
	find . \( -name dist -o -name out -o -name .run \) -type d -prune -exec rm -rf {} +
