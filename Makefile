.PHONY: help install update dev dev-web test lint format type-check boundaries audit check ci build clean dev-desktop web-dist

.DEFAULT_GOAL := help

help:
	@echo "Targets:"
	@echo "  install      Install pnpm and Cargo dependencies"
	@echo "  update       Update dependencies within semver ranges"
	@echo "  dev          Run the desktop app around the web dev server (:4000), with hot reload"
	@echo "  dev-web      Run the web dev server only"
	@echo "  test         Rust and TypeScript tests"
	@echo "  lint         rustfmt, Clippy, Rust import paths, Biome, markdownlint"
	@echo "  format       Auto-fix formatting and lint"
	@echo "  type-check   cargo check + tsc across the workspace"
	@echo "  boundaries   Enforce crate dependency rules"
	@echo "  audit        Dependency advisories, licenses and sources (needs cargo-deny and the network)"
	@echo "  check        format + lint + type-check + test + boundaries"
	@echo "  ci           check without writes"
	@echo "  build        The Linux .deb and AppImage into target/release/bundle/"
	@echo "  clean        Remove build output and dependencies"
	@echo "The Rust targets need WebKitGTK (apps/dap/README.md)."

install:
	pnpm install
	cargo fetch

update:
	pnpm update
	cargo update

dev:
	$(MAKE) --no-print-directory -j 2 dev-web dev-desktop

dev-web:
	pnpm --filter @sshable/web dev

dev-desktop:
	pnpm --filter @sshable/dap tauri dev

# Tauri embeds `apps/web/dist` at compile time, so the Rust targets need the folder to exist.
web-dist:
	mkdir -p apps/web/dist

test: web-dist
	cargo test --workspace
	pnpm test

lint: web-dist
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	bash scripts/lint-rust-imports.sh
	pnpm check:all
	pnpm check:markdown

format:
	cargo fmt --all
	pnpm check:fix:all
	pnpm check:markdown:fix

type-check: web-dist
	cargo check --workspace --all-targets --all-features
	pnpm type-check

boundaries:
	pnpm boundaries

audit:
	@command -v cargo-deny >/dev/null || (echo "Install cargo-deny first: cargo install --locked cargo-deny" && false)
	cargo deny --all-features check
	pnpm audit --prod

check: format lint type-check test boundaries

ci: lint type-check test boundaries

build:
	pnpm --filter @sshable/web build
	pnpm --filter @sshable/dap tauri build

clean:
	rm -rf target apps/web/dist apps/dap/gen node_modules apps/*/node_modules
