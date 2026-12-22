---
paths:
  - "**/*.rs"
---

# Rust Imports

The Rust counterpart of `import-paths`: one absolute way to name every item.

- **Within a crate**: absolute `crate::` paths in `use` and `pub use` (`use crate::config::Settings;`).
- **Never `super::`** or bare relative module paths. The one exception is `use super::*;` as the first line of a colocated `#[cfg(test)] mod tests`. `scripts/lint-rust-imports.sh` (part of `make check`) enforces the `super::` part.
- **Cross-crate**: the crate name (`use sshable_native::MAIN;`), declared in the crate's `Cargo.toml` as `sshable-native = { workspace = true }`.
- **Barrels**: re-export each crate's public API from `lib.rs`, and each module's from its `mod.rs` (the Rust equivalent of `index.ts`). Import from the crate root when a re-export exists.
- **No glob imports** (`use some::module::*;`) outside test modules.
- **Grouping**: `std`, then external and workspace crates, then `crate::`, with one blank line between groups. rustfmt sorts within each group.

```rust
// BAD
use super::config::Settings;
use self::store::Store;
use sshable_native::window::MAIN; // a deep path when the root re-exports it

// GOOD
use crate::config::Settings;
use crate::store::Store;
use sshable_native::MAIN;
```

New crates: add the path to `[workspace.dependencies]` in the root `Cargo.toml`, depend on it with `{ workspace = true }`, and add its rules to `boundaries.config.mjs`.
