// Dependency boundaries between workspace crates, checked by `pnpm boundaries`
// (scripts/boundaries.mjs). Cargo already limits a crate to what its Cargo.toml lists; these
// rules stop the wrong entries from being added there.
//
// `from` is a crate name; `to` lists crates it must not depend on directly (normal or build
// dependencies; dev-dependencies are only compiled for tests and are not checked).

/** @type {{ forbidden: { name: string, severity: "error" | "warn", comment: string, from: string, to: string[] }[] }} */
export default {
  forbidden: [
    {
      name: "native-no-apps",
      severity: "error",
      comment: "packages/native is shared code: it must not depend on an app (apps/dca, apps/dmg)",
      from: "sshable-native",
      to: ["sshable-dca", "sshable-dmg"],
    },
    {
      name: "local-only",
      severity: "error",
      comment:
        "SSHable has no server and talks only to the person's own hosts over SSH: no HTTP servers, HTTP clients or databases (docs/product/requirements.md)",
      from: "sshable-native",
      to: ["axum", "hyper", "reqwest", "sqlx", "ureq"],
    },
    {
      name: "app-local-only",
      severity: "error",
      comment:
        "SSHable has no server and talks only to the person's own hosts over SSH: no HTTP servers, HTTP clients or databases (docs/product/requirements.md)",
      from: "sshable-dca",
      to: ["axum", "hyper", "reqwest", "sqlx", "ureq"],
    },
    {
      name: "mac-app-local-only",
      severity: "error",
      comment:
        "SSHable has no server and talks only to the person's own hosts over SSH: no HTTP servers, HTTP clients or databases (docs/product/requirements.md)",
      from: "sshable-dmg",
      to: ["axum", "hyper", "reqwest", "sqlx", "ureq"],
    },
    {
      name: "macos-local-only",
      severity: "error",
      comment:
        "SSHable has no server and talks only to the person's own hosts over SSH: no HTTP servers, HTTP clients or databases (docs/product/requirements.md)",
      from: "sshable-macos",
      to: ["axum", "hyper", "reqwest", "sqlx", "ureq"],
    },
  ],
};
