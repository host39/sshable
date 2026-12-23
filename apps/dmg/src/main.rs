//! SSHable for macOS (`apps/dmg/README.md`): the shared app from `packages/native` with the macOS
//! configuration.

fn main() {
    sshable_native::run(tauri::generate_context!());
}
