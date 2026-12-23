//! SSHable for Linux (`apps/dap/README.md`): the shared app from `packages/native` with the Linux
//! configuration.

fn main() {
    sshable_native::run(tauri::generate_context!());
}
