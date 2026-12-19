//! SSHable for Linux (`apps/dap/README.md`): the web app in a small Tauri 2 window, with the
//! shared setup from `packages/native`.

fn main() {
    sshable_native::logging();
    // Before anything is decrypted (ADR-002). A failure leaves dumps possible; say so and go on.
    if let Err(error) = sshable_native::harden() {
        tracing::warn!(error = %error, "native.process.harden-failed");
    }
    let result = tauri::Builder::default()
        // A second launch shows the running window instead of starting the app twice.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            sshable_native::show(app);
        }))
        .setup(|app| {
            sshable_native::show(app.handle());
            Ok(())
        })
        .run(tauri::generate_context!());
    if let Err(error) = result {
        tracing::error!(error = %error, "native.app.failed");
        std::process::exit(1);
    }
}
