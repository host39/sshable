//! The commands the web app invokes (`apps/web/src/api.ts`). Each runs on a blocking thread:
//! unlocking takes about a second and a sign-in up to 45, and the window must stay responsive.

use std::path::PathBuf;

use tauri::ipc::Invoke;
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tauri_plugin_dialog::{DialogExt, FilePath};

use crate::app::authorization::CredentialChange;
use crate::app::{
    App, Failure, FoundKey, HostForm, KeyForm, KeyView, PickerView, Repeat, RotationView, ScanView,
    SettingsForm, StartupProblem, Status,
};

/// The label of the quick secret picker window (`tauri.conf.json`).
pub const PICKER: &str = "picker";
/// Sent to the picker each time it opens, so it reads the list again.
const PICKER_OPENED: &str = "picker-opened";

/// The handler `apps/dca` installs with `invoke_handler`.
pub fn handler() -> impl Fn(Invoke) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        status,
        create_store,
        unlock,
        lock,
        open_store,
        open_previous_store,
        export_store,
        unlock_with_key,
        add_security_key,
        authorize_store_change,
        remove_security_key,
        cancel_request,
        change_password,
        remove_password,
        set_password,
        rotate_store_key,
        rotate_security_key,
        new_recovery_key,
        remove_recovery_key,
        recover,
        answer_ask,
        choose_sign_in_key,
        refuse_ask,
        security_key_choices,
        find_keys,
        add_found_key,
        add_host,
        edit_host,
        remove_host,
        enable_host,
        disable_host,
        retry,
        test_host,
        scan_host,
        add_key,
        import_key,
        remove_key,
        settings,
        save_settings,
        picker,
        copy_secret,
        hide_picker,
    ]
}

/// The pick shortcut (#26): opens the picker, or the window to unlock while the store is locked.
pub fn pick<R: Runtime>(app: &AppHandle<R>) {
    if app.state::<App>().picker().locked {
        crate::show(app);
        return;
    }
    let Some(window) = app.get_webview_window(PICKER) else {
        return;
    };
    crate::reveal(app);
    let shown = window
        .center()
        .and_then(|()| window.show())
        .and_then(|()| window.set_focus())
        .and_then(|()| window.emit_to(PICKER, PICKER_OPENED, ()));
    if let Err(error) = shown {
        tracing::warn!(error = %error, "native.picker.show-failed");
    }
}

/// The repeat shortcut (#26): copies the last pick again, or opens the window to unlock.
pub fn repeat<R: Runtime>(app: &AppHandle<R>) {
    match app.state::<App>().repeat() {
        Repeat::Copied => {}
        Repeat::Locked => crate::show(app),
        Repeat::Nothing => tracing::info!("native.quick-secrets.repeat-skipped"),
    }
}

/// Hides the picker. On macOS the keyboard goes back to the app in front of it only when SSHable
/// hides as a whole, so it does unless its window is open.
pub fn dismiss<R: Runtime>(app: &AppHandle<R>) {
    let hidden = app
        .get_webview_window(PICKER)
        .map_or(Ok(()), |window| window.hide());
    #[cfg(target_os = "macos")]
    let hidden = hidden.and_then(|()| {
        let open = app
            .get_webview_window(crate::MAIN)
            .is_some_and(|window| window.is_visible().unwrap_or(true));
        if open { Ok(()) } else { app.hide() }
    });
    if let Err(error) = hidden {
        tracing::warn!(error = %error, "native.picker.hide-failed");
    }
}

/// Runs `job` with the app on a blocking thread.
async fn run<T: Send + 'static>(
    handle: AppHandle,
    job: impl FnOnce(&App) -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(app) = handle.try_state::<App>() {
            return job(&app);
        }
        let problem = handle.try_state::<StartupProblem>().map_or_else(
            || "SSHable could not start.".to_owned(),
            |problem| problem.0.to_string(),
        );
        Err(Failure::message(problem))
    })
    .await
    .map_err(|error| Failure::message(error.to_string()))?
}

#[tauri::command]
async fn status(handle: AppHandle) -> Result<Status, Failure> {
    if let Some(problem) = handle.try_state::<StartupProblem>() {
        return Ok(Status {
            startup_problem: Some(problem.0.to_string()),
            ..Status::missing(None, None)
        });
    }
    #[cfg(target_os = "linux")]
    let lock_triggers = handle
        .try_state::<std::sync::Arc<crate::triggers::LockMonitor>>()
        .map(|monitor| monitor.availability());
    #[cfg(not(target_os = "linux"))]
    let lock_triggers = None;
    run(handle, move |app| {
        Ok(Status {
            lock_triggers,
            ..app.status()
        })
    })
    .await
}

#[tauri::command]
async fn create_store(handle: AppHandle, password: String) -> Result<(), Failure> {
    let password = zeroize::Zeroizing::new(password);
    run(handle, move |app| app.create(&password)).await
}

#[tauri::command]
async fn unlock(handle: AppHandle, password: String, anyway: bool) -> Result<(), Failure> {
    let password = zeroize::Zeroizing::new(password);
    resume(handle, move |app| app.unlock(&password, anyway)).await
}

/// Unlocks with a security key; returns once it was touched.
#[tauri::command]
async fn unlock_with_key(
    handle: AppHandle,
    pin: Option<String>,
    anyway: bool,
    device: Option<String>,
) -> Result<(), Failure> {
    let pin = pin.map(zeroize::Zeroizing::new);
    resume(handle, move |app| {
        app.unlock_with_key(
            pin.as_ref().map(|pin| pin.as_str()),
            anyway,
            device.as_deref(),
        )
    })
    .await
}

/// Runs `unlock`, then turns the enabled hosts back on in the background.
async fn resume(
    handle: AppHandle,
    unlock: impl FnOnce(&App) -> Result<(), Failure> + Send + 'static,
) -> Result<(), Failure> {
    let resuming = handle.clone();
    let waiting = run(handle, move |app| {
        unlock(app)?;
        Ok(app.waiting())
    })
    .await?;
    for id in waiting {
        let handle = resuming.clone();
        tauri::async_runtime::spawn_blocking(move || handle.state::<App>().reconnect(&id));
    }
    Ok(())
}

#[tauri::command]
async fn authorize_store_change(
    handle: AppHandle,
    change: CredentialChange,
    pin: Option<String>,
    device: Option<String>,
) -> Result<(), Failure> {
    let pin = pin.map(zeroize::Zeroizing::new);
    run(handle, move |app| {
        app.authorize_store_change(
            change,
            pin.as_ref().map(|value| value.as_str()),
            device.as_deref(),
        )
    })
    .await
}

#[tauri::command]
async fn add_security_key(
    handle: AppHandle,
    name: String,
    password: Option<String>,
    pin: Option<String>,
    device: Option<String>,
) -> Result<(), Failure> {
    let password = password.map(zeroize::Zeroizing::new);
    let pin = pin.map(zeroize::Zeroizing::new);
    run(handle, move |app| {
        app.add_security_key(
            &name,
            password.as_ref().map(|password| password.as_str()),
            pin.as_ref().map(|pin| pin.as_str()),
            device.as_deref(),
        )
    })
    .await
}

#[tauri::command]
async fn remove_security_key(handle: AppHandle, id: String) -> Result<(), Failure> {
    run(handle, move |app| app.remove_security_key(&id)).await
}

/// Stops the security key request that waits for a touch.
#[tauri::command]
fn cancel_request(handle: AppHandle) {
    handle.state::<App>().cancel_request();
}

#[tauri::command]
async fn rotate_store_key(
    handle: AppHandle,
    password: Option<String>,
) -> Result<RotationView, Failure> {
    let password = password.map(zeroize::Zeroizing::new);
    run(handle, move |app| {
        app.rotate(password.as_ref().map(|password| password.as_str()))
    })
    .await
}

#[tauri::command]
async fn rotate_security_key(
    handle: AppHandle,
    pin: Option<String>,
    device: Option<String>,
) -> Result<RotationView, Failure> {
    let pin = pin.map(zeroize::Zeroizing::new);
    run(handle, move |app| {
        app.rotate_key(pin.as_ref().map(|pin| pin.as_str()), device.as_deref())
    })
    .await
}

/// The new recovery key, for the person to write down: the one secret the web view is given.
#[tauri::command]
async fn new_recovery_key(handle: AppHandle, password: Option<String>) -> Result<String, Failure> {
    let password = password.map(zeroize::Zeroizing::new);
    run(handle, move |app| {
        app.new_recovery_key(password.as_ref().map(|password| password.as_str()))
            .map(|key| key.as_str().to_owned())
    })
    .await
}

#[tauri::command]
async fn remove_recovery_key(handle: AppHandle) -> Result<(), Failure> {
    run(handle, |app| app.remove_recovery_key()).await
}

#[tauri::command]
async fn recover(handle: AppHandle, key: String, new: String, anyway: bool) -> Result<(), Failure> {
    let (key, new) = (zeroize::Zeroizing::new(key), zeroize::Zeroizing::new(new));
    resume(handle, move |app| app.recover(&key, &new, anyway)).await
}

/// The PIN for the host sign-in that waits for it (#35).
#[tauri::command]
fn answer_ask(handle: AppHandle, pin: String) {
    handle
        .state::<App>()
        .answer_ask(zeroize::Zeroizing::new(pin));
}

#[tauri::command]
fn choose_sign_in_key(handle: AppHandle, id: String) {
    handle.state::<App>().choose_sign_in_key(id);
}

#[tauri::command]
fn refuse_ask(handle: AppHandle) {
    handle.state::<App>().refuse_ask();
}

#[tauri::command]
async fn security_key_choices(handle: AppHandle) -> Result<Vec<crate::fido::KeyChoice>, Failure> {
    run(handle, App::security_key_choices).await
}

/// The SSH keys on the connected security key.
#[tauri::command]
async fn find_keys(
    handle: AppHandle,
    pin: Option<String>,
    device: Option<String>,
) -> Result<Vec<FoundKey>, Failure> {
    let pin = pin.map(zeroize::Zeroizing::new);
    run(handle, move |app| {
        app.find_keys(pin.as_ref().map(|pin| pin.as_str()), device.as_deref())
    })
    .await
}

#[tauri::command]
async fn add_found_key(
    handle: AppHandle,
    name: String,
    fingerprint: String,
) -> Result<KeyView, Failure> {
    run(handle, move |app| app.add_found_key(name, &fingerprint)).await
}

#[tauri::command]
async fn lock(handle: AppHandle) -> Result<(), Failure> {
    run(handle, |app| {
        app.lock();
        Ok(())
    })
    .await
}

#[tauri::command]
async fn open_previous_store(handle: AppHandle) -> Result<(), Failure> {
    run(handle, App::open_previous_store).await
}

/// Open Store: picks a store file and opens it. `false` when the person cancelled.
#[tauri::command]
async fn open_store(handle: AppHandle) -> Result<bool, Failure> {
    let picking = handle.clone();
    run(handle, move |app| {
        let picked = picking
            .dialog()
            .file()
            .set_title("Open Store")
            .add_filter("SSHable Store", &["sshable"])
            .blocking_pick_file();
        match picked.map(path).transpose()? {
            Some(path) => app.open(&path).map(|()| true),
            None => Ok(false),
        }
    })
    .await
}

/// Export Store: picks where the copy goes and writes it. `false` when the person cancelled.
#[tauri::command]
async fn export_store(handle: AppHandle) -> Result<bool, Failure> {
    let picking = handle.clone();
    run(handle, move |app| {
        let picked = picking
            .dialog()
            .file()
            .set_title("Export Store")
            .set_file_name("store.sshable")
            .add_filter("SSHable Store", &["sshable"])
            .blocking_save_file();
        match picked.map(path).transpose()? {
            Some(path) => app.export(&path).map(|()| true),
            None => Ok(false),
        }
    })
    .await
}

/// Import Key: picks a private key file and stores it, read in Rust so the key never passes
/// through the web view. `None` when the person cancelled.
#[tauri::command]
async fn import_key(
    handle: AppHandle,
    name: String,
    passphrase: Option<String>,
) -> Result<Option<KeyView>, Failure> {
    let passphrase = passphrase.map(zeroize::Zeroizing::new);
    let picking = handle.clone();
    run(handle, move |app| {
        let picked = picking
            .dialog()
            .file()
            .set_title("Import Key")
            .blocking_pick_file();
        match picked.map(path).transpose()? {
            Some(path) => app.import_key(name, &path, passphrase).map(Some),
            None => Ok(None),
        }
    })
    .await
}

fn path(picked: FilePath) -> Result<PathBuf, Failure> {
    picked
        .into_path()
        .map_err(|_| Failure::message("Pick a file on this computer."))
}

#[tauri::command]
async fn change_password(handle: AppHandle, current: String, new: String) -> Result<(), Failure> {
    let current = zeroize::Zeroizing::new(current);
    let new = zeroize::Zeroizing::new(new);
    run(handle, move |app| app.change_password(&current, &new)).await
}

#[tauri::command]
async fn remove_password(handle: AppHandle, current: String) -> Result<(), Failure> {
    let current = zeroize::Zeroizing::new(current);
    run(handle, move |app| app.remove_password(&current)).await
}

#[tauri::command]
async fn set_password(handle: AppHandle, new: String) -> Result<(), Failure> {
    let new = zeroize::Zeroizing::new(new);
    run(handle, move |app| app.set_password(&new)).await
}

#[tauri::command]
async fn add_host(handle: AppHandle, form: HostForm) -> Result<String, Failure> {
    run(handle, move |app| app.add_host(form)).await
}

#[tauri::command]
async fn edit_host(
    handle: AppHandle,
    id: String,
    form: HostForm,
    store_password: Option<String>,
) -> Result<(), Failure> {
    let store_password = store_password.map(zeroize::Zeroizing::new);
    run(handle, move |app| {
        app.edit_host_with_password(
            &id,
            form,
            store_password.as_ref().map(|value| value.as_str()),
        )
    })
    .await
}

#[tauri::command]
async fn remove_host(handle: AppHandle, id: String) -> Result<(), Failure> {
    run(handle, move |app| app.remove_host(&id)).await
}

#[tauri::command]
async fn enable_host(handle: AppHandle, id: String) -> Result<(), Failure> {
    run(handle, move |app| app.enable(&id)).await
}

#[tauri::command]
async fn disable_host(handle: AppHandle, id: String) -> Result<(), Failure> {
    run(handle, move |app| app.disable(&id)).await
}

#[tauri::command]
async fn retry(handle: AppHandle, id: String) -> Result<(), Failure> {
    run(handle, move |app| {
        app.retry(&id);
        Ok(())
    })
    .await
}

#[tauri::command]
async fn test_host(
    handle: AppHandle,
    id: Option<String>,
    form: HostForm,
    store_password: Option<String>,
) -> Result<(), Failure> {
    let store_password = store_password.map(zeroize::Zeroizing::new);
    run(handle, move |app| {
        app.test_with_password(
            id.as_deref(),
            form,
            store_password.as_ref().map(|value| value.as_str()),
        )
    })
    .await
}

#[tauri::command]
async fn scan_host(
    handle: AppHandle,
    address: String,
    port: u16,
) -> Result<Vec<ScanView>, Failure> {
    run(handle, move |app| app.scan(&address, port)).await
}

#[tauri::command]
async fn add_key(
    handle: AppHandle,
    form: KeyForm,
    store_password: Option<String>,
) -> Result<KeyView, Failure> {
    let store_password = store_password.map(zeroize::Zeroizing::new);
    run(handle, move |app| {
        app.add_key(form, store_password.as_ref().map(|value| value.as_str()))
    })
    .await
}

#[tauri::command]
async fn remove_key(handle: AppHandle, id: String) -> Result<(), Failure> {
    run(handle, move |app| app.remove_key(&id)).await
}

#[tauri::command]
async fn settings(handle: AppHandle) -> Result<SettingsForm, Failure> {
    run(handle, |app| Ok(app.settings_form())).await
}

#[tauri::command]
async fn save_settings(handle: AppHandle, form: SettingsForm) -> Result<(), Failure> {
    run(handle, move |app| app.save_settings(form)).await
}

#[tauri::command]
async fn picker(handle: AppHandle) -> Result<PickerView, Failure> {
    run(handle, |app| Ok(app.picker())).await
}

/// Copies a quick secret and closes the picker. The value never reaches the web view.
#[tauri::command]
async fn copy_secret(handle: AppHandle, host_id: String, secret_id: String) -> Result<(), Failure> {
    let hiding = handle.clone();
    run(handle, move |app| app.copy(&host_id, &secret_id)).await?;
    dismiss(&hiding);
    Ok(())
}

#[tauri::command]
fn hide_picker(handle: AppHandle) {
    dismiss(&handle);
}
