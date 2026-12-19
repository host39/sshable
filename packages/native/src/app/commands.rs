//! The commands the web app invokes (`apps/web/src/api.ts`). Each runs on a blocking thread:
//! unlocking takes about a second and a sign-in up to 45, and the window must stay responsive.

use std::path::PathBuf;

use tauri::ipc::Invoke;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::{DialogExt, FilePath};

use crate::app::{App, Failure, HostForm, KeyForm, KeyView, ScanView, SettingsForm, Status};

/// The handler `apps/dap` installs with `invoke_handler`.
pub fn handler() -> impl Fn(Invoke) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        status,
        create_store,
        unlock,
        lock,
        open_store,
        export_store,
        change_password,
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
    ]
}

/// Runs `job` with the app on a blocking thread.
async fn run<T: Send + 'static>(
    handle: AppHandle,
    job: impl FnOnce(&App) -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    tauri::async_runtime::spawn_blocking(move || job(&handle.state::<App>()))
        .await
        .map_err(|error| Failure::message(error.to_string()))?
}

#[tauri::command]
async fn status(handle: AppHandle) -> Result<Status, Failure> {
    run(handle, |app| Ok(app.status())).await
}

#[tauri::command]
async fn create_store(handle: AppHandle, password: String) -> Result<(), Failure> {
    let password = zeroize::Zeroizing::new(password);
    run(handle, move |app| app.create(&password)).await
}

/// Unlocks, then turns the enabled hosts back on in the background.
#[tauri::command]
async fn unlock(handle: AppHandle, password: String, anyway: bool) -> Result<(), Failure> {
    let password = zeroize::Zeroizing::new(password);
    let resuming = handle.clone();
    let waiting = run(handle, move |app| {
        app.unlock(&password, anyway)?;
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
async fn lock(handle: AppHandle) -> Result<(), Failure> {
    run(handle, |app| {
        app.lock();
        Ok(())
    })
    .await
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
async fn add_host(handle: AppHandle, form: HostForm) -> Result<String, Failure> {
    run(handle, move |app| app.add_host(form)).await
}

#[tauri::command]
async fn edit_host(handle: AppHandle, id: String, form: HostForm) -> Result<(), Failure> {
    run(handle, move |app| app.edit_host(&id, form)).await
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
async fn retry(handle: AppHandle) -> Result<(), Failure> {
    run(handle, |app| {
        app.retry();
        Ok(())
    })
    .await
}

#[tauri::command]
async fn test_host(handle: AppHandle, id: Option<String>, form: HostForm) -> Result<(), Failure> {
    run(handle, move |app| app.test(id.as_deref(), form)).await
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
async fn add_key(handle: AppHandle, form: KeyForm) -> Result<KeyView, Failure> {
    run(handle, move |app| app.add_key(form)).await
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
