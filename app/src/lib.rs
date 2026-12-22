//! The window. The page in `ui` calls the commands below and can do nothing else.

#[cfg(target_os = "android")]
mod android;
#[cfg_attr(target_os = "android", allow(dead_code))]
mod drive;

use std::{
    fs,
    path::PathBuf,
    sync::{Mutex, MutexGuard, PoisonError},
};

use anyhow::{Context, Result};
use drive::{BinRow, Drive, FileRow, Found, Picked, SpaceList, Uploaded};
use drive_core::account::{self, Account};
#[cfg(not(target_os = "android"))]
use keyring::{Entry, Error::NoEntry};
#[cfg(target_os = "android")]
use keyring_core::{Entry, Error::NoEntry};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, DragDropEvent, Emitter, Manager, State, Window, WindowEvent, Wry};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder, FilePath};

struct App {
    // ponytail: one lock, so nothing else works during an upload; the page shows it is busy.
    drive: Mutex<Option<Drive>>,
    /// The name of the login in the system keychain.
    profile: String,
    /// The folder for the words of all files, encrypted.
    words: PathBuf,
    /// Files and folders dropped on the window last.
    dropped: Mutex<Vec<PathBuf>>,
    #[cfg(target_os = "android")]
    handle: AppHandle,
}

type Reply<T> = Result<T, String>;

#[derive(Serialize)]
struct Me {
    user: String,
    server: String,
    code: String,
}

impl App {
    fn lock(&self) -> MutexGuard<'_, Option<Drive>> {
        // After a panic the drive may be half changed, so start from the saved login again.
        self.drive.lock().unwrap_or_else(|poisoned| {
            let mut drive = poisoned.into_inner();
            *drive = None;
            self.drive.clear_poison();
            drive
        })
    }

    /// Run `f` on the logged-in drive.
    fn with<T>(&self, f: impl FnOnce(&mut Drive) -> Result<T>) -> Reply<T> {
        let mut drive = self.lock();
        let result = drive.as_mut().context("not logged in").and_then(f);
        result.map_err(|e| format!("{e:#}"))
    }

    /// Where the system keychain keeps the login.
    fn entry(&self) -> Result<Entry> {
        #[cfg(target_os = "android")]
        android::open_keychain(&self.handle)?;
        Ok(Entry::new("encrypted-drive", &self.profile)?)
    }

    fn log_in(&self, account: Result<Account>) -> Reply<Me> {
        let start = || {
            let account = account?;
            let secret = postcard::to_stdvec(&account)?;
            self.entry()?
                .set_secret(&secret)
                .context("can't use the system keychain")?;
            let me = me(&account)?;
            *self.lock() = Some(Drive::new(account, self.words.clone()));
            Ok(me)
        };
        start().map_err(|e: anyhow::Error| format!("{e:#}"))
    }
}

fn me(account: &Account) -> Result<Me> {
    Ok(Me {
        user: account.user.clone(),
        server: account.server.clone(),
        code: account.me()?.code(),
    })
}

/// The login saved on this computer, if there is one.
#[tauri::command(async)]
fn resume(app: State<App>) -> Reply<Option<Me>> {
    let start = || {
        let secret = match app.entry()?.get_secret() {
            Err(NoEntry) => return Ok(None),
            secret => secret.context("can't use the system keychain")?,
        };
        let account = postcard::from_bytes(&secret).context("the saved login is damaged")?;
        let me = me(&account)?;
        *app.lock() = Some(Drive::new(account, app.words.clone()));
        Ok(Some(me))
    };
    start().map_err(|e: anyhow::Error| format!("{e:#}"))
}

#[tauri::command(async)]
fn register(app: State<App>, server: &str, user: &str, password: &str) -> Reply<Me> {
    app.log_in(account::register(server, user, password))
}

#[tauri::command(async)]
fn login(app: State<App>, server: &str, user: &str, password: &str) -> Reply<Me> {
    app.log_in(account::login(server, user, password))
}

#[tauri::command(async)]
fn change_password(app: State<App>, old: &str, new: &str) -> Reply<Me> {
    let account = app.with(|d| Ok(d.account.change_password(old, new)));
    app.log_in(account?)
}

#[tauri::command(async)]
fn recover(app: State<App>, server: &str, user: &str, code: &str, password: &str) -> Reply<Me> {
    app.log_in(account::recover(server, user, code, password))
}

#[tauri::command(async)]
fn new_recovery_code(app: State<App>, password: &str) -> Reply<String> {
    app.with(|d| d.account.new_recovery_code(password))
}

/// Forgets the login here even if the server can't be reached.
#[tauri::command(async)]
fn logout(app: State<App>) -> Reply<()> {
    let drive = app.lock().take();
    match app
        .entry()
        .map_err(|e| format!("{e:#}"))?
        .delete_credential()
    {
        Ok(()) | Err(NoEntry) => {}
        Err(e) => return Err(format!("can't delete the saved login: {e}")),
    }
    // Nobody can read them without the login, so failing to delete them does no harm.
    let _ = fs::remove_dir_all(&app.words);
    let ended = drive.map_or(Ok(()), |d| d.account.logout());
    ended.map_err(|e| format!("logged out here, but the server still has the session: {e:#}"))
}

#[tauri::command(async)]
fn spaces(app: State<App>) -> Reply<SpaceList> {
    app.with(|d| d.spaces())
}

#[tauri::command(async)]
fn create_space(app: State<App>, name: &str) -> Reply<()> {
    app.with(|d| {
        let created = d.account.create_space(name)?;
        anyhow::ensure!(created, "you already have a space named {name}");
        Ok(())
    })
}

#[tauri::command(async)]
fn open_space(app: State<App>, label: &str) -> Reply<Vec<FileRow>> {
    app.with(|d| d.open(label))
}

/// Gets the words of all files, so that searching needs no server. The page calls this after
/// opening a space and after uploads.
#[tauri::command(async)]
fn prepare_search(app: State<App>) -> Reply<()> {
    app.with(|d| d.prepare_search())
}

#[tauri::command(async)]
fn search(app: State<App>, text: &str) -> Reply<Found> {
    app.with(|d| d.search(text))
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum From {
    Files,
    Folders,
    Dropped,
}

fn dialog(window: &Window) -> FileDialogBuilder<Wry> {
    let dialog = window.dialog().file();
    #[cfg(not(target_os = "android"))]
    let dialog = dialog.set_parent(window);
    dialog
}

/// Shows the file or folder dialog here, or takes what the system says was dropped, so the
/// page can never name a file to upload.
#[tauri::command(async)]
fn pick(app: State<App>, window: Window, from: From, into: &str) -> Reply<Option<Picked>> {
    let chosen = match from {
        #[cfg(not(target_os = "android"))]
        From::Folders => dialog(&window).blocking_pick_folders(),
        #[cfg(target_os = "android")]
        From::Folders => return Err("Android can't pick folders".into()),
        From::Files => dialog(&window).blocking_pick_files(),
        From::Dropped => {
            let mut dropped = app.dropped.lock().unwrap_or_else(PoisonError::into_inner);
            let paths = std::mem::take(&mut *dropped);
            Some(paths.into_iter().map(FilePath::Path).collect())
        }
    };
    let Some(chosen) = chosen else {
        return Ok(None);
    };
    #[cfg(not(target_os = "android"))]
    let paths: Result<Vec<PathBuf>, _> = chosen.into_iter().map(|p| p.into_path()).collect();
    #[cfg(target_os = "android")]
    let paths = android::copy_in(window.app_handle(), chosen);
    let paths = paths.map_err(|e| e.to_string())?;
    app.with(|d| d.pick(&paths, into)).map(Some)
}

#[tauri::command(async)]
fn upload(app: State<App>, handle: AppHandle) -> Reply<Uploaded> {
    let uploaded = app.with(|d| {
        d.upload(|done, total| {
            // Emails go by too fast to show each.
            if total.is_some() || done % 50 == 0 {
                let _ = handle.emit("progress", ("Uploading", done, total));
            }
        })
    });
    #[cfg(target_os = "android")]
    let _ = android::passing(&handle);
    uploaded
}

#[tauri::command(async)]
fn remove(app: State<App>, names: Vec<String>) -> Reply<Vec<FileRow>> {
    app.with(|d| d.remove(names))
}

#[tauri::command(async)]
fn bin(app: State<App>) -> Reply<Vec<BinRow>> {
    app.with(|d| d.bin())
}

#[tauri::command(async)]
fn restore(app: State<App>, id: &str) -> Reply<Vec<FileRow>> {
    app.with(|d| d.restore(id))
}

#[tauri::command(async)]
fn purge(app: State<App>, id: Option<&str>) -> Reply<()> {
    app.with(|d| d.purge(id))
}

/// Returns false if the dialog was cancelled.
#[tauri::command(async)]
fn download(app: State<App>, window: Window, name: &str) -> Reply<bool> {
    let dialog = dialog(&window).set_file_name(drive::file_name(name));
    let Some(out) = dialog.blocking_save_file() else {
        return Ok(false);
    };
    #[cfg(target_os = "android")]
    app.with(|d| {
        let copy = android::passing(window.app_handle())?.join("download");
        d.download(name, &copy)?;
        let copied = android::copy_out(window.app_handle(), &copy, out);
        let _ = fs::remove_file(copy);
        copied
    })?;
    #[cfg(not(target_os = "android"))]
    app.with(|d| d.download(name, &out.into_path()?))?;
    Ok(true)
}

#[cfg(target_os = "android")]
#[tauri::command(async)]
fn download_folder() -> Reply<Option<PathBuf>> {
    Err("Android can't pick folders".into())
}

/// Returns where the folder is, or None if the dialog was cancelled.
#[cfg(not(target_os = "android"))]
#[tauri::command(async)]
fn download_folder(
    app: State<App>,
    window: Window,
    handle: AppHandle,
    folder: &str,
) -> Reply<Option<PathBuf>> {
    let Some(parent) = dialog(&window).blocking_pick_folder() else {
        return Ok(None);
    };
    let parent = parent.into_path().map_err(|e| e.to_string())?;
    let progress = |done, total| {
        let _ = handle.emit("progress", ("Downloading", done, total));
    };
    app.with(|d| d.download_folder(folder, &parent, progress))
        .map(Some)
}

#[tauri::command(async)]
fn look_up(app: State<App>, user: &str) -> Reply<String> {
    app.with(|d| d.look_up(user))
}

#[tauri::command(async)]
fn share(app: State<App>) -> Reply<()> {
    app.with(Drive::share)
}

#[tauri::command(async)]
fn revoke(app: State<App>, user: &str) -> Reply<Vec<FileRow>> {
    app.with(|d| d.revoke(user))
}

/// Whether this is a phone, where folders can't be picked.
#[tauri::command]
fn phone() -> bool {
    cfg!(target_os = "android")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // `drive-app bob` keeps its own login, to try sharing on one computer.
    let profile = std::env::args().nth(1).unwrap_or("login".into());
    let builder = tauri::Builder::default().plugin(tauri_plugin_dialog::init());
    #[cfg(target_os = "android")]
    let builder = builder.plugin(tauri_plugin_fs::init());
    builder
        .setup(move |handle| {
            #[cfg(target_os = "android")]
            android::passing(handle.app_handle())?;
            // In hex, because a profile could be named like a path.
            let folder = format!("words-{}", drive::hex(profile.as_bytes()));
            handle.manage(App {
                drive: Mutex::new(None),
                profile: profile.clone(),
                words: handle.path().app_local_data_dir()?.join(folder),
                dropped: Mutex::default(),
                #[cfg(target_os = "android")]
                handle: handle.app_handle().clone(),
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) = event {
                let app = window.state::<App>();
                *app.dropped.lock().unwrap_or_else(PoisonError::into_inner) = paths.clone();
                let _ = window.emit("dropped", ());
            }
        })
        .invoke_handler(tauri::generate_handler![
            phone,
            resume,
            register,
            login,
            change_password,
            recover,
            new_recovery_code,
            logout,
            spaces,
            create_space,
            open_space,
            prepare_search,
            search,
            pick,
            upload,
            remove,
            bin,
            restore,
            purge,
            download,
            download_folder,
            look_up,
            share,
            revoke,
        ])
        .run(tauri::generate_context!())
        .expect("the window can be opened");
}
