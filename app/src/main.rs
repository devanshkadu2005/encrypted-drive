//! The window. The page in `ui` calls the commands below and can do nothing else.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod drive;

use std::{
    fs,
    path::PathBuf,
    sync::{Mutex, MutexGuard},
};

use anyhow::{Context, Result};
use drive::{Drive, FileRow, Found, Picked, SpaceList};
use drive_core::account::{self, Account};
use keyring::Entry;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State, Window};
use tauri_plugin_dialog::DialogExt;

struct App {
    // ponytail: one lock, so nothing else works during an upload; the page shows it is busy.
    drive: Mutex<Option<Drive>>,
    /// Where the system keychain keeps the login.
    entry: Entry,
    /// The folder for the words of all files, encrypted.
    words: PathBuf,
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

    fn log_in(&self, account: Result<Account>) -> Reply<Me> {
        let start = || {
            let account = account?;
            let secret = postcard::to_stdvec(&account)?;
            self.entry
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
        let secret = match app.entry.get_secret() {
            Err(keyring::Error::NoEntry) => return Ok(None),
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
    match app.entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => {}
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

/// Shows the file or folder dialog here, so the page can never name a file to upload.
#[tauri::command(async)]
fn pick(app: State<App>, window: Window, folder: bool) -> Reply<Option<Picked>> {
    let dialog = window.dialog().file().set_parent(&window);
    let chosen = match folder {
        true => dialog.blocking_pick_folders(),
        false => dialog.blocking_pick_files(),
    };
    let Some(chosen) = chosen else {
        return Ok(None);
    };
    let paths: Result<Vec<PathBuf>, _> = chosen.into_iter().map(|p| p.into_path()).collect();
    let paths = paths.map_err(|e| e.to_string())?;
    app.with(|d| d.pick(&paths)).map(Some)
}

#[tauri::command(async)]
fn upload(app: State<App>, handle: AppHandle) -> Reply<Vec<FileRow>> {
    app.with(|d| {
        d.upload(|done, total| {
            let _ = handle.emit("progress", (done, total));
        })
    })
}

#[tauri::command(async)]
fn remove(app: State<App>, name: String) -> Reply<Vec<FileRow>> {
    app.with(|d| d.remove(name))
}

/// Returns false if the dialog was cancelled.
#[tauri::command(async)]
fn download(app: State<App>, window: Window, name: &str) -> Reply<bool> {
    let dialog = window.dialog().file().set_parent(&window);
    let dialog = dialog.set_file_name(drive::file_name(name));
    let Some(out) = dialog.blocking_save_file() else {
        return Ok(false);
    };
    let out = out.into_path().map_err(|e| e.to_string())?;
    app.with(|d| d.download(name, &out)).map(|()| true)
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

fn main() -> Result<()> {
    // `drive-app bob` keeps its own login, to try sharing on one computer.
    let profile = std::env::args().nth(1).unwrap_or("login".into());
    let entry = Entry::new("encrypted-drive", &profile)?;
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(move |handle| {
            // In hex, because a profile could be named like a path.
            let folder = format!("words-{}", drive::hex(profile.as_bytes()));
            handle.manage(App {
                drive: Mutex::new(None),
                entry,
                words: handle.path().app_local_data_dir()?.join(folder),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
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
            download,
            look_up,
            share,
            revoke,
        ])
        .run(tauri::generate_context!())?;
    Ok(())
}
