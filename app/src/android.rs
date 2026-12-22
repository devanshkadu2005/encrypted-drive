//! What Android does differently: the keychain, and choosing files.

use std::{fs, io, path::PathBuf, sync::mpsc};

use android_native_keyring_store::{AndroidContext, Store};
use anyhow::{Context, Result};
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::FilePath;
use tauri_plugin_fs::{FsExt, OpenOptions};

use crate::drive::{file_name, unused};

/// Makes `keyring_core` use Android's keychain. Does nothing the second time.
pub fn open_keychain(app: &AppHandle) -> Result<()> {
    if keyring_core::get_default_store().is_some() {
        return Ok(());
    }
    // `Store::new` finds the app by itself, but only from Tauri 2.12 on.
    let (send, receive) = mpsc::channel();
    let window = app.get_webview_window("main").context("no window")?;
    window.with_webview(move |view| {
        view.jni_handle().exec(move |env, activity, _| {
            let _ = send.send(AndroidContext::new(env, activity));
        });
    })?;
    let context = receive.recv()??;
    let store = Store::new_with_context(context, Default::default())?;
    keyring_core::set_default_store(store);
    Ok(())
}

// Other apps hand out open files, not paths. So what is uploaded or saved goes through a
// folder that only this app can read.

/// Deletes the copies made so far, and returns the empty folder for new ones.
pub fn passing(app: &AppHandle) -> Result<PathBuf> {
    let dir = app.path().app_cache_dir()?.join("passing");
    match fs::remove_dir_all(&dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

// ponytail: a file needs its size in free space until it is uploaded. Give `Source` in
// drive-core an open file if big videos matter.
pub fn copy_in(app: &AppHandle, chosen: Vec<FilePath>) -> Result<Vec<PathBuf>> {
    let dir = passing(app)?;
    let copy = |from: FilePath| {
        let name = app.path().file_name(&from.to_string());
        let out = unused(&dir, &file_name(&name.unwrap_or("file".into())));
        let mut options = OpenOptions::new();
        let mut input = app.fs().open(from, options.read(true).clone())?;
        io::copy(&mut input, &mut fs::File::create_new(&out)?)
            .with_context(|| format!("can't copy {out:?}"))?;
        Ok(out)
    };
    chosen.into_iter().map(copy).collect()
}

pub fn copy_out(app: &AppHandle, from: &PathBuf, to: FilePath) -> Result<()> {
    let mut options = OpenOptions::new();
    let options = options.write(true).truncate(true).clone();
    let mut output = app.fs().open(to, options).context("can't write there")?;
    io::copy(&mut fs::File::open(from)?, &mut output).context("can't write there")?;
    output.sync_all().context("can't write there")
}
