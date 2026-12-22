//! Windows file dialogs, the startup error box and the single-instance check.

use std::path::PathBuf;

use tauri::{AppHandle, Manager};
use windows::core::{w, Owned, HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    GetLastError, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, HANDLE, HWND,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FileOpenDialog, FileSaveDialog, IFileDialog, FOS_FORCEFILESYSTEM, FOS_OVERWRITEPROMPT,
    FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, IsIconic, MessageBoxW, SetForegroundWindow, ShowWindow, MB_ICONERROR, MB_OK,
    SW_RESTORE,
};

use crate::models::{Error, Result};

pub enum Kind<'a> {
    Folder,
    /// Filters are pairs of label and pattern, such as `("PDF", "*.pdf")`.
    Open(&'a [(&'a str, &'a str)]),
    Save {
        name: &'a str,
        extension: &'a str,
    },
}

/// Shows a dialog above the main window and waits for it. Returns `None` when the user cancels.
pub fn pick(app: &AppHandle, title: &str, kind: Kind<'_>) -> Result<Option<PathBuf>> {
    let owner = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| h.0 as isize)
        .unwrap_or_default();
    // Shell dialogs need a thread with its own COM apartment.
    std::thread::scope(|scope| {
        scope
            .spawn(|| unsafe {
                CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
                let picked = show(HWND(owner as *mut _), title, kind);
                CoUninitialize();
                picked
            })
            .join()
    })
    .map_err(|_| Error::new("internal", "The file dialog failed"))?
    .map_err(|e: windows::core::Error| {
        Error::new("internal", format!("The file dialog failed: {e}"))
    })
}

unsafe fn show(owner: HWND, title: &str, kind: Kind<'_>) -> windows::core::Result<Option<PathBuf>> {
    let class = match kind {
        Kind::Save { .. } => &FileSaveDialog,
        _ => &FileOpenDialog,
    };
    let dialog: IFileDialog = CoCreateInstance(class, None, CLSCTX_INPROC_SERVER)?;
    dialog.SetTitle(&HSTRING::from(title))?;
    let mut options = dialog.GetOptions()? | FOS_FORCEFILESYSTEM;
    match kind {
        Kind::Folder => options |= FOS_PICKFOLDERS,
        Kind::Open(filters) => set_filters(&dialog, filters)?,
        Kind::Save { name, extension } => {
            options |= FOS_OVERWRITEPROMPT;
            set_filters(
                &dialog,
                &[(&extension.to_uppercase(), &format!("*.{extension}"))],
            )?;
            dialog.SetFileName(&HSTRING::from(name))?;
            dialog.SetDefaultExtension(&HSTRING::from(extension))?;
        }
    }
    dialog.SetOptions(options)?;
    if let Err(e) = dialog.Show(Some(owner)) {
        return if e.code() == ERROR_CANCELLED.to_hresult() {
            Ok(None)
        } else {
            Err(e)
        };
    }
    let path = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
    let text = path.to_string();
    CoTaskMemFree(Some(path.0 as *const _));
    Ok(text.ok().map(PathBuf::from))
}

unsafe fn set_filters(dialog: &IFileDialog, filters: &[(&str, &str)]) -> windows::core::Result<()> {
    let text: Vec<(HSTRING, HSTRING)> = filters
        .iter()
        .map(|(label, pattern)| (HSTRING::from(*label), HSTRING::from(*pattern)))
        .collect();
    let specs: Vec<COMDLG_FILTERSPEC> = text
        .iter()
        .map(|(label, pattern)| COMDLG_FILTERSPEC {
            pszName: PCWSTR(label.as_ptr()),
            pszSpec: PCWSTR(pattern.as_ptr()),
        })
        .collect();
    dialog.SetFileTypes(&specs)
}

/// Claims the right to run. When UNRAT is already open, shows that window and returns `None`.
pub fn first_instance() -> Option<Option<Owned<HANDLE>>> {
    unsafe {
        // A development build can run next to an installed copy.
        let name = if cfg!(debug_assertions) {
            w!("Local\\dev.unrat.desktop.debug")
        } else {
            w!("Local\\dev.unrat.desktop")
        };
        let mutex = CreateMutexW(None, false, name);
        let taken = GetLastError() == ERROR_ALREADY_EXISTS;
        // Without a mutex the check is impossible, which is no reason to refuse to start.
        let mutex = mutex.ok().map(|m| Owned::new(m));
        if !taken {
            return Some(mutex);
        }
        if let Ok(window) = FindWindowW(w!("Tauri Window"), w!("UNRAT")) {
            if IsIconic(window).as_bool() {
                let _ = ShowWindow(window, SW_RESTORE);
            }
            let _ = SetForegroundWindow(window);
        }
        None
    }
}

/// Reports a startup failure, when there is no window to show it in.
pub fn fatal(message: &str) {
    let text = HSTRING::from(message);
    // A thread that is shutting down closes its message boxes at once, so the box gets its own.
    let shown = std::thread::spawn(move || unsafe {
        MessageBoxW(None, &text, w!("UNRAT"), MB_OK | MB_ICONERROR);
    });
    let _ = shown.join();
}
