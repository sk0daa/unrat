//! Quarantine, replacement and rollback.

use std::path::PathBuf;

use serde::Serialize;

use super::{blocking, App, AppState};
use crate::models::Result;
use crate::quarantine::{Item, Operation};

#[derive(Serialize)]
pub struct Recovery {
    items: Vec<Item>,
    operations: Vec<Operation>,
}

fn state_of(app: &App) -> Result<Recovery> {
    Ok(Recovery {
        items: app.vault().items()?,
        operations: app.vault().operations()?,
    })
}

#[tauri::command]
pub async fn recovery_state(state: AppState<'_>) -> Result<Recovery> {
    blocking(&state, state_of).await
}

/// `sha256` is the hash the user reviewed; a file that changed since then is refused.
#[tauri::command]
pub async fn quarantine_file(
    state: AppState<'_>,
    path: PathBuf,
    sha256: String,
    reason: String,
) -> Result<Recovery> {
    blocking(&state, move |app| {
        app.vault().hold(&path, Some(&sha256), &reason)?;
        state_of(app)
    })
    .await
}

#[tauri::command]
pub async fn restore_file(state: AppState<'_>, id: String) -> Result<Recovery> {
    blocking(&state, move |app| {
        app.vault().restore(&id)?;
        state_of(app)
    })
    .await
}

#[tauri::command]
pub async fn replace_file(
    state: AppState<'_>,
    target: PathBuf,
    target_sha256: String,
    trusted: PathBuf,
    trusted_sha256: String,
    basis: String,
    published: Option<String>,
) -> Result<Recovery> {
    blocking(&state, move |app| {
        app.vault().replace(
            &target,
            &target_sha256,
            &trusted,
            &trusted_sha256,
            &basis,
            published.as_deref(),
        )?;
        state_of(app)
    })
    .await
}

#[tauri::command]
pub async fn rollback_replacement(state: AppState<'_>, operation: String) -> Result<Recovery> {
    blocking(&state, move |app| {
        app.vault().rollback(&operation)?;
        state_of(app)
    })
    .await
}
