// Stage 4A: candidate catalog commands and read-only IDM migration hints.
use prism_core::plugin::{catalog,idm};
use serde_json::Value;
use std::path::PathBuf;
use tauri::{AppHandle,Manager,WebviewWindow};
use tauri_plugin_opener::OpenerExt;

type R<T>=Result<T,String>;
fn root(app:&AppHandle,window:&WebviewWindow)->R<PathBuf>{
    if window.label()!="main"{return Err("Plugin settings unavailable".into())}
    app.path().app_data_dir().map(|p|p.join("plugin-candidates")).map_err(|_|"Plugin directory unavailable".into())
}
#[tauri::command]
pub async fn plugin_catalog_status(app:AppHandle,window:WebviewWindow)->R<Value>{
    let p=root(&app,&window)?;
    tokio::task::spawn_blocking(move||catalog::snapshot(&p)).await.map_err(|_|"Plugin check failed".to_string())?
}
#[tauri::command]
pub async fn plugin_catalog_preferences(app:AppHandle,window:WebviewWindow,requested:Option<bool>,
    drive:Option<String>,enabled:Option<bool>,threads:Option<u8>)->R<Value>{
    let p=root(&app,&window)?;
    tokio::task::spawn_blocking(move||catalog::preferences(&p,requested,drive,enabled,threads))
        .await.map_err(|_|"Plugin settings failed".to_string())?
}
#[tauri::command]
pub async fn plugin_catalog_stage(app:AppHandle,window:WebviewWindow,expected:String)->R<Value>{
    let p=root(&app,&window)?;
    tokio::task::spawn_blocking(move||catalog::stage(&p,expected.trim())).await.map_err(|_|"Plugin stage failed".to_string())?
}
#[tauri::command]
pub async fn plugin_catalog_rollback(app:AppHandle,window:WebviewWindow)->R<Value>{
    let p=root(&app,&window)?;
    tokio::task::spawn_blocking(move||catalog::rollback(&p)).await.map_err(|_|"Plugin rollback failed".to_string())?
}
#[tauri::command]
pub async fn plugin_catalog_open_inbox(app:AppHandle,window:WebviewWindow)->R<()>{
    let p=catalog::inbox(&root(&app,&window)?)?;
    app.opener().open_path(p.to_string_lossy(),None::<&str>).map_err(|_|"Could not open plugin folder".into())
}
#[tauri::command]
pub async fn plugin_catalog_check_release(app:AppHandle,window:WebviewWindow)->R<Value>{
    let _=root(&app,&window)?;catalog::check_release().await
}

#[tauri::command]
pub async fn plugin_idm_scan(window:WebviewWindow)->R<Value>{
    if window.label()!="main"{return Err("Browser migration unavailable".into())}
    tokio::task::spawn_blocking(idm::scan).await.map_err(|_|"IDM scan failed".to_string())
}
#[tauri::command]
pub async fn plugin_idm_open(window:WebviewWindow,browser:String)->R<()>{
    if window.label()!="main"{return Err("Browser migration unavailable".into())}
    idm::open(&browser)
}
