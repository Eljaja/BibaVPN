//! Manual mesh selection is scoped to the connected profile and never holds config locks while probing.

#[cfg(not(target_os = "ios"))]
use tauri::Emitter;
use std::sync::atomic::{AtomicBool, Ordering};

use bibavpn::yb_mesh::MeshPeerSwapResult;
use tauri::AppHandle;

#[cfg(not(target_os = "ios"))]
use crate::{bump_epoch, config_io_guard, lock_inner, persist_cfg, profile_checks, snapshot_from_state, VpnPhase};
use crate::AppState;

static RUNNING: AtomicBool = AtomicBool::new(false);

pub(crate) fn ensure_idle() -> Result<(), String> {
    if RUNNING.load(Ordering::Acquire) {
        Err("Mesh peer selection is running".into())
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "ios"))]
struct RunGuard;

#[cfg(not(target_os = "ios"))]
impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct AbortOnDrop(tokio::task::AbortHandle);

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(target_os = "ios")]
pub(crate) async fn run(_state: AppState, _app: AppHandle) -> Result<MeshPeerSwapResult, String> {
    Err("Mesh peer selection is not supported on iOS".into())
}

#[cfg(not(target_os = "ios"))]
pub(crate) async fn run(state: AppState, app: AppHandle) -> Result<MeshPeerSwapResult, String> {
    let (profile_id, endpoint, connect_token, profile_source) = {
        let _io = config_io_guard();
        profile_checks::ensure_idle()?;
        let inner = lock_inner(&state.inner);
        if inner.phase != VpnPhase::Connected {
            return Err("Connect to a mesh VPN before selecting a peer".into());
        }
        let profile = inner.cfg.active_profile().ok_or("No active profile")?;
        if !profile.yb_mesh_enabled || profile.yb_mesh_endpoint.is_empty() {
            return Err("Mesh is not enabled for this profile".into());
        }
        let profile_source = serde_json::to_value(profile).map_err(|e| e.to_string())?;
        RUNNING.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "Mesh peer selection is already running")?;
        (
            profile.id.clone(),
            profile.yb_mesh_endpoint.clone(),
            inner.connect_token,
            profile_source,
        )
    };
    let _guard = RunGuard;

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let selected = {
        let task = state.rt.spawn(async move {
            bibavpn::yb_mesh::swap_active_mesh_peer(&endpoint).await.map_err(|e| format!("{e:#}"))
        });
        let _abort = AbortOnDrop(task.abort_handle());
        task.await.map_err(|e| format!("Peer selection task: {e}"))??
    };

    #[cfg(target_os = "android")]
    let selected = {
        let app = app.clone();
        tauri::async_runtime::spawn_blocking(move || crate::android_vpn::swap_mesh_peer(&app, &endpoint))
            .await.map_err(|e| format!("Peer selection task: {e}"))??
    };

    tauri::async_runtime::spawn_blocking(move || {
        {
            let _io = config_io_guard();
            let cfg = {
                let mut inner = lock_inner(&state.inner);
                if inner.connect_token != connect_token || inner.phase != VpnPhase::Connected {
                    return Err("VPN changed during peer selection".to_string());
                }
                let profile = inner.cfg.active_profile().ok_or("No active profile")?;
                if profile.id != profile_id || serde_json::to_value(profile).map_err(|e| e.to_string())? != profile_source {
                    return Err("Profile changed during peer selection".to_string());
                }
                inner.cfg.active_profile_mut().ok_or("No active profile")?.yb_mesh_peer = selected.peer_uri.clone();
                bump_epoch(&mut inner);
                inner.cfg.clone()
            };
            persist_cfg(&app, &cfg).map_err(|e| format!("Peer changed, but could not save it: {e}"))?;
        };
        let snapshot = snapshot_from_state(&app, &state);
        let _ = app.emit("vpn-state", snapshot);
        Ok(selected)
    }).await.map_err(|e| format!("Saving selected peer: {e}"))?
}
