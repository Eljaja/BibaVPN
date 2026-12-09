//! BibaVPN Tauri backend — desktop (Windows/macOS/Linux) and mobile (Android, iOS) library target.

mod bypass_domains;
mod config;
mod control_plane_client;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod locale;
mod logging;
mod profile_checks;
mod peer_swap;
mod split_tunnel;

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
mod process_limits;

#[cfg(target_os = "android")]
mod proxy_android;
#[cfg(target_os = "linux")]
mod proxy_linux;
#[cfg(target_os = "macos")]
mod proxy_mac;
#[cfg(all(
    unix,
    not(any(target_os = "android", target_os = "macos", target_os = "linux"))
))]
mod proxy_stub;
#[cfg(windows)]
mod proxy_win;

#[cfg(target_os = "android")]
use proxy_android::{apply_proxy, read_backup, restore, ProxyBackup};
#[cfg(target_os = "linux")]
use proxy_linux::{apply_proxy, read_backup, restore, ProxyBackup};
#[cfg(target_os = "macos")]
use proxy_mac::{apply_proxy, read_backup, restore, ProxyBackup};
#[cfg(all(
    unix,
    not(any(target_os = "android", target_os = "macos", target_os = "linux"))
))]
use proxy_stub::{apply_proxy, read_backup, restore, ProxyBackup};
#[cfg(windows)]
use proxy_win::{apply_proxy, read_backup, restore, ProxyBackup};

#[cfg(target_os = "android")]
mod android_vpn;

#[cfg(target_os = "ios")]
mod ios_vpn;

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bibavpn::decode_invite_v1;
use bibavpn::local_client_options_from_json_str_with_binds;
use bibavpn::tls_util::install_ring_crypto;
#[cfg(any(target_os = "android", target_os = "ios"))]
use config::load_config_from_path;
use config::{
    apply_invite_fields, desktop_config_json_path, display_host_line, import_control_plane_payload,
    load_config_disk, merge_saved_config, normalize_loaded, profile_control_plane_origins,
    save_config_to_path, server_card_subtitle, to_public_saved_config, PublicSavedConfig,
    SavedConfig,
};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use locale::{resolved_tray_lang, tray_strings};
use serde::Serialize;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri::{include_image, WindowEvent, Wry};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};
use tauri_plugin_deep_link::DeepLinkExt;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

/// `Runtime::block_on` panics when called from an async context (a runtime worker
/// thread). The callers below normally run on plain or `spawn_blocking` threads, but
/// tray/exit paths are invoked from arbitrary threads; if a runtime context is
/// present we hop to a scratch thread so we can neither panic nor park a worker.
fn block_on_rt<F, T>(rt: &tokio::runtime::Runtime, fut: F) -> T
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        let handle = rt.handle().clone();
        std::thread::spawn(move || handle.block_on(fut))
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))
    } else {
        rt.block_on(fut)
    }
}

/// Serializes config mutations that also persist to disk. Lock order is
/// `CONFIG_IO` → `Inner`; no code may take `Inner` first and then this lock.
/// The lock is held across the write but **not** across `Inner` (so a slow disk
/// never blocks `get_state` / `get_tunnel_status`).
static CONFIG_IO: Mutex<()> = Mutex::new(());

fn config_io_guard() -> std::sync::MutexGuard<'static, ()> {
    CONFIG_IO.lock().unwrap_or_else(|p| p.into_inner())
}

struct ActiveVpn {
    shutdown: watch::Sender<bool>,
    join: JoinHandle<anyhow::Result<()>>,
}

impl ActiveVpn {
    fn stop(self, rt: &tokio::runtime::Runtime) {
        let _ = self.shutdown.send(true);
        let handle = self.join;
        let abort = handle.abort_handle();
        match block_on_rt(rt, async {
            tokio::time::timeout(Duration::from_secs(5), handle).await
        }) {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => error!(target: "bibavpn_desktop", "VPN-клиент: {e:#}"),
            Ok(Err(e)) => error!(target: "bibavpn_desktop", "join VPN-клиента: {e}"),
            Err(_) => {
                abort.abort();
                warn!(
                    target: "bibavpn_desktop",
                    "VPN-клиент не остановился за 5 с — задача прервана"
                );
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VpnPhase {
    Idle,
    Connecting,
    Connected,
    Disconnecting,
}

#[derive(Debug, Clone)]
struct PendingControlPlaneImport {
    origin: String,
    payload: control_plane_client::ImportPayload,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct PendingImportView {
    control_plane_host: String,
    display_name: String,
    server_name: String,
    server_public_host: String,
    host_port: i64,
    vpn_host: String,
}

pub(crate) struct Inner {
    cfg: SavedConfig,
    proxy_backup: Option<ProxyBackup>,
    vpn: Option<ActiveVpn>,
    tunnel_server: Option<String>,
    last_error: Option<String>,
    phase: VpnPhase,
    /// The watchdog tore the tunnel down (sleep / network change) and has not got
    /// it back yet. The system proxy is deliberately left in place (fail-closed),
    /// so the watchdog must keep retrying instead of giving up after one attempt.
    /// Cleared by a successful connect or an explicit user disconnect.
    recovery_pending: bool,
    /// Control-plane import awaiting user confirmation (not persisted).
    pending_import: Option<PendingControlPlaneImport>,
    /// Generation counter for snapshot assembly; not persisted. Bumped when tunnel
    /// identity, cfg, or connect errors change so a late mobile probe cannot revive stale state.
    epoch: u64,
    /// Identifies the in-flight connect attempt. A later connect (or an explicit
    /// disconnect that flips the phase) invalidates it, so a slow connect cannot
    /// install its tunnel on top of a newer user action.
    connect_token: u64,
}

#[derive(Clone)]
struct AppState {
    rt: Arc<tokio::runtime::Runtime>,
    inner: Arc<Mutex<Inner>>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ClientCapabilities {
    boring_tls_available: bool,
    mesh_peer_swap_available: bool,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct StateSnapshot {
    revision: u64,
    phase: &'static str,
    cfg: PublicSavedConfig,
    connected: bool,
    display_host: String,
    server_subtitle: String,
    tunnel_server: Option<String>,
    error: Option<String>,
    can_connect: bool,
    capabilities: ClientCapabilities,
    /// Android: секунды с момента поднятия tun2socks (устойчиво к перезапуску UI).
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_session_uptime_secs: Option<u64>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct TunnelStatus {
    connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_session_uptime_secs: Option<u64>,
    /// Android: ошибка bootstrap / отказ в разрешении VPN, пока туннель не поднят.
    /// Без неё UI в «рукопожатии» не видел провал и держал кнопку заблокированной
    /// до страховочного таймера.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// TCP connect time до `profile.server` (host или host:port). IPv6 — только формат `[addr]:port`.
fn parse_server_tcp_target(server_trimmed: &str) -> Option<(String, u16)> {
    let s = server_trimmed.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('[') {
        let end = s.find(']')?;
        let inner_addr = &s[1..end];
        let rest = &s[end + 1..];
        if rest.starts_with(':') {
            let port: u16 = rest[1..].parse().ok()?;
            return Some((inner_addr.to_string(), port));
        }
        return Some((inner_addr.to_string(), 443));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(port) = p.parse::<u16>() {
                return Some((h.to_string(), port));
            }
        }
    }
    Some((s.to_string(), 443))
}

/// `host:port` suitable for `ToSocketAddrs`, bracketing raw IPv6 literals (an
/// unbracketed `::1:443` is not parseable and made the RTT probe silently fail).
fn tcp_target_addr_string(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn measure_tcp_connect_rtt_ms(host: &str, port: u16) -> Option<u32> {
    let addr_str = tcp_target_addr_string(host, port);
    let addr = addr_str.to_socket_addrs().ok()?.next()?;
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_secs(4)).ok()?;
    let ms = start.elapsed().as_millis();
    Some(ms.min(u128::from(u32::MAX)) as u32)
}

/// Стабильные JNI-коды Android connect → короткий текст для UI (`last_error` / snapshot).
fn map_android_jni_connect_error(code: &str) -> String {
    match code.trim() {
        "" => String::new(),
        "vpn_permission_denied" => "Разрешение VPN отклонено".into(),
        "vpn_permission_timeout" => "Истекло время ожидания разрешения VPN".into(),
        "vpn_permission_ui_unavailable" => "Не удалось показать запрос разрешения VPN".into(),
        "connect_ui_thread_timeout" => "Таймаут подключения VPN (UI)".into(),
        "connect_interrupted" => "Подключение VPN прервано".into(),
        "vpn_tunnel_start_failed" => "Не удалось поднять VPN-туннель".into(),
        other => other.to_string(),
    }
}

/// Overlay bootstrap-ошибки из Kotlin, когда туннель ещё не активен и Rust `last_error` пуст.
fn android_snapshot_error(
    last_error: &Option<String>,
    connected: bool,
    jni_connect_error: Option<String>,
) -> Option<String> {
    if last_error.is_some() {
        return last_error.clone();
    }
    if connected {
        return None;
    }
    jni_connect_error
        .filter(|s| !s.trim().is_empty())
        .map(|s| map_android_jni_connect_error(&s))
        .filter(|s| !s.is_empty())
}

fn bump_epoch(inner: &mut Inner) {
    inner.epoch = inner.epoch.wrapping_add(1);
}

/// A slow connect may only install its tunnel while it still owns the phase and no
/// newer connect/disconnect superseded it. Compared under `Inner`, right before the
/// `vpn` handle is published.
fn can_install_connection(phase: VpnPhase, current_token: u64, my_token: u64) -> bool {
    phase == VpnPhase::Connecting && current_token == my_token
}

/// The watchdog re-checks this under `Inner` after its lock-free health probes, so a
/// user disconnect that landed meanwhile cancels the recovery instead of being undone.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn should_start_watchdog_recovery(phase: VpnPhase, has_vpn: bool) -> bool {
    phase == VpnPhase::Connected && has_vpn
}

/// Лок состояния, переживающий отравление мьютекса.
///
/// Команды раньше делали `lock().map_err(|e| e.to_string())?`: одна паника под
/// локом — и `get_edit_config`, `save_config_cmd`, импорт и прочие навсегда
/// возвращали ошибку (настройки «…», сохранить нельзя) до перезапуска приложения.
/// Остальной код и так восстанавливается через `into_inner`.
fn lock_inner(inner: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    inner.lock().unwrap_or_else(|p| p.into_inner())
}

/// Fields copied under `Inner` before a lock-free mobile tunnel probe.
#[derive(Clone)]
struct SnapshotCopy {
    epoch: u64,
    public_cfg: PublicSavedConfig,
    display_host: String,
    server_subtitle: String,
    tunnel_server: Option<String>,
    last_error: Option<String>,
    can_connect: bool,
}

#[derive(Debug, Clone, Default)]
struct TunnelProbe {
    connected: bool,
    vpn_session_uptime_secs: Option<u64>,
    #[cfg(target_os = "android")]
    jni_connect_error: Option<String>,
}

fn snapshot_copy_from_inner(inner: &Inner) -> SnapshotCopy {
    SnapshotCopy {
        epoch: inner.epoch,
        public_cfg: to_public_saved_config(&inner.cfg),
        display_host: display_host_line(&inner.cfg),
        server_subtitle: server_card_subtitle(&inner.cfg),
        tunnel_server: inner.tunnel_server.clone(),
        last_error: inner.last_error.clone(),
        can_connect: inner.cfg.can_connect(),
    }
}

fn run_tunnel_probe(app: &AppHandle) -> TunnelProbe {
    #[cfg(target_os = "android")]
    {
        // Одно JNI-чтение вместо трёх: connected / uptime / ошибка bootstrap одним снимком.
        let st = android_vpn::tunnel_status(app).unwrap_or_default();
        TunnelProbe {
            connected: st.active,
            vpn_session_uptime_secs: st.active.then_some(st.elapsed_ms / 1000),
            jni_connect_error: st.connect_error,
        }
    }
    #[cfg(target_os = "ios")]
    {
        let connected = ios_vpn::tunnel_is_active(app).unwrap_or(false);
        let vpn_session_uptime_secs = if connected {
            Some(ios_vpn::tunnel_session_elapsed_ms(app).unwrap_or(0) / 1000)
        } else {
            None
        };
        TunnelProbe {
            connected,
            vpn_session_uptime_secs,
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let _ = app;
        TunnelProbe::default()
    }
}

/// Pure assembly: if `current.epoch != copy.epoch`, discard `probe` and rebuild from `current`.
pub(crate) fn assemble_state_snapshot(
    copy: &SnapshotCopy,
    current: &Inner,
    probe: Option<TunnelProbe>,
    force_disconnected: bool,
) -> StateSnapshot {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let _ = &probe;
    let stale = current.epoch != copy.epoch;
    let (public_cfg, display_host, server_subtitle, tunnel_server, last_error, can_connect) =
        if stale {
            (
                to_public_saved_config(&current.cfg),
                display_host_line(&current.cfg),
                server_card_subtitle(&current.cfg),
                current.tunnel_server.clone(),
                current.last_error.clone(),
                current.cfg.can_connect(),
            )
        } else {
            (
                copy.public_cfg.clone(),
                copy.display_host.clone(),
                copy.server_subtitle.clone(),
                copy.tunnel_server.clone(),
                copy.last_error.clone(),
                copy.can_connect,
            )
        };

    #[cfg(not(target_os = "android"))]
    let (mut connected, mut vpn_session_uptime_secs) = if tunnel_server.is_none() {
        (false, None)
    } else if stale {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            (current.vpn.is_some(), None)
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            (false, None)
        }
    } else {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            (current.vpn.is_some(), None)
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let p = probe.as_ref();
            (
                p.map(|p| p.connected).unwrap_or(false),
                p.and_then(|p| p.vpn_session_uptime_secs),
            )
        }
    };
    #[cfg(target_os = "android")]
    let (mut connected, mut vpn_session_uptime_secs) = if stale
        || current.phase == VpnPhase::Disconnecting
        || (current.phase == VpnPhase::Connecting && tunnel_server.is_none())
    {
        (false, None)
    } else {
        // START_STICKY can restore the service before Rust has a session label.
        let p = probe.as_ref();
        (
            p.is_some_and(|p| p.connected),
            p.and_then(|p| p.vpn_session_uptime_secs),
        )
    };

    if force_disconnected {
        connected = false;
        vpn_session_uptime_secs = None;
    }

    #[cfg(target_os = "android")]
    let jni_connect_error = if stale {
        None
    } else {
        probe.as_ref().and_then(|p| p.jni_connect_error.clone())
    };
    #[cfg(not(target_os = "android"))]
    let jni_connect_error: Option<String> = None;

    let error = android_snapshot_error(&last_error, connected, jni_connect_error);

    // Assigned while Inner is locked, so asynchronous delivery cannot reorder snapshots.
    static SNAPSHOT_REVISION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let phase = if current.recovery_pending {
        "reconnecting"
    } else if error.is_some() {
        "error"
    } else if connected {
        "connected"
    } else {
        match current.phase {
            VpnPhase::Connecting => "connecting",
            VpnPhase::Disconnecting => "disconnecting",
            VpnPhase::Connected if tunnel_server.is_some() => "reconnecting",
            _ => "idle",
        }
    };
    StateSnapshot {
        revision: SNAPSHOT_REVISION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        phase,
        cfg: public_cfg,
        connected,
        display_host,
        server_subtitle,
        tunnel_server,
        error,
        can_connect,
        capabilities: ClientCapabilities {
            boring_tls_available: cfg!(feature = "boring-tls"),
            mesh_peer_swap_available: !cfg!(target_os = "ios"),
        },
        vpn_session_uptime_secs,
    }
}

#[cfg(any(test, target_os = "android"))]
fn android_phase_after_probe(
    phase: VpnPhase,
    session_requested: bool,
    connected: bool,
    has_error: bool,
) -> VpnPhase {
    match phase {
        VpnPhase::Disconnecting if !connected => VpnPhase::Idle,
        VpnPhase::Idle if connected => VpnPhase::Connected,
        VpnPhase::Connecting if session_requested && connected => VpnPhase::Connected,
        VpnPhase::Connecting if session_requested && has_error => VpnPhase::Idle,
        _ => phase,
    }
}

fn snapshot_with_probe<F>(state: &AppState, probe_fn: F, force_disconnected: bool) -> StateSnapshot
where
    F: FnOnce() -> TunnelProbe,
{
    #[allow(unused_mut)]
    let mut copy = {
        let g = lock_inner(&state.inner);
        snapshot_copy_from_inner(&g)
    };
    let probe = probe_fn();
    #[allow(unused_mut)]
    let mut g = lock_inner(&state.inner);
    #[cfg(target_os = "android")]
    if copy.epoch == g.epoch {
        let phase = android_phase_after_probe(
            g.phase,
            g.tunnel_server.is_some(),
            probe.connected,
            g.last_error.is_some()
                || probe.jni_connect_error.as_ref().is_some_and(|e| !e.trim().is_empty()),
        );
        if phase != g.phase {
            g.phase = phase;
            bump_epoch(&mut g);
            // Only the phase changed under this lock; this probe is still current.
            copy.epoch = g.epoch;
        }
    }
    assemble_state_snapshot(&copy, &g, Some(probe), force_disconnected)
}

fn snapshot_from_state(app: &AppHandle, state: &AppState) -> StateSnapshot {
    snapshot_with_probe(state, || run_tunnel_probe(app), false)
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn mobile_config_json_path(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("config.json"))
}

fn persist_cfg(app: &AppHandle, cfg: &SavedConfig) -> Result<(), String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let p = mobile_config_json_path(app)?;
        save_config_to_path(cfg, &p)
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let _ = app;
        save_config_to_path(cfg, &desktop_config_json_path())
    }
}

/// Случайные SOCKS auth для этой сессии (как `configJsonWithSessionSocksAuth` в [`BibaVpnService.kt`](../android-bibavpn-extras/java/dev/bibavpn/BibaVpnService.kt)).
fn inject_mobile_tunnel_session_json(base_json: &str) -> Result<String, String> {
    use rand::{rngs::OsRng, Rng};
    let alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = OsRng;
    let mut rand_part = |n: usize| -> String {
        (0..n)
            .map(|_| {
                let idx = rng.gen_range(0..alphabet.len());
                alphabet[idx] as char
            })
            .collect()
    };
    let mut v: serde_json::Value = serde_json::from_str(base_json).map_err(|e| e.to_string())?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| "конфиг должен быть JSON-объектом".to_string())?;
    obj.remove("socks_auth_user");
    obj.remove("socks_auth_password");
    obj.insert(
        "socks_auth_user".into(),
        serde_json::Value::String(rand_part(16)),
    );
    obj.insert(
        "socks_auth_password".into(),
        serde_json::Value::String(rand_part(24)),
    );
    serde_json::to_string(&v).map_err(|e| e.to_string())
}

/// Метка активной мобильной сессии для `tunnelServer`.
///
/// UI сравнивает её с `profile.server`, чтобы предупредить «адрес сервера изменился».
/// Раньше сюда шёл `display_host_line` (SNI или хост без порта), и для ручного профиля
/// вида `host:port` предупреждение «нажмите Отключить, затем Подключить» горело всю сессию —
/// подталкивая к лишним переподключениям. Для ручного профиля берём ровно `server`
/// (на десктопе там тоже `host:port`).
#[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
fn mobile_session_label(cfg: &SavedConfig) -> String {
    cfg.active_profile()
        .map(|p| p.server.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| display_host_line(cfg))
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn start_json_with_bypass_cache(cfg: &SavedConfig) -> Result<String, String> {
    // Must run before `start_config_json()`: that builds `split_bypass_domains` for the
    // tunnel client's DNS-snoop split routing out of the in-memory preset cache, so a cold
    // cache here means an empty bypass list and silently no domain split at all.
    let _ = bypass_domains::ensure_loaded(false);
    cfg.start_config_json()
}

/// Только десктоп (на Android/iOS трея нет). Вызывать **без** `Inner`: `set_tooltip`
/// выполняется на главном потоке и ждёт его (`run_on_main_thread` + `recv`).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn sync_tray_tooltip_i18n(app: &AppHandle, connected: bool, cfg: &SavedConfig) {
    let s = tray_strings(resolved_tray_lang(cfg));
    if let Some(tray) = app.tray_by_id("main-tray") {
        let tip = if connected {
            s.tip_connected
        } else {
            s.tip_disconnected
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn build_tray_menu(app: &AppHandle, lang: &str) -> tauri::Result<Menu<Wry>> {
    let s = tray_strings(lang);
    let show = MenuItem::with_id(app, "show", s.show, true, None::<&str>)?;
    let on = MenuItem::with_id(app, "on", s.on, true, None::<&str>)?;
    let off = MenuItem::with_id(app, "off", s.off, true, None::<&str>)?;
    let logs = MenuItem::with_id(app, "logs", s.logs, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", s.quit, true, None::<&str>)?;
    Menu::with_items(
        app,
        &[
            &show,
            &PredefinedMenuItem::separator(app)?,
            &on,
            &off,
            &PredefinedMenuItem::separator(app)?,
            &logs,
            &PredefinedMenuItem::separator(app)?,
            &quit,
        ],
    )
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn apply_tray_menu_locale(
    app: &AppHandle,
    cfg: &SavedConfig,
    connected: bool,
) -> Result<(), String> {
    let menu = build_tray_menu(app, resolved_tray_lang(cfg)).map_err(|e| e.to_string())?;
    if let Some(tray) = app.tray_by_id("main-tray") {
        tray.set_menu(Some(menu)).map_err(|e| e.to_string())?;
    }
    sync_tray_tooltip_i18n(app, connected, cfg);
    Ok(())
}

/// Импорт по ссылке всегда уходит с главного потока.
///
/// [`handle_import_deeplink`] делает блокирующий HTTP-запрос к control plane
/// (`ureq`, по 20 с на connect и на read), а попасть сюда можно только с
/// главного потока: из `setup()` при запуске по ссылке и из `RunEvent::Opened`
/// на macOS (Rust-слушатели `emit` вызываются инлайн на потоке-эмитенте).
/// Синхронный вызов замораживал окно на всё время запроса, а на старте —
/// задерживал его появление.
fn spawn_import_deeplink(state: AppState, app: AppHandle, raw_url: String) {
    std::thread::spawn(move || {
        if let Err(e) = handle_import_deeplink(&state, &app, &raw_url) {
            warn!(target: "bibavpn_desktop", "deep link: {e}");
            let mut g = state.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.last_error = Some(e);
            bump_epoch(&mut g);
            drop(g);
            let snap = snapshot_from_state(&app, &state);
            let _ = app.emit("vpn-state", &snap);
        }
    });
}

fn install_deep_link_handler(app: &AppHandle, state: AppState) {
    let handle = app.clone();
    let st = state.clone();
    app.deep_link().on_open_url(move |event| {
        for url in event.urls() {
            spawn_import_deeplink(st.clone(), handle.clone(), url.to_string());
        }
    });
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Err(e) = app.deep_link().register("bibavpn") {
        warn!(target: "bibavpn_desktop", "deep link register: {e}");
    }
    if let Ok(Some(urls)) = app.deep_link().get_current() {
        for url in urls {
            spawn_import_deeplink(state.clone(), app.clone(), url.to_string());
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn show_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.set_focus();
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn show_main_window(_app: &AppHandle) {}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn probe_local_http_health(http_port: u16) -> bool {
    use std::io::{Read, Write};

    let addr: SocketAddr = match format!("127.0.0.1:{http_port}").parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n",
        bibavpn::http_connect::LOCAL_HEALTH_PATH
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 32];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => std::str::from_utf8(&buf[..n])
            .map(|s| s.contains("200"))
            .unwrap_or(false),
        _ => false,
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn probe_tunnel_end_to_end(http_port: u16) -> bool {
    use std::io::{Read, Write};

    let addr: SocketAddr = match format!("127.0.0.1:{http_port}").parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let req = concat!(
        "CONNECT connectivitycheck.gstatic.com:443 HTTP/1.1\r\n",
        "Host: connectivitycheck.gstatic.com:443\r\n",
        "Proxy-Connection: keep-alive\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(n) if n >= 12 => std::str::from_utf8(&buf[..n])
            .map(|s| s.contains("200"))
            .unwrap_or(false),
        _ => false,
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn tunnel_is_healthy(http_port: u16) -> bool {
    probe_local_http_health(http_port) && probe_tunnel_end_to_end(http_port)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
/// Backoff for repeated recovery attempts: 2s → 5s → 10s → 20s → 30s (capped),
/// on top of the watchdog's own 12 s tick.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn next_recovery_backoff(current: Duration) -> Duration {
    let next = match current.as_secs() {
        0 => 2,
        s if s < 5 => 5,
        s if s < 10 => 10,
        s if s < 20 => 20,
        _ => 30,
    };
    Duration::from_secs(next)
}

#[cfg(all(not(any(target_os = "android", target_os = "ios")), unix))]
fn is_fd_exhaustion_message(msg: &str) -> bool {
    if msg.contains("Too many open files") {
        return true;
    }
    if msg.contains("os error 24") || msg.contains("os error 23") {
        return true;
    }
    false
}

#[cfg(all(not(any(target_os = "android", target_os = "ios")), not(unix)))]
fn is_fd_exhaustion_message(msg: &str) -> bool {
    msg.contains("Too many open files")
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn fail_fd_exhaustion_recovery(state: &AppState, app: &AppHandle, detail: &str) {
    warn!(
        target: "bibavpn_desktop",
        "исчерпаны файловые дескрипторы — перезапустите приложение: {detail}"
    );
    disconnect_inner(state, app, true);
    let mut g = match state.inner.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    g.recovery_pending = false;
    g.last_error = Some(format!(
        "Слишком много открытых соединений — перезапустите BibaVPN. ({detail})"
    ));
    bump_epoch(&mut g);
    drop(g);
    let snap = snapshot_from_state(app, state);
    let _ = app.emit("vpn-state", &snap);
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn spawn_tunnel_recovery_watch(app: AppHandle, state: AppState) {
    std::thread::spawn(move || {
        let mut retry_backoff = Duration::from_secs(0);
        loop {
            let tick_started = Instant::now();
            std::thread::sleep(Duration::from_secs(12));
            let slept = tick_started.elapsed();
            let likely_wake = slept > Duration::from_secs(20);

            // Two cases matter: a live session to health-check, and a recovery that
            // has not succeeded yet. The latter used to be dropped entirely — after a
            // failed post-wake reconnect the phase is Idle, so the watchdog skipped
            // every later tick and never tried again, leaving the system proxy
            // pointing at a local port with nothing behind it (no traffic at all).
            enum Tick {
                Check { http_port: u16, client_dead: bool },
                Retry,
            }
            let tick = {
                let g = match state.inner.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                match g.phase {
                    VpnPhase::Connected => g.vpn.as_ref().map(|vpn| Tick::Check {
                        http_port: g.cfg.local_http_port,
                        client_dead: vpn.join.is_finished(),
                    }),
                    VpnPhase::Idle if g.recovery_pending => Some(Tick::Retry),
                    _ => None,
                }
            };
            let Some(tick) = tick else {
                retry_backoff = Duration::from_secs(0);
                continue;
            };

            if let Tick::Retry = tick {
                // Keep trying to restore the tunnel; the proxy stays applied
                // (fail-closed) so nothing leaks around the VPN meanwhile.
                if retry_backoff > Duration::from_secs(0) {
                    std::thread::sleep(retry_backoff);
                }
                // An explicit user disconnect clears recovery_pending while we slept:
                // never resurrect the tunnel against that decision.
                if !lock_inner(&state.inner).recovery_pending {
                    retry_backoff = Duration::from_secs(0);
                    continue;
                }
                match connect_inner(&state, &app) {
                    Ok(()) => {
                        retry_backoff = Duration::from_secs(0);
                        info!(
                            target: "bibavpn_desktop",
                            "туннель восстановлен после сна/смены сети"
                        );
                    }
                    Err(e) => {
                        if is_fd_exhaustion_message(&e) {
                            fail_fd_exhaustion_recovery(&state, &app, &e);
                            retry_backoff = Duration::from_secs(0);
                            continue;
                        }
                        retry_backoff = next_recovery_backoff(retry_backoff);
                        warn!(
                            target: "bibavpn_desktop",
                            backoff_secs = retry_backoff.as_secs(),
                            "автовосстановление VPN не удалось: {e}"
                        );
                        let mut g = match state.inner.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        g.last_error =
                            Some(format!("Нет связи с сервером, переподключение… ({e})"));
                        bump_epoch(&mut g);
                        drop(g);
                        let snap = snapshot_from_state(&app, &state);
                        let _ = app.emit("vpn-state", &snap);
                    }
                }
                continue;
            }

            let Tick::Check {
                http_port,
                client_dead,
            } = tick
            else {
                continue;
            };
            if client_dead {
                warn!(
                    target: "bibavpn_desktop",
                    "VPN-клиент завершился неожиданно — переподключение"
                );
            } else if !likely_wake && tunnel_is_healthy(http_port) {
                continue;
            } else if !likely_wake {
                std::thread::sleep(Duration::from_secs(2));
                if tunnel_is_healthy(http_port) {
                    continue;
                }
                warn!(
                    target: "bibavpn_desktop",
                    "туннель недоступен после сна или сбоя — переподключение VPN"
                );
            } else {
                warn!(
                    target: "bibavpn_desktop",
                    "пробуждение системы — проверка туннеля и прокси"
                );
                if tunnel_is_healthy(http_port) {
                    continue;
                }
            }
            // Mark the recovery *before* tearing the tunnel down: if the reconnect
            // below fails, later ticks must keep retrying (the system proxy stays
            // applied, so without a retry the user is left with no traffic at all).
            //
            // Re-check under the lock: the health probes above run without `Inner`, so
            // the user may have disconnected (or reconnected) meanwhile. Without this
            // the watchdog resurrected a tunnel the user had just switched off.
            let began = {
                let mut g = lock_inner(&state.inner);
                if should_start_watchdog_recovery(g.phase, g.vpn.is_some()) {
                    g.recovery_pending = true;
                    true
                } else {
                    false
                }
            };
            if !began {
                retry_backoff = Duration::from_secs(0);
                continue;
            }
            disconnect_inner(&state, &app, false);
            // disconnect_inner only keeps recovery_pending for the watchdog path
            // (`restore_system_proxy == false`); a racing explicit disconnect clears it.
            if !lock_inner(&state.inner).recovery_pending {
                retry_backoff = Duration::from_secs(0);
                continue;
            }
            if let Err(e) = connect_inner(&state, &app) {
                if is_fd_exhaustion_message(&e) {
                    fail_fd_exhaustion_recovery(&state, &app, &e);
                    retry_backoff = Duration::from_secs(0);
                    continue;
                }
                retry_backoff = next_recovery_backoff(retry_backoff);
                warn!(
                    target: "bibavpn_desktop",
                    backoff_secs = retry_backoff.as_secs(),
                    "автовосстановление VPN: {e}"
                );
                let mut g = match state.inner.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                g.last_error = Some(format!("Нет связи с сервером, переподключение… ({e})"));
                bump_epoch(&mut g);
                drop(g);
                let snap = snapshot_from_state(&app, &state);
                let _ = app.emit("vpn-state", &snap);
            } else {
                retry_backoff = Duration::from_secs(0);
                let snap = snapshot_from_state(&app, &state);
                let _ = app.emit("vpn-state", &snap);
            }
        }
    });
}

/// Подключение из трея — тоже вне главного потока.
///
/// Обработчики меню трея Tauri вызываются инлайн из event loop
/// (`muda::MenuEvent` → `RunEvent::MenuEvent` → слушатели), то есть на главном
/// потоке. [`connect_inner`] ждёт готовности локального прокси и туннеля до 45 с,
/// плюс HTTP за списками обхода, запись конфига и подпроцессы системного прокси;
/// прямой вызов из трея подвешивал окно, IPC и сам трей на всё это время.
/// IPC-команды [`connect_cmd`] / [`disconnect_cmd`] уже уходят с главного потока
/// через `spawn_blocking` — трей обязан вести себя так же.
///
/// Отдельный поток, а не blocking-пул `tauri::async_runtime`: пул делят
/// `connect_cmd`, `disconnect_cmd`, `get_bypass_presets_cmd` и RTT-пробы раз в
/// 8 с, а здесь работа редкая и долгая — как у watchdog и prefetch рядом.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn spawn_tray_connect(state: AppState, app: AppHandle) {
    std::thread::spawn(move || {
        let failed = match connect_inner(&state, &app) {
            Ok(()) => false,
            Err(e) => {
                warn!(target: "bibavpn_desktop", "подключение из трея: {e}");
                let mut g = state.inner.lock().unwrap_or_else(|p| p.into_inner());
                g.last_error = Some(e);
                bump_epoch(&mut g);
                true
            }
        };
        let snap = snapshot_from_state(&app, &state);
        let _ = app.emit("vpn-state", &snap);
        if failed {
            show_main_window(&app);
        }
    });
}

/// Отключение из трея: [`disconnect_inner`] блокируется на восстановлении
/// системного прокси (ретраи со sleep + подпроцессы) и до 5 с на остановке
/// клиента, поэтому с главного потока его тоже вызывать нельзя.
/// Актуальный `vpn-state` он отправляет сам в конце.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn spawn_tray_disconnect(state: AppState, app: AppHandle) {
    std::thread::spawn(move || disconnect_inner(&state, &app, true));
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn restore_with_retry(backup: &ProxyBackup) -> Result<(), String> {
    let mut last = None;
    for attempt in 0..3u8 {
        match restore(backup) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last = Some(e);
                if attempt + 1 < 3 {
                    std::thread::sleep(Duration::from_millis(250 * (u64::from(attempt) + 1)));
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| "восстановление прокси не удалось".into()))
}

/// Восстановление системного прокси и запасная очистка остатков.
/// Долгая блокирующая работа (ретраи с sleep 250/500 мс, реестр Windows /
/// `networksetup` на macOS) — вызывать только без удержания Mutex состояния.
/// Возвращает текст ошибки для `last_error`, если что-то не удалось.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn restore_proxy_blocking(backup: Option<ProxyBackup>) -> Option<String> {
    match backup {
        Some(backup) => {
            if let Err(e) = restore_with_retry(&backup) {
                warn!(target: "bibavpn_desktop", "восстановление системного прокси: {e}");
                #[cfg(windows)]
                if let Err(e2) = crate::proxy_win::disable_if_residual_biba_proxy() {
                    warn!(
                        target: "bibavpn_desktop",
                        "прокси: запасное отключение loopback после ошибки restore: {e2}"
                    );
                }
                #[cfg(target_os = "macos")]
                if let Err(e2) = crate::proxy_mac::disable_biba_proxies_on_services() {
                    warn!(
                        target: "bibavpn_desktop",
                        "прокси: запасное отключение на macOS после ошибки restore: {e2}"
                    );
                }
                #[cfg(target_os = "linux")]
                if let Err(e2) = crate::proxy_linux::disable_if_residual_biba_proxy() {
                    warn!(
                        target: "bibavpn_desktop",
                        "прокси: запасное отключение loopback на Linux после ошибки restore: {e2}"
                    );
                }
                return Some(format!("Прокси: восстановление: {e}"));
            }
            None
        }
        None => {
            #[cfg(windows)]
            if let Err(e) = crate::proxy_win::disable_if_residual_biba_proxy() {
                warn!(
                    target: "bibavpn_desktop",
                    "прокси: нет снимка настроек — запасная очистка loopback: {e}"
                );
                return Some(format!("Прокси: {e}"));
            }
            #[cfg(target_os = "macos")]
            if let Err(e) = crate::proxy_mac::disable_biba_proxies_on_services() {
                warn!(
                    target: "bibavpn_desktop",
                    "прокси: нет снимка настроек — запасное отключение macOS: {e}"
                );
                return Some(format!("Прокси: {e}"));
            }
            #[cfg(target_os = "linux")]
            if let Err(e) = crate::proxy_linux::disable_if_residual_biba_proxy() {
                warn!(
                    target: "bibavpn_desktop",
                    "прокси: нет снимка настроек — запасная очистка loopback Linux: {e}"
                );
                return Some(format!("Прокси: {e}"));
            }
            None
        }
    }
}

fn disconnect_inner(state: &AppState, app: &AppHandle, restore_system_proxy: bool) {
    #[cfg(target_os = "android")]
    {
        {
            let mut g = lock_inner(&state.inner);
            info!(target: "bibavpn_desktop", "отключение VPN");
            g.last_error = None;
            g.tunnel_server = None;
            g.phase = VpnPhase::Disconnecting;
            // A late connect cannot install while shutdown is pending. A fresh
            // inactive native probe completes the Disconnecting -> Idle transition.
            bump_epoch(&mut g);
        }

        let _ = android_vpn::clear_last_connect_error(app);

        // JNI/webview без удержания Mutex — иначе ANR/краш при disconnect (глобальный lock + UI-поток).
        let jni_result = android_vpn::request_disconnect(app);

        // Трея на Android нет — обновлять подсказку не нужно.
        if let Err(ref e) = jni_result {
            warn!(target: "bibavpn_desktop", "android VPN stop: {e}");
            let mut g = lock_inner(&state.inner);
            g.last_error = Some(e.clone());
            g.phase = VpnPhase::Idle;
            bump_epoch(&mut g);
        }
        // Остановка сервиса асинхронна — tunnel_is_active ещё может быть true в snapshot().
        let force_disconnected = jni_result.is_ok();
        let snap = snapshot_with_probe(state, || run_tunnel_probe(app), force_disconnected);
        let _ = app.emit("vpn-state", &snap);
        return;
    }

    #[cfg(target_os = "ios")]
    {
        {
            let mut g = lock_inner(&state.inner);
            info!(target: "bibavpn_desktop", "отключение VPN (iOS)");
            g.last_error = None;
            g.tunnel_server = None;
            g.phase = VpnPhase::Idle;
            bump_epoch(&mut g);
        }

        let stop_res = ios_vpn::request_disconnect(app);

        if let Err(ref e) = stop_res {
            warn!(target: "bibavpn_desktop", "ios VPN stop: {e}");
            let mut g = lock_inner(&state.inner);
            g.last_error = Some(e.clone());
            bump_epoch(&mut g);
        }
        let force_disconnected = stop_res.is_ok();
        let snap = snapshot_with_probe(state, || run_tunnel_probe(app), force_disconnected);
        let _ = app.emit("vpn-state", &snap);
        return;
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        // Фаза 1 (под Mutex): только смена фазы и изъятие ресурсов — никаких
        // системных вызовов. Всё блокирующее ниже выполняется без удержания
        // Mutex: restore прокси ретраится со sleep 250/500 мс, а vpn.stop()
        // ждёт клиента до 5 с. Под локом это подвешивало status/tray/connect,
        // т.е. и весь UI — та же причина, что и в ветке Android (глобальный
        // lock + UI-поток).
        let (backup, vpn) = {
            let mut g = state.inner.lock().unwrap_or_else(|p| p.into_inner());
            if g.phase == VpnPhase::Disconnecting {
                return;
            }
            g.phase = VpnPhase::Disconnecting;
            info!(target: "bibavpn_desktop", "отключение VPN");
            g.last_error = None;
            g.tunnel_server = None;
            bump_epoch(&mut g);
            if restore_system_proxy {
                // Явное отключение пользователем: авто-восстановление отменяется,
                // иначе watchdog будет драться с пользователем и поднимать туннель
                // обратно.
                g.recovery_pending = false;
            }
            // Снимок настроек забираем только если его собираются восстанавливать:
            // при restore_system_proxy == false (watchdog после сна) он должен
            // остаться в состоянии для повторного подключения.
            let backup = if restore_system_proxy {
                g.proxy_backup.take()
            } else {
                None
            };
            (backup, g.vpn.take())
        };

        // Фаза 2 (без Mutex): долгие системные операции.
        let pending_error = if restore_system_proxy {
            restore_proxy_blocking(backup)
        } else {
            None
        };
        if let Some(vpn) = vpn {
            vpn.stop(&state.rt);
        }

        // Фаза 3 (под Mutex): только фиксация результата.
        let tray_cfg = {
            let mut g = lock_inner(&state.inner);
            if let Some(e) = pending_error {
                g.last_error = Some(e);
            }
            g.phase = VpnPhase::Idle;
            g.cfg.clone()
        };
        // Трей — строго после drop: `set_tooltip` ждёт главный поток
        // (`run_on_main_thread` + `recv`), а главный поток сам может стоять на этом
        // Mutex в синхронной IPC-команде. Под локом это был взаимный deadlock —
        // окно «Не отвечает», трей мёртв, помогал только перезапуск.
        sync_tray_tooltip_i18n(app, false, &tray_cfg);
        let snap = snapshot_from_state(app, state);
        let _ = app.emit("vpn-state", &snap);
    }
}

fn apply_invite_to_cfg(cfg: &mut SavedConfig) -> Result<(), String> {
    let p = cfg
        .active_profile_mut()
        .ok_or_else(|| "Нет активного профиля.".to_string())?;
    let uri = p.from_invite.trim();
    let pass = p.invite_passphrase.as_str();
    if uri.is_empty() || pass.trim().is_empty() {
        return Err("Укажите ключ biba:// и passphrase.".into());
    }
    match decode_invite_v1(uri, pass) {
        Ok(inv) => {
            apply_invite_fields(p, &inv);
            Ok(())
        }
        Err(e) => {
            warn!(target: "bibavpn_desktop", "ключ biba://: {e:#}");
            Err(format!("Ключ: {e:#}"))
        }
    }
}

fn parse_import_deeplink(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if !trimmed.to_lowercase().starts_with("bibavpn://") {
        return None;
    }
    let rest = trimmed.splitn(2, "://").nth(1)?;
    let (host_and_path, query) = rest.split_once('?')?;
    let host = host_and_path.trim_end_matches('/').split('/').next()?;
    if host != "import" {
        return None;
    }
    let mut token = None;
    let mut base_url = None;
    for part in query.split('&') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = urlencoding::decode(k).ok()?.into_owned();
        let val = urlencoding::decode(v).ok()?.into_owned();
        match key.as_str() {
            "token" => token = Some(val),
            "base_url" => base_url = Some(val),
            _ => {}
        }
    }
    Some((token?, base_url?))
}

fn pending_import_view(
    origin: &str,
    payload: &control_plane_client::ImportPayload,
) -> PendingImportView {
    let control_plane_host = url::Url::parse(origin)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_else(|| origin.to_string());
    let vpn_host = format!("{}:{}", payload.server_public_host, payload.host_port);
    PendingImportView {
        control_plane_host,
        display_name: payload.display_name.clone(),
        server_name: payload.server_name.clone(),
        server_public_host: payload.server_public_host.clone(),
        host_port: payload.host_port,
        vpn_host,
    }
}

fn allowed_origins_for_import(cfg: &SavedConfig) -> Vec<String> {
    control_plane_client::build_allowed_origins(&profile_control_plane_origins(cfg))
}

fn handle_import_deeplink(state: &AppState, app: &AppHandle, raw_url: &str) -> Result<(), String> {
    let (token, base_url) = parse_import_deeplink(raw_url)
        .ok_or_else(|| "Неверная ссылка импорта (ожидается bibavpn://import?...).".to_string())?;
    let allowed = {
        let g = lock_inner(&state.inner);
        allowed_origins_for_import(&g.cfg)
    };
    let (origin, payload) = control_plane_client::redeem_import(&base_url, &token, &allowed)?;
    let pending = PendingControlPlaneImport { origin, payload };
    let view = pending_import_view(&pending.origin, &pending.payload);
    let mut g = lock_inner(&state.inner);
    g.last_error = None;
    g.pending_import = Some(pending);
    bump_epoch(&mut g);
    drop(g);
    show_main_window(app);
    let _ = app.emit("control-plane-import-pending", &view);
    Ok(())
}

fn apply_pending_import(state: &AppState, app: &AppHandle) -> Result<(), String> {
    // Invite decoding (passphrase KDF) and the disk write happen on a clone, never
    // under `Inner`: the UI polls `get_state` and must not wait for them.
    // The IO lock keeps this transaction ordered with `save_config_cmd`.
    let _io = config_io_guard();
    profile_checks::ensure_idle()?;
    let (pending, mut cfg) = {
        let mut g = lock_inner(&state.inner);
        let pending = g
            .pending_import
            .take()
            .ok_or_else(|| "Нет ожидающего импорта.".to_string())?;
        g.last_error = None;
        (pending, g.cfg.clone())
    };
    if let Err(e) = import_control_plane_payload(&mut cfg, &pending.payload, &pending.origin)
        .and_then(|()| persist_cfg(app, &cfg))
    {
        // Failed import/persist: keep the pending payload so the user can retry.
        lock_inner(&state.inner).pending_import = Some(pending);
        return Err(e);
    }
    {
        let mut g = lock_inner(&state.inner);
        g.cfg = cfg;
        bump_epoch(&mut g);
    }
    info!(
        target: "bibavpn_desktop",
        instance_id = pending.payload.instance_id,
        config_version = %pending.payload.config_version,
        "control plane import ok"
    );
    drop(_io);
    let snap = snapshot_from_state(app, state);
    let _ = app.emit("vpn-state", &snap);
    let _ = app.emit("control-plane-import", ());
    Ok(())
}

fn cancel_pending_import_inner(state: &AppState) {
    let mut g = lock_inner(&state.inner);
    g.pending_import = None;
}

/// RAII-охрана фазы подключения: если [`connect_inner`] вышел с ошибкой (или паникой)
/// уже после того, как фаза стала [`VpnPhase::Connecting`], фаза возвращается в
/// [`VpnPhase::Idle`]. Без этого любой ранний `return`/`?` навсегда оставлял бы
/// приложение в состоянии «Подключение уже выполняется.» — до перезапуска процесса.
struct ConnectingPhaseGuard {
    inner: Arc<Mutex<Inner>>,
    armed: bool,
}

impl ConnectingPhaseGuard {
    /// Создаётся невооружённой: пока не вызван [`Self::arm`], `Drop` ничего не делает
    /// (фаза ещё не наша — например, подключение уже выполняет другой поток).
    fn new(inner: &Arc<Mutex<Inner>>) -> Self {
        Self {
            inner: Arc::clone(inner),
            armed: false,
        }
    }

    /// Вызывать сразу после `phase = Connecting`; мьютекс лочить не нужно.
    fn arm(&mut self) {
        self.armed = true;
    }

    /// Успешный путь: фаза уже [`VpnPhase::Connected`], сбрасывать нечего.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ConnectingPhaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Мьютекс мог быть отравлен паникой — восстанавливаемся, как и весь остальной код;
        // паниковать в Drop нельзя.
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        // Фазу мог уже переключить disconnect_inner — чужое состояние не перетираем.
        if g.phase == VpnPhase::Connecting {
            g.phase = VpnPhase::Idle;
        }
    }
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod fd_exhaustion_tests {
    use super::is_fd_exhaustion_message;

    #[test]
    fn bind_emfile_message_is_fd_exhaustion() {
        let msg = "bind socks 127.0.0.1:17891: Too many open files (os error 24)";
        assert!(is_fd_exhaustion_message(msg));
    }

    #[test]
    fn tls_timeout_is_not_fd_exhaustion() {
        let msg = "remote tunnel connect failed: TLS handshake timed out after 15s";
        assert!(!is_fd_exhaustion_message(msg));
    }
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod recovery_backoff_tests {
    use super::next_recovery_backoff;
    use std::time::Duration;

    #[test]
    fn backoff_grows_then_caps() {
        let mut d = Duration::from_secs(0);
        let mut seen = Vec::new();
        for _ in 0..6 {
            d = next_recovery_backoff(d);
            seen.push(d.as_secs());
        }
        assert_eq!(seen, vec![2, 5, 10, 20, 30, 30], "must ramp up and cap");
    }

    #[test]
    fn backoff_resets_from_zero() {
        assert_eq!(
            next_recovery_backoff(Duration::from_secs(0)).as_secs(),
            2,
            "a fresh recovery starts at the shortest delay"
        );
    }
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod connect_install_tests {
    use super::{
        can_install_connection, should_start_watchdog_recovery, tcp_target_addr_string, VpnPhase,
    };

    #[test]
    fn install_requires_connecting_phase_and_matching_token() {
        assert!(can_install_connection(VpnPhase::Connecting, 7, 7));
        assert!(!can_install_connection(VpnPhase::Connecting, 8, 7));
        assert!(!can_install_connection(VpnPhase::Idle, 7, 7));
        assert!(!can_install_connection(VpnPhase::Disconnecting, 7, 7));
        assert!(!can_install_connection(VpnPhase::Connected, 7, 7));
    }

    #[test]
    fn a_late_connect_cannot_install_after_disconnect() {
        // User pressed Disconnect while connect_inner was still waiting for TLS.
        let phase_after_disconnect = VpnPhase::Idle;
        assert!(!can_install_connection(phase_after_disconnect, 1, 1));
    }

    #[test]
    fn only_a_live_connected_tunnel_starts_recovery() {
        assert!(should_start_watchdog_recovery(VpnPhase::Connected, true));
        // User disconnected while the health probe ran without the lock.
        assert!(!should_start_watchdog_recovery(VpnPhase::Idle, false));
        assert!(!should_start_watchdog_recovery(
            VpnPhase::Disconnecting,
            false
        ));
        assert!(!should_start_watchdog_recovery(VpnPhase::Connected, false));
    }

    #[test]
    fn ipv6_rtt_target_is_bracketed() {
        assert_eq!(tcp_target_addr_string("::1", 443), "[::1]:443");
        assert_eq!(tcp_target_addr_string("[::1]", 443), "[::1]:443");
        assert_eq!(
            tcp_target_addr_string("vpn.example.com", 8443),
            "vpn.example.com:8443"
        );
        assert_eq!(
            tcp_target_addr_string(" 127.0.0.1 ", 1080),
            "127.0.0.1:1080"
        );
    }
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod connecting_phase_guard_tests {
    use super::{ConnectingPhaseGuard, Inner, SavedConfig, VpnPhase};
    use std::sync::{Arc, Mutex};

    fn state_in_phase(phase: VpnPhase) -> Arc<Mutex<Inner>> {
        Arc::new(Mutex::new(Inner {
            cfg: SavedConfig::default(),
            proxy_backup: None,
            vpn: None,
            tunnel_server: None,
            last_error: None,
            phase,
            recovery_pending: false,
            pending_import: None,
            epoch: 0,
            connect_token: 0,
        }))
    }

    fn phase_of(inner: &Arc<Mutex<Inner>>) -> VpnPhase {
        inner.lock().unwrap_or_else(|p| p.into_inner()).phase
    }

    #[test]
    fn armed_guard_resets_connecting_to_idle() {
        let inner = state_in_phase(VpnPhase::Connecting);
        {
            let mut guard = ConnectingPhaseGuard::new(&inner);
            guard.arm();
        }
        assert_eq!(phase_of(&inner), VpnPhase::Idle);
    }

    #[test]
    fn disarmed_guard_keeps_connected() {
        let inner = state_in_phase(VpnPhase::Connecting);
        {
            let mut guard = ConnectingPhaseGuard::new(&inner);
            guard.arm();
            inner.lock().expect("lock").phase = VpnPhase::Connected;
            guard.disarm();
        }
        assert_eq!(phase_of(&inner), VpnPhase::Connected);
    }

    /// Ранний выход «Подключение уже выполняется.» не должен ронять фазу чужой попытки.
    #[test]
    fn never_armed_guard_is_noop() {
        let inner = state_in_phase(VpnPhase::Connecting);
        drop(ConnectingPhaseGuard::new(&inner));
        assert_eq!(phase_of(&inner), VpnPhase::Connecting);
    }

    /// disconnect_inner успел переключить фазу — охрана не перетирает Disconnecting.
    #[test]
    fn armed_guard_keeps_foreign_phase() {
        let inner = state_in_phase(VpnPhase::Disconnecting);
        {
            let mut guard = ConnectingPhaseGuard::new(&inner);
            guard.arm();
        }
        assert_eq!(phase_of(&inner), VpnPhase::Disconnecting);
    }

    /// Паника под мьютексом не должна оставлять фазу в Connecting.
    #[test]
    fn armed_guard_survives_poisoned_mutex() {
        let inner = state_in_phase(VpnPhase::Connecting);
        let poisoner = Arc::clone(&inner);
        let _ = std::thread::spawn(move || {
            let _held = poisoner.lock().expect("lock");
            panic!("отравляем мьютекс");
        })
        .join();
        assert!(inner.is_poisoned());
        {
            let mut guard = ConnectingPhaseGuard::new(&inner);
            guard.arm();
        }
        assert_eq!(phase_of(&inner), VpnPhase::Idle);
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn connect_inner(state: &AppState, app: &AppHandle) -> Result<(), String> {
    {
        let g = lock_inner(&state.inner);
        if g.vpn.is_some() && g.phase == VpnPhase::Connected {
            drop(g);
            disconnect_inner(state, app, true);
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    // Охрану создаём до захвата мьютекса: её Drop сам лочит state.inner, поэтому
    // создание внутри блока с живым MutexGuard дало бы самоблокировку.
    let mut phase_guard = ConnectingPhaseGuard::new(&state.inner);

    let (cfg, saved_backup, connect_token) = {
        // Serialize with `save_config_cmd` / imports, but never hold `Inner` across
        // the disk write: the UI polls state on every tick.
        let _io = config_io_guard();
        let mut g = lock_inner(&state.inner);
        match g.phase {
            VpnPhase::Connecting => {
                return Err("Подключение уже выполняется.".into());
            }
            VpnPhase::Disconnecting => {
                return Err("Дождитесь завершения отключения.".into());
            }
            _ => {}
        }
        g.phase = VpnPhase::Connecting;
        g.connect_token = g.connect_token.wrapping_add(1);
        let connect_token = g.connect_token;
        // Дальше любой выход с ошибкой обязан вернуть фазу в Idle — это делает Drop охраны.
        phase_guard.arm();
        g.last_error = None;
        // Stale identity from a tunnel that died while phase was already Idle.
        if g.vpn.is_none() {
            g.tunnel_server = None;
        }
        bump_epoch(&mut g);

        if !g.cfg.can_connect() {
            warn!(target: "bibavpn_desktop", "подключение: не заполнены сервер/токен или biba://");
            return Err(
                "Укажите сервер и токен или ключ biba:// и passphrase (как в приложении Android)."
                    .into(),
            );
        }

        let cfg = g.cfg.clone();
        let saved_backup = g.proxy_backup.clone();
        drop(g);
        persist_cfg(app, &cfg)?;
        (cfg, saved_backup, connect_token)
    };

    // Снимок системного прокси — вне Mutex: на macOS это `networksetup` × 4 на каждый
    // сетевой сервис, на Linux — пачка `gsettings`. Под локом это держало `Inner`
    // секундами, и главный поток (синхронные команды) замирал вместе с окном.
    // Фаза уже Connecting, так что второй connect сюда не пройдёт.
    let backup = match saved_backup {
        Some(saved) => saved,
        None => read_backup().map_err(|e| e.to_string())?,
    };

    let http_port = cfg.local_http_port;
    let socks_port = if cfg.local_socks_port == 0 {
        http_port.saturating_add(1)
    } else {
        cfg.local_socks_port
    };
    if socks_port == http_port {
        warn!(target: "bibavpn_desktop", "подключение: совпадают порты HTTP и SOCKS");
        return Err(
            "Порт SOCKS5 должен отличаться от HTTP (или оставьте SOCKS = 0 для HTTP+1).".into(),
        );
    }
    let http_bind = format!("127.0.0.1:{http_port}");
    let socks_bind = format!("127.0.0.1:{socks_port}");

    // Same contract as Android: `start_config_json` / system-proxy ignore-hosts read the
    // in-memory preset cache. Prefetch is racy; a cold cache silently disables split-tunnel.
    let _ = bypass_domains::ensure_loaded(false);

    let json = cfg.start_config_json()?;
    let opts =
        local_client_options_from_json_str_with_binds(&json, socks_bind, Some(http_bind.clone()))
            .map_err(|e| format!("{e:#}"))?;
    let remote_label = format!("{}:{}", opts.server_host, opts.server_port);

    let (socks_tx, socks_rx) = std::sync::mpsc::channel::<()>();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let join = state.rt.spawn(async move {
        let out = bibavpn::local_client::run_local_client(opts, shutdown_rx, Some(socks_tx)).await;
        match &out {
            Ok(()) => info!(target: "bibavpn_desktop", "VPN-клиент (bibavpn) завершился"),
            Err(e) => error!(target: "bibavpn_desktop", "VPN-клиент (bibavpn): {e:#}"),
        }
        out
    });

    match socks_rx.recv_timeout(Duration::from_secs(45)) {
        Ok(()) => {
            info!(
                target: "bibavpn_desktop",
                "локальный прокси и удалённый туннель готовы, можно применять системный прокси"
            );
        }
        Err(RecvTimeoutError::Timeout) => {
            warn!(
                target: "bibavpn_desktop",
                "таймаут 45 с: локальный прокси или удалённый туннель не поднялись, отмена подключения"
            );
            let _ = shutdown_tx.send(true);
            match block_on_rt(&state.rt, join) {
                Ok(Ok(())) => {}
                Ok(Err(e)) => error!(target: "bibavpn_desktop", "клиент после таймаута: {e:#}"),
                Err(e) => error!(target: "bibavpn_desktop", "join клиента: {e}"),
            }
            return Err(
                "Подключение не завершилось за 45 с (TLS/WSS к серверу или локальный прокси). Смотрите лог в папке BibaVPN/logs.".into(),
            );
        }
        Err(RecvTimeoutError::Disconnected) => {
            let msg = match block_on_rt(&state.rt, join) {
                Ok(Ok(())) => {
                    "Клиент завершился до готовности прокси (проверьте TLS pin, SNI, token, PSK)."
                        .to_string()
                }
                Ok(Err(e)) => format!("{e:#}"),
                Err(e) => format!("join: {e}"),
            };
            error!(
                target: "bibavpn_desktop",
                "SOCKS не стартовал (канал закрыт): {msg}"
            );
            return Err(msg);
        }
    }

    let http_hp = format!("127.0.0.1:{http_port}");
    let socks_hp = format!("127.0.0.1:{socks_port}");
    let split_hosts = cfg
        .active_profile()
        .map(split_tunnel::bypass_domains_for_profile)
        .unwrap_or_default();
    info!(
        target: "bibavpn_desktop",
        split_bypass = split_hosts.len(),
        "split-tunnel domains for system proxy / local HTTP CONNECT"
    );
    #[cfg(windows)]
    let prior_proxy_override = match backup.override_val.as_deref() {
        Some(s) if !s.is_empty() => Some(s),
        _ => None,
    };
    #[cfg(windows)]
    let proxy_res = apply_proxy(&http_hp, &socks_hp, prior_proxy_override, &split_hosts);
    #[cfg(target_os = "macos")]
    let proxy_res = apply_proxy(&http_hp, &socks_hp, None, &split_hosts, &backup);
    #[cfg(not(any(windows, target_os = "macos")))]
    let proxy_res = apply_proxy(&http_hp, &socks_hp, None, &split_hosts);
    if let Err(e) = proxy_res {
        warn!(target: "bibavpn_desktop", "системный прокси: {e}");
        let _ = shutdown_tx.send(true);
        let _ = block_on_rt(&state.rt, join);
        return Err(format!("Системный прокси: {e}"));
    }

    info!(
        target: "bibavpn_desktop",
        remote = %remote_label,
        http = %http_hp,
        socks = %socks_hp,
        "VPN включён, локальный прокси и системные настройки применены"
    );
    // A user disconnect (or a newer connect) can land while the client was starting
    // and the proxy was being applied. Publish the tunnel only if this attempt still
    // owns the phase; otherwise undo the proxy instead of reviving a cancelled session.
    let mut pending_vpn = Some(ActiveVpn {
        shutdown: shutdown_tx,
        join,
    });
    let mut backup = Some(backup);
    let installed = {
        let mut g = lock_inner(&state.inner);
        if can_install_connection(g.phase, g.connect_token, connect_token) {
            g.proxy_backup = backup.take();
            g.vpn = pending_vpn.take();
            g.tunnel_server = Some(remote_label);
            bump_epoch(&mut g);
            g.phase = VpnPhase::Connected;
            // Туннель снова живой: авто-восстановление завершено.
            g.recovery_pending = false;
            // Фаза доведена до Connected — сбрасывать в Idle на выходе больше не нужно.
            phase_guard.disarm();
            true
        } else {
            false
        }
    };
    if !installed {
        // Another connect owns the state now (phase = Connecting): leave the system
        // proxy to it. Only an explicit disconnect (Idle/Disconnecting/Connected)
        // means our proxy must be rolled back.
        let user_cancelled = lock_inner(&state.inner).phase != VpnPhase::Connecting;
        warn!(
            target: "bibavpn_desktop",
            "подключение отменено более новым действием пользователя — останавливаем клиент"
        );
        if let Some(vpn) = pending_vpn.take() {
            vpn.stop(&state.rt);
        }
        if user_cancelled {
            if let Some(e) = restore_proxy_blocking(backup) {
                warn!(target: "bibavpn_desktop", "{e}");
            }
        }
        return Err("Подключение отменено: VPN отключён пользователем.".into());
    }
    let tray_cfg = lock_inner(&state.inner).cfg.clone();
    // Не под `Inner`: см. фазу 3 в `disconnect_inner` — tray API ждёт главный поток.
    sync_tray_tooltip_i18n(app, true, &tray_cfg);
    Ok(())
}

#[cfg(target_os = "android")]
fn connect_inner(state: &AppState, app: &AppHandle) -> Result<(), String> {
    if android_vpn::tunnel_is_active(app).unwrap_or(false) {
        match lock_inner(&state.inner).phase {
            VpnPhase::Connecting => return Err("Подключение уже выполняется.".into()),
            // A new connect may queue behind the already requested native stop.
            VpnPhase::Disconnecting => {}
            _ => return Ok(()),
        }
    }

    // Вне мьютекса: JNI-вызов в Kotlin.
    let _ = android_vpn::clear_last_connect_error(app);

    let mut phase_guard = ConnectingPhaseGuard::new(&state.inner);
    let (cfg, connect_token) = {
        // Serialize with `save_config_cmd`, but keep `Inner` free while writing:
        // on Android the same lock feeds state polling and the connect JNI wait.
        let _io = config_io_guard();
        let mut g = lock_inner(&state.inner);
        match g.phase {
            VpnPhase::Connecting => {
                return Err("Подключение уже выполняется.".into());
            }
            _ => {}
        }
        g.phase = VpnPhase::Connecting;
        g.connect_token = g.connect_token.wrapping_add(1);
        let connect_token = g.connect_token;
        phase_guard.arm();
        g.last_error = None;
        // Не оставляем метку прошлой (уже упавшей) сессии, пока новый connect не готов.
        g.tunnel_server = None;
        bump_epoch(&mut g);

        if !g.cfg.can_connect() {
            warn!(target: "bibavpn_desktop", "подключение: не заполнены сервер/токен или biba://");
            return Err(
                "Укажите сервер и токен или ключ biba:// и passphrase (как в приложении Android)."
                    .into(),
            );
        }

        let cfg = g.cfg.clone();
        drop(g);
        persist_cfg(app, &cfg)?;
        (cfg, connect_token)
    };

    // Холодный кэш пресетов уходит в сеть (ureq; DNS без таймаута) — только без `Inner`,
    // иначе на нём висели бы все команды, включая синхронные на JS-потоке WebView.
    let json = start_json_with_bypass_cache(&cfg)?;
    let (split_tunnel_enabled, packages, domains, battery) = match cfg.active_profile() {
        Some(p) => (
            p.split_tunnel_enabled,
            split_tunnel::android_split_packages_for_profile(p),
            split_tunnel::android_split_domains_for_profile(p),
            p.android_screen_off_battery_saver,
        ),
        None => (false, Vec::new(), Vec::new(), false),
    };
    let remote_label = mobile_session_label(&cfg);

    android_vpn::request_connect(
        app,
        &json,
        split_tunnel_enabled,
        &packages,
        &domains,
        battery,
    )
    .map_err(|code| map_android_jni_connect_error(&code))?;

    // Трея на Android нет, поэтому и прежний JNI-раундтрип `tunnel_is_active`
    // ради подсказки трея здесь не нужен.
    let mut g = lock_inner(&state.inner);
    if !can_install_connection(g.phase, g.connect_token, connect_token) {
        // A disconnect may have run while the service was starting (and found
        // nothing to stop yet). Stop what we just started, unless a newer connect
        // has already taken over.
        let user_cancelled = g.phase != VpnPhase::Connecting;
        drop(g);
        if user_cancelled {
            let _ = android_vpn::request_disconnect(app);
        }
        return Err("Подключение отменено: VPN отключён пользователем.".into());
    }
    g.tunnel_server = Some(remote_label);
    // Android only queued the service; the first active tunnel probe completes
    // the Connecting -> Connected transition.
    bump_epoch(&mut g);
    phase_guard.disarm();
    Ok(())
}

#[cfg(target_os = "ios")]
fn connect_inner(state: &AppState, app: &AppHandle) -> Result<(), String> {
    if ios_vpn::tunnel_is_active(app).unwrap_or(false) {
        disconnect_inner(state, app, true);
        std::thread::sleep(Duration::from_millis(300));
    }

    let mut phase_guard = ConnectingPhaseGuard::new(&state.inner);
    let (cfg, connect_token) = {
        let _io = config_io_guard();
        let mut g = lock_inner(&state.inner);
        match g.phase {
            VpnPhase::Connecting => {
                return Err("Подключение уже выполняется.".into());
            }
            VpnPhase::Disconnecting => {
                return Err("Дождитесь завершения отключения.".into());
            }
            _ => {}
        }
        g.phase = VpnPhase::Connecting;
        g.connect_token = g.connect_token.wrapping_add(1);
        let connect_token = g.connect_token;
        phase_guard.arm();
        g.last_error = None;
        g.tunnel_server = None;
        bump_epoch(&mut g);

        if !g.cfg.can_connect() {
            warn!(target: "bibavpn_desktop", "подключение: не заполнены сервер/токен или biba://");
            return Err(
                "Укажите сервер и токен или ключ biba:// и passphrase (как в приложении Android)."
                    .into(),
            );
        }

        let cfg = g.cfg.clone();
        drop(g);
        persist_cfg(app, &cfg)?;
        (cfg, connect_token)
    };

    // Как на Android: возможный сетевой запрос за пресетами — без `Inner`.
    let json = start_json_with_bypass_cache(&cfg)?;
    let json = inject_mobile_tunnel_session_json(&json)?;
    let remote_label = mobile_session_label(&cfg);

    ios_vpn::request_connect(app, &json)?;

    // Трея на iOS нет: прежний `tunnel_is_active` (таймаут до 18 с) ради подсказки трея убран.
    let mut g = lock_inner(&state.inner);
    if !can_install_connection(g.phase, g.connect_token, connect_token) {
        // Disconnect raced the NetworkExtension start: stop what we just started
        // unless a newer connect owns the phase.
        let user_cancelled = g.phase != VpnPhase::Connecting;
        drop(g);
        if user_cancelled {
            let _ = ios_vpn::request_disconnect(app);
        }
        return Err("Подключение отменено: VPN отключён пользователем.".into());
    }
    g.tunnel_server = Some(remote_label);
    g.phase = VpnPhase::Connected;
    bump_epoch(&mut g);
    phase_guard.disarm();
    Ok(())
}

// Все команды ниже — `async`. Синхронная `#[tauri::command] fn` исполняется прямо в
// IPC-обработчике: на десктопе это главный поток (окно и трей), на Android — JavaBridge,
// на котором стоит синхронный `window.ipc.postMessage` страницы (весь JS WebView ждёт).
// Любое ожидание `Inner` в такой команде замораживало интерфейс.

#[tauri::command]
#[cfg(target_os = "android")]
async fn pick_installed_package_cmd(app: AppHandle) -> Result<Option<String>, String> {
    // Ждёт выбор пользователя до 60 с — только на blocking-пуле.
    tauri::async_runtime::spawn_blocking(move || android_vpn::pick_installed_package(&app))
        .await
        .map_err(|e| format!("pick package task: {e}"))?
}

#[tauri::command]
#[cfg(not(target_os = "android"))]
async fn pick_installed_package_cmd() -> Result<Option<String>, String> {
    Err("Выбор приложения доступен только на Android.".into())
}

#[tauri::command]
async fn measure_server_rtt_cmd(state: State<'_, AppState>) -> Result<Option<u32>, String> {
    let (mesh_endpoint, target) = {
        let g = lock_inner(&state.inner);
        let Some(p) = g.cfg.active_profile() else {
            return Ok(None);
        };
        if p.yb_mesh_enabled {
            (Some(p.yb_mesh_endpoint.clone()), None)
        } else {
            let server = p.server.trim();
            if server.is_empty() {
                return Ok(None);
            }
            (None, parse_server_tcp_target(server))
        }
    };
    if let Some(endpoint) = mesh_endpoint {
        return Ok(bibavpn::yb_mesh::active_mesh_rtt(&endpoint).await);
    }
    let Some((host, port)) = target else {
        return Ok(None);
    };
    tauri::async_runtime::spawn_blocking(move || measure_tcp_connect_rtt_ms(&host, port))
        .await
        .map_err(|e| format!("RTT task: {e}"))
}

#[tauri::command]
async fn swap_mesh_peer(state: State<'_, AppState>, app: AppHandle) -> Result<bibavpn::yb_mesh::MeshPeerSwapResult, String> {
    peer_swap::run(state.inner().clone(), app).await
}

#[tauri::command]
async fn get_state(state: State<'_, AppState>, app: AppHandle) -> Result<StateSnapshot, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || snapshot_from_state(&app, &state))
        .await
        .map_err(|e| format!("state task: {e}"))
}

#[tauri::command]
async fn get_tunnel_status_cmd(
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<TunnelStatus, String> {
    #[cfg(target_os = "android")]
    {
        let _ = state;
        let status = tauri::async_runtime::spawn_blocking(move || {
            let st = android_vpn::tunnel_status(&app)?;
            let error = if st.active {
                None
            } else {
                st.connect_error
                    .as_deref()
                    .map(map_android_jni_connect_error)
                    .filter(|s| !s.is_empty())
            };
            Ok::<_, String>(TunnelStatus {
                connected: st.active,
                vpn_session_uptime_secs: st.active.then_some(st.elapsed_ms / 1000),
                error,
            })
        })
        .await
        .map_err(|e| format!("tunnel status task: {e}"))??;
        return Ok(status);
    }

    #[cfg(target_os = "ios")]
    {
        let _ = state;
        let status = tauri::async_runtime::spawn_blocking(move || {
            let connected = ios_vpn::tunnel_is_active(&app).unwrap_or(false);
            let vpn_session_uptime_secs = if connected {
                Some(ios_vpn::tunnel_session_elapsed_ms(&app).unwrap_or(0) / 1000)
            } else {
                None
            };
            TunnelStatus {
                connected,
                vpn_session_uptime_secs,
                error: None,
            }
        })
        .await
        .map_err(|e| format!("tunnel status task: {e}"))?;
        return Ok(status);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let _ = app;
        let state = state.inner().clone();
        tauri::async_runtime::spawn_blocking(move || {
            let g = lock_inner(&state.inner);
            TunnelStatus {
                connected: g.vpn.is_some(),
                vpn_session_uptime_secs: None,
                error: None,
            }
        })
        .await
        .map_err(|e| format!("tunnel status task: {e}"))
    }
}

#[tauri::command]
async fn get_edit_config(state: State<'_, AppState>) -> Result<SavedConfig, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || lock_inner(&state.inner).cfg.clone())
        .await
        .map_err(|e| format!("edit config task: {e}"))
}

#[tauri::command]
async fn get_profile_checks_cmd(state: State<'_, AppState>) -> Result<profile_checks::ProfileChecks, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = lock_inner(&state.inner).cfg.clone();
        profile_checks::snapshot(&cfg)
    }).await.map_err(|e| format!("profile checks snapshot: {e}"))
}

#[tauri::command]
async fn check_all_profiles_cmd(state: State<'_, AppState>, app: AppHandle) -> Result<profile_checks::ProfileChecks, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || profile_checks::start(state, app))
        .await.map_err(|e| format!("profile checks start: {e}"))?
}

#[tauri::command]
async fn cancel_profile_checks_cmd(app: AppHandle) -> profile_checks::ProfileChecks {
    profile_checks::cancel(&app)
}

#[tauri::command]
async fn save_config_cmd(
    cfg: serde_json::Value,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<StateSnapshot, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (locale_changed, cfg_for_tray) = {
            let _io = config_io_guard();
            profile_checks::ensure_idle()?;
            let (locale_changed, cfg_to_persist) = {
                let mut g = lock_inner(&state.inner);
                let old_locale = g.cfg.ui_locale.clone();
                g.cfg = merge_saved_config(&g.cfg, &cfg)?;
                normalize_loaded(&mut g.cfg);
                let locale_changed = old_locale != g.cfg.ui_locale;
                bump_epoch(&mut g);
                (locale_changed, g.cfg.clone())
            };
            // Disk write outside `Inner` (under the IO lock, so it stays ordered
            // with connect/import/reconnect writes).
            persist_cfg(&app, &cfg_to_persist)?;
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            let cfg_for_tray = cfg_to_persist;
            #[cfg(any(target_os = "android", target_os = "ios"))]
            let cfg_for_tray = SavedConfig::default();
            (locale_changed, cfg_for_tray)
        };
        let snap = snapshot_from_state(&app, &state);
        let connected = snap.connected;
        let _ = app.emit("vpn-state", &snap);
        if locale_changed {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if let Err(e) = apply_tray_menu_locale(&app, &cfg_for_tray, connected) {
                warn!(target: "bibavpn_desktop", "обновление меню трея: {e}");
            }
        }
        Ok(snap)
    })
    .await
    .map_err(|e| format!("save config task: {e}"))?
}

#[tauri::command]
async fn connect_cmd(state: State<'_, AppState>, app: AppHandle) -> Result<StateSnapshot, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        if let Err(e) = connect_inner(&state, &app) {
            let mut g = lock_inner(&state.inner);
            g.last_error = Some(e.clone());
            bump_epoch(&mut g);
            drop(g);
            let snap = snapshot_from_state(&app, &state);
            let _ = app.emit("vpn-state", &snap);
            return Err(e);
        }
        let snap = snapshot_from_state(&app, &state);
        let _ = app.emit("vpn-state", &snap);
        Ok(snap)
    })
    .await
    .map_err(|e| format!("connect task: {e}"))?
}

#[tauri::command]
async fn disconnect_cmd(
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<StateSnapshot, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        disconnect_inner(&state, &app, true);
        let snap = snapshot_from_state(&app, &state);
        let _ = app.emit("vpn-state", &snap);
        Ok(snap)
    })
    .await
    .map_err(|e| format!("disconnect task: {e}"))?
}

#[tauri::command]
async fn apply_invite_cmd(
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<StateSnapshot, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let result = {
            // Decode the invite (passphrase KDF) and write the file outside `Inner`;
            // the IO lock keeps this ordered with `save_config_cmd`.
            let _io = config_io_guard();
            profile_checks::ensure_idle()?;
            let mut cfg = lock_inner(&state.inner).cfg.clone();
            match apply_invite_to_cfg(&mut cfg) {
                Ok(()) => {
                    persist_cfg(&app, &cfg)?;
                    let mut g = lock_inner(&state.inner);
                    g.cfg = cfg;
                    g.last_error = None;
                    bump_epoch(&mut g);
                    Ok(())
                }
                Err(e) => {
                    let mut g = lock_inner(&state.inner);
                    g.last_error = Some(e.clone());
                    bump_epoch(&mut g);
                    Err(e)
                }
            }
        };
        let snap = snapshot_from_state(&app, &state);
        let _ = app.emit("vpn-state", &snap);
        result.map(|()| snap)
    })
    .await
    .map_err(|e| format!("apply invite task: {e}"))?
}

#[tauri::command]
async fn open_control_plane_refresh_cmd(
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<StateSnapshot, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let url = {
            let g = lock_inner(&state.inner);
            let p = g
                .cfg
                .active_profile()
                .ok_or_else(|| "Нет активного профиля.".to_string())?;
            let base = p.control_plane_base_url.trim();
            let inst = p.control_plane_instance_id;
            if base.is_empty() || inst == 0 {
                return Err(
                    "Профиль не привязан к control plane. Откройте конфиг из веб-кабинета.".into(),
                );
            }
            format!("{base}/me/instances/{inst}/open")
        };
        open_portal_url(&url)?;
        Ok(snapshot_from_state(&app, &state))
    })
    .await
    .map_err(|e| format!("control plane refresh task: {e}"))?
}

fn open_portal_url(url: &str) -> Result<(), String> {
    // `url` is built from the control-plane base URL (config / web cabinet), i.e.
    // partly external input. Refuse anything that isn't a plain http(s) URL before
    // handing it to a launcher. On Windows `cmd /C start` would otherwise treat
    // shell metacharacters (& | < > ^ %) in the URL as commands; on macOS/Linux a
    // leading '-' could be parsed as a flag by `open`/`xdg-open`.
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("Недопустимый URL веб-кабинета.".into());
    }
    if url.len() > 2048
        || url.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '&' | '|' | '<' | '>' | '^' | '"' | '\'' | '%' | '`')
        })
    {
        return Err("Недопустимый URL веб-кабинета.".into());
    }
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        // Android: rely on VIEW intent via plugin when available; fallback to log.
        let _ = url;
        return Err("Откройте веб-кабинет в браузере и нажмите «Открыть в BibaVPN».".into());
    }
    #[cfg(target_os = "ios")]
    {
        let _ = url;
        return Err("Откройте веб-кабинет в браузере и нажмите «Open in BibaVPN».".into());
    }
    #[cfg(windows)]
    {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(all(
        unix,
        not(any(target_os = "android", target_os = "ios", target_os = "macos"))
    ))]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
}

#[tauri::command]
async fn clear_error_cmd(
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<StateSnapshot, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        {
            let mut g = lock_inner(&state.inner);
            g.last_error = None;
            bump_epoch(&mut g);
        }
        #[cfg(target_os = "android")]
        let _ = android_vpn::clear_last_connect_error(&app);
        let snap = snapshot_from_state(&app, &state);
        let _ = app.emit("vpn-state", &snap);
        Ok(snap)
    })
    .await
    .map_err(|e| format!("clear error task: {e}"))?
}

#[tauri::command]
async fn get_pending_import(
    state: State<'_, AppState>,
) -> Result<Option<PendingImportView>, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        lock_inner(&state.inner)
            .pending_import
            .as_ref()
            .map(|p| pending_import_view(&p.origin, &p.payload))
    })
    .await
    .map_err(|e| format!("pending import task: {e}"))
}

#[tauri::command]
async fn confirm_pending_import_cmd(
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<StateSnapshot, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        apply_pending_import(&state, &app)?;
        Ok(snapshot_from_state(&app, &state))
    })
    .await
    .map_err(|e| format!("confirm import task: {e}"))?
}

#[tauri::command]
async fn cancel_pending_import_cmd(state: State<'_, AppState>) -> Result<(), String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || cancel_pending_import_inner(&state))
        .await
        .map_err(|e| format!("cancel import task: {e}"))
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct BypassPresetsResponse {
    presets: Vec<bypass_domains::BypassPresetInfo>,
    configured: bool,
    error: Option<String>,
}

#[tauri::command]
async fn get_bypass_presets_cmd(refresh: bool) -> BypassPresetsResponse {
    const FETCH_TIMEOUT: Duration = Duration::from_secs(bypass_domains::HTTP_TIMEOUT_SECS + 1);

    let task = tauri::async_runtime::spawn_blocking(move || {
        let configured = bypass_domains::bypass_source_configured();
        match bypass_domains::ensure_loaded(refresh) {
            Ok(presets) => {
                let error = if configured && presets.is_empty() {
                    Some("Списки обхода недоступны (таймаут 2 с или ошибка сети)".into())
                } else {
                    None
                };
                BypassPresetsResponse {
                    presets,
                    configured,
                    error,
                }
            }
            Err(e) => BypassPresetsResponse {
                presets: bypass_domains::cached_presets_or_empty(),
                configured,
                error: Some(e),
            },
        }
    });

    match tokio::time::timeout(FETCH_TIMEOUT, task).await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => BypassPresetsResponse {
            presets: bypass_domains::cached_presets_or_empty(),
            configured: bypass_domains::bypass_source_configured(),
            error: Some(format!("bypass presets task: {e}")),
        },
        Err(_) => BypassPresetsResponse {
            presets: bypass_domains::cached_presets_or_empty(),
            configured: bypass_domains::bypass_source_configured(),
            error: Some("Таймаут загрузки списков обхода (2 с)".into()),
        },
    }
}

fn prefetch_bypass_domains() {
    std::thread::spawn(|| {
        if !bypass_domains::bypass_source_configured() {
            return;
        }
        let _ = bypass_domains::ensure_loaded(false);
        if bypass_domains::cached_presets_or_empty().is_empty() {
            bypass_domains::background_refresh_full();
        }
    });
}

#[cfg(unix)]
fn unix_ignore_shell_signals() {
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn tray_icon() -> tauri::image::Image<'static> {
    include_image!("icons/32x32.png")
}

/// Desktop + mobile entry (Tauri Android / iOS use the `cdylib` after `tauri android/ios init`).
#[cfg_attr(
    any(target_os = "android", target_os = "ios"),
    tauri::mobile_entry_point
)]
pub fn run() -> anyhow::Result<()> {
    let _log_dir = logging::init();
    std::panic::set_hook(Box::new(|info| {
        error!(target: "bibavpn_desktop", "panic: {info}");
        eprintln!("BibaVPN panic: {info}");
    }));

    install_ring_crypto();
    #[cfg(unix)]
    unix_ignore_shell_signals();
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    process_limits::init_process_limits();

    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?,
    );

    let mut cfg = load_config_disk();
    normalize_loaded(&mut cfg);

    let state = AppState {
        rt: rt.clone(),
        inner: Arc::new(Mutex::new(Inner {
            cfg,
            proxy_backup: None,
            vpn: None,
            tunnel_server: None,
            last_error: None,
            phase: VpnPhase::Idle,
            recovery_pending: false,
            pending_import: None,
            epoch: 0,
            connect_token: 0,
        })),
    };

    let mut builder = tauri::Builder::default();

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        // Windows/Linux: deep links spawn a second process unless we dedupe here.
        // The deep-link feature forwards argv to the running instance's on_open_url handler.
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            show_main_window(app);
        }));
    }

    builder = builder.plugin(tauri_plugin_deep_link::init()).manage(state);

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        builder = builder
            .on_window_event(|window, event| {
                if window.label() == "main" {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
            })
            .setup(move |app| {
                // If a previous run crashed while connected, the system proxy may
                // still point at our now-dead local listener, leaving the user
                // without working internet. Clear any residual BibaVPN proxy at
                // startup (restore() otherwise only runs on a clean exit).
                #[cfg(windows)]
                {
                    if let Err(e) = crate::proxy_win::disable_if_residual_biba_proxy() {
                        warn!(target: "bibavpn_desktop", "очистка остаточного прокси при старте: {e}");
                    }
                }
                let tray_cfg = app
                    .state::<AppState>()
                    .inner
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .cfg
                    .clone();
                let lang = resolved_tray_lang(&tray_cfg);
                let menu = build_tray_menu(&app.handle(), lang)?;
                let ts = tray_strings(lang);

                let icon = tray_icon();
                let _tray = TrayIconBuilder::with_id("main-tray")
                    .tooltip(ts.tip_disconnected)
                    .icon(icon)
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(move |app, event| match event.id.as_ref() {
                        "show" => show_main_window(app),
                        "quit" => {
                            // Teardown делает единственный обработчик `RunEvent::Exit`:
                            // `AppHandle::exit` гарантированно доставляет
                            // `ExitRequested` + `Exit`. Раньше `disconnect_inner`
                            // вызывался и здесь, и там — прокси восстанавливался
                            // дважды, причём второй проход шёл уже без снимка
                            // настроек (`proxy_backup` забран первым) и вслепую
                            // дёргал `gsettings` / `networksetup` ещё раз.
                            app.exit(0);
                        }
                        "on" => spawn_tray_connect(
                            Clone::clone(&*app.state::<AppState>()),
                            app.clone(),
                        ),
                        "off" => spawn_tray_disconnect(
                            Clone::clone(&*app.state::<AppState>()),
                            app.clone(),
                        ),
                        "logs" => {
                            if let Some(dir) = logging::logs_directory() {
                                logging::open_in_file_manager(dir);
                            } else {
                                warn!(target: "bibavpn_desktop", "каталог логов недоступен");
                            }
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(move |tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            show_main_window(tray.app_handle());
                        }
                    })
                    .build(app)?;

                spawn_tunnel_recovery_watch(
                    app.handle().clone(),
                    Clone::clone(&*app.state::<AppState>()),
                );
                prefetch_bypass_domains();
                install_deep_link_handler(app.handle(), Clone::clone(&*app.state::<AppState>()));
                Ok(())
            });
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        builder = builder.setup(|app| {
            install_deep_link_handler(app.handle(), Clone::clone(&*app.state::<AppState>()));
            let handle = app.handle().clone();
            match mobile_config_json_path(&handle) {
                Ok(path) => {
                    let mut cfg = load_config_from_path(&path);
                    normalize_loaded(&mut cfg);
                    let state = Clone::clone(&*app.state::<AppState>());
                    {
                        let mut inner = lock_inner(&state.inner);
                        inner.cfg = cfg;
                    }
                    // Never run the mobile JNI probe from `setup`: on Android the first
                    // bridge lookup hops to the main looper, i.e. the thread currently
                    // running setup, stalling window creation. Emit from a helper.
                    let emit_handle = handle.clone();
                    std::thread::spawn(move || {
                        let snap = snapshot_from_state(&emit_handle, &state);
                        let _ = emit_handle.emit("vpn-state", &snap);
                    });
                }
                Err(e) => {
                    warn!(target: "bibavpn_desktop", "mobile config path: {e}");
                }
            }
            prefetch_bypass_domains();
            Ok(())
        });
    }

    let app = builder
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_tunnel_status_cmd,
            get_edit_config,
            measure_server_rtt_cmd,
            swap_mesh_peer,
            get_profile_checks_cmd,
            check_all_profiles_cmd,
            cancel_profile_checks_cmd,
            pick_installed_package_cmd,
            save_config_cmd,
            connect_cmd,
            disconnect_cmd,
            apply_invite_cmd,
            clear_error_cmd,
            get_pending_import,
            confirm_pending_import_cmd,
            cancel_pending_import_cmd,
            open_control_plane_refresh_cmd,
            get_bypass_presets_cmd,
        ])
        .build(tauri::generate_context!())?;

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            // Единственная точка teardown на выходе, и она обязана быть
            // синхронной: процесс умирает сразу после возврата, а системный
            // прокси надо успеть вернуть — иначе пользователь останется без
            // интернета. Отсюда же и цена выхода (восстановление прокси плюс
            // до 5 с на остановку клиента), поэтому дублировать её из трея
            // нельзя.
            let st = app_handle.state::<AppState>();
            #[cfg(target_os = "android")]
            {
                // `disconnect_inner` → `request_disconnect` posts to the Android main
                // looper and waits. This callback already runs on that looper, so a
                // synchronous call would block the only thread able to run it (a 30 s
                // ANR on exit). Hand it to a helper instead.
                let state = Clone::clone(&*st);
                let app = app_handle.clone();
                std::thread::spawn(move || disconnect_inner(&state, &app, true));
            }
            #[cfg(not(target_os = "android"))]
            disconnect_inner(&*st, app_handle, true);
        }
    });

    Ok(())
}

#[cfg(test)]
mod deeplink_tests {
    use super::{
        allowed_origins_for_import, cancel_pending_import_inner, parse_import_deeplink,
        pending_import_view, AppState, Inner, PendingControlPlaneImport, SavedConfig, VpnPhase,
    };
    use crate::control_plane_client::{self, ImportPayload};
    use std::sync::{Arc, Mutex};

    #[test]
    fn parse_import_deeplink_ok() {
        let url = "bibavpn://import?token=abc123&base_url=https%3A%2F%2Fcp.example.com";
        let (tok, base) = parse_import_deeplink(url).expect("parse");
        assert_eq!(tok, "abc123");
        assert_eq!(base, "https://cp.example.com");
    }

    #[test]
    fn redeem_validates_before_http() {
        let allowed = vec!["https://cp.example.com".to_string()];
        let err = control_plane_client::redeem_import("http://cp.example.com", "tok", &allowed)
            .unwrap_err();
        assert!(err.contains("HTTPS"), "{err}");
    }

    #[test]
    fn pending_import_not_persisted_until_confirm() {
        let allowed = vec!["https://cp.example.com".to_string()];
        let origin = control_plane_client::validate_control_plane_base_url(
            "https://cp.example.com",
            &allowed,
        )
        .unwrap();
        let payload = ImportPayload {
            invite_uri: "biba://x".into(),
            invite_passphrase: "pw".into(),
            instance_id: 1,
            display_name: "alice".into(),
            server_name: "node".into(),
            server_public_host: "203.0.113.1".into(),
            host_port: 8443,
            expires_at: "2026-01-01".into(),
            config_version: "1".into(),
        };
        let state = AppState {
            rt: Arc::new(tokio::runtime::Runtime::new().unwrap()),
            inner: Arc::new(Mutex::new(Inner {
                cfg: SavedConfig::default(),
                proxy_backup: None,
                vpn: None,
                tunnel_server: None,
                last_error: None,
                phase: VpnPhase::Idle,
                recovery_pending: false,
                pending_import: Some(PendingControlPlaneImport {
                    origin: origin.clone(),
                    payload: payload.clone(),
                }),
                epoch: 0,
                connect_token: 0,
            })),
        };
        let cfg_before = state.inner.lock().unwrap().cfg.clone();
        assert!(cfg_before
            .active_profile()
            .is_none_or(|p| p.server.is_empty()));
        cancel_pending_import_inner(&state);
        assert!(state.inner.lock().unwrap().pending_import.is_none());
        let view = pending_import_view(&origin, &payload);
        assert_eq!(view.vpn_host, "203.0.113.1:8443");
        assert_eq!(view.control_plane_host, "cp.example.com");
    }

    #[test]
    fn allowed_origins_include_profile_base_url() {
        let mut cfg = SavedConfig::default();
        let id = cfg.profiles[0].id.clone();
        cfg.active_profile_id = id;
        if let Some(p) = cfg.active_profile_mut() {
            p.control_plane_base_url = "https://saved.example.com".into();
        }
        let origins = allowed_origins_for_import(&cfg);
        assert!(origins.iter().any(|o| o == "https://saved.example.com"));
    }
}

#[cfg(test)]
mod snapshot_assemble_tests {
    use super::{
        assemble_state_snapshot, bump_epoch, snapshot_copy_from_inner, snapshot_with_probe,
        AppState, Inner, SavedConfig, SnapshotCopy, TunnelProbe, VpnPhase,
    };
    use crate::config::{to_public_saved_config, TunnelProfile};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    fn test_state(inner: Inner) -> AppState {
        AppState {
            rt: Arc::new(tokio::runtime::Runtime::new().expect("runtime")),
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    fn secret_profile() -> TunnelProfile {
        TunnelProfile {
            id: "p-test".to_string(),
            name: "Secret".to_string(),
            server: "vpn.example.com:8443".to_string(),
            token: "super-secret-token".to_string(),
            psk: "super-secret-psk".to_string(),
            from_invite: "biba://invite-body-secret".to_string(),
            invite_passphrase: "passphrase-secret".to_string(),
            pin_cert_pem: "-----BEGIN CERTIFICATE-----SECRET-----END CERTIFICATE-----".to_string(),
            ..TunnelProfile::default()
        }
    }

    #[test]
    fn android_bootstrap_remains_pending_then_allows_retry_after_failure() {
        use super::android_phase_after_probe;
        assert_eq!(
            android_phase_after_probe(VpnPhase::Connecting, true, false, false),
            VpnPhase::Connecting
        );
        assert_eq!(
            android_phase_after_probe(VpnPhase::Connecting, true, true, false),
            VpnPhase::Connected
        );
        assert_eq!(
            android_phase_after_probe(VpnPhase::Connecting, true, false, true),
            VpnPhase::Idle
        );
        assert_eq!(
            android_phase_after_probe(VpnPhase::Connecting, false, false, true),
            VpnPhase::Connecting
        );
    }

    #[test]
    fn android_adopts_active_tunnel_after_process_restart() {
        assert_eq!(
            super::android_phase_after_probe(VpnPhase::Idle, false, true, false),
            VpnPhase::Connected
        );
    }

    #[test]
    fn android_disconnect_waits_for_native_tunnel_to_stop() {
        assert_eq!(
            super::android_phase_after_probe(VpnPhase::Disconnecting, false, true, false),
            VpnPhase::Disconnecting
        );
        assert_eq!(
            super::android_phase_after_probe(VpnPhase::Disconnecting, false, false, false),
            VpnPhase::Idle
        );
    }

    #[test]
    fn snapshots_expose_ordered_connection_phases() {
        let mut inner = Inner {
            cfg: SavedConfig::default(),
            proxy_backup: None,
            vpn: None,
            tunnel_server: None,
            last_error: None,
            phase: VpnPhase::Idle,
            recovery_pending: false,
            pending_import: None,
            epoch: 0,
            connect_token: 0,
        };
        let first = assemble_state_snapshot(&snapshot_copy_from_inner(&inner), &inner, None, false);
        assert_eq!(first.phase, "idle");
        inner.phase = VpnPhase::Connecting;
        let next = assemble_state_snapshot(&snapshot_copy_from_inner(&inner), &inner, None, false);
        assert_eq!(next.phase, "connecting");
        assert!(next.revision > first.revision);
        inner.phase = VpnPhase::Disconnecting;
        assert_eq!(
            assemble_state_snapshot(&snapshot_copy_from_inner(&inner), &inner, None, false).phase,
            "disconnecting"
        );
        inner.phase = VpnPhase::Idle;
        inner.recovery_pending = true;
        assert_eq!(
            assemble_state_snapshot(&snapshot_copy_from_inner(&inner), &inner, None, false).phase,
            "reconnecting"
        );
        inner.recovery_pending = false;
        inner.last_error = Some("failed".into());
        assert_eq!(
            assemble_state_snapshot(&snapshot_copy_from_inner(&inner), &inner, None, false).phase,
            "error"
        );
    }

    #[test]
    fn probe_sleep_does_not_hold_inner_lock() {
        let state = test_state(Inner {
            cfg: SavedConfig::default(),
            proxy_backup: None,
            vpn: None,
            tunnel_server: Some("203.0.113.1:8443".into()),
            last_error: None,
            phase: VpnPhase::Idle,
            recovery_pending: false,
            pending_import: None,
            epoch: 0,
            connect_token: 0,
        });
        let probe_started = Arc::new(AtomicBool::new(false));
        let ps = Arc::clone(&probe_started);
        let state2 = state.clone();
        let worker = std::thread::spawn(move || {
            snapshot_with_probe(
                &state,
                move || {
                    ps.store(true, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(200));
                    TunnelProbe {
                        connected: true,
                        vpn_session_uptime_secs: Some(99),
                        ..TunnelProbe::default()
                    }
                },
                false,
            )
        });
        while !probe_started.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        let lock_start = Instant::now();
        let _g = state2.inner.lock().expect("lock during probe");
        assert!(
            lock_start.elapsed() < Duration::from_millis(100),
            "Inner mutex must be free while the probe sleeps"
        );
        drop(_g);
        worker.join().expect("snapshot thread");
    }

    #[test]
    fn stale_probe_after_disconnect_is_disconnected() {
        let mut cfg = SavedConfig::default();
        cfg.profiles = vec![secret_profile()];
        cfg.active_profile_id = "p-test".to_string();
        let copy = SnapshotCopy {
            epoch: 0,
            public_cfg: to_public_saved_config(&cfg),
            display_host: "old-host".into(),
            server_subtitle: "old".into(),
            tunnel_server: Some("203.0.113.1:8443".into()),
            last_error: None,
            can_connect: true,
        };
        let stale_probe = TunnelProbe {
            connected: true,
            vpn_session_uptime_secs: Some(42),
            ..TunnelProbe::default()
        };
        let mut current = Inner {
            cfg: cfg.clone(),
            proxy_backup: None,
            vpn: None,
            tunnel_server: None,
            last_error: Some("disconnect err".into()),
            phase: VpnPhase::Idle,
            recovery_pending: false,
            pending_import: None,
            epoch: 1,
            connect_token: 0,
        };
        let snap = assemble_state_snapshot(&copy, &current, Some(stale_probe), false);
        assert!(!snap.connected);
        assert!(snap.vpn_session_uptime_secs.is_none());
        assert!(snap.tunnel_server.is_none());
        assert_eq!(snap.error.as_deref(), Some("disconnect err"));
        current.last_error = None;
        let snap2 = assemble_state_snapshot(
            &copy,
            &current,
            Some(TunnelProbe {
                connected: true,
                vpn_session_uptime_secs: Some(42),
                ..TunnelProbe::default()
            }),
            false,
        );
        assert!(!snap2.connected);
        assert!(snap2.vpn_session_uptime_secs.is_none());
    }

    #[test]
    fn stale_probe_cannot_emit_old_public_cfg_after_import() {
        let mut old_cfg = SavedConfig::default();
        old_cfg.profiles = vec![TunnelProfile {
            id: "p-old".into(),
            server: "old.example.com:8443".into(),
            ..TunnelProfile::default()
        }];
        old_cfg.active_profile_id = "p-old".into();
        let copy = snapshot_copy_from_inner(&Inner {
            cfg: old_cfg,
            proxy_backup: None,
            vpn: None,
            tunnel_server: Some("old.example.com:8443".into()),
            last_error: None,
            phase: VpnPhase::Idle,
            recovery_pending: false,
            pending_import: None,
            epoch: 0,
            connect_token: 0,
        });
        let mut new_cfg = SavedConfig::default();
        new_cfg.profiles = vec![TunnelProfile {
            id: "p-new".into(),
            server: "new.example.com:9443".into(),
            ..TunnelProfile::default()
        }];
        new_cfg.active_profile_id = "p-new".into();
        let current = Inner {
            cfg: new_cfg,
            proxy_backup: None,
            vpn: None,
            tunnel_server: Some("new.example.com:9443".into()),
            last_error: None,
            phase: VpnPhase::Idle,
            recovery_pending: false,
            pending_import: None,
            epoch: 1,
            connect_token: 0,
        };
        let snap = assemble_state_snapshot(
            &copy,
            &current,
            Some(TunnelProbe {
                connected: true,
                vpn_session_uptime_secs: Some(10),
                ..TunnelProbe::default()
            }),
            false,
        );
        assert_eq!(snap.cfg.active_profile_id, "p-new");
        assert_eq!(snap.cfg.profiles[0].server, "new.example.com:9443");
        assert!(!snap.connected);
    }

    #[test]
    fn assembled_public_cfg_omits_secrets() {
        let mut cfg = SavedConfig::default();
        cfg.profiles = vec![secret_profile()];
        cfg.active_profile_id = "p-test".to_string();
        let inner = Inner {
            cfg,
            proxy_backup: None,
            vpn: None,
            tunnel_server: Some("203.0.113.1:8443".into()),
            last_error: None,
            phase: VpnPhase::Idle,
            recovery_pending: false,
            pending_import: None,
            epoch: 0,
            connect_token: 0,
        };
        let copy = snapshot_copy_from_inner(&inner);
        let snap = assemble_state_snapshot(&copy, &inner, None, false);
        let text = serde_json::to_string(&snap.cfg).expect("serialize");
        assert!(!text.contains("super-secret-token"));
        assert!(!text.contains("super-secret-psk"));
        assert!(!text.contains("biba://"));
        assert!(!text.contains("passphrase-secret"));
        assert!(!text.contains("-----BEGIN CERTIFICATE-----SECRET-----END CERTIFICATE-----"));
        assert!(!text.contains("pinCertPem"));
        assert!(!text.contains("pin_cert_pem"));
        assert!(snap.cfg.profiles[0].has_pin_cert);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn desktop_connected_follows_vpn_handle() {
        let mut cfg = SavedConfig::default();
        cfg.profiles = vec![TunnelProfile {
            id: "p1".into(),
            server: "203.0.113.1:8443".into(),
            ..TunnelProfile::default()
        }];
        cfg.active_profile_id = "p1".into();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let join = tokio::runtime::Runtime::new()
            .expect("runtime")
            .spawn(async move {
                let _ = shutdown_rx;
                Ok::<(), anyhow::Error>(())
            });
        let inner = Inner {
            cfg,
            proxy_backup: None,
            vpn: Some(super::ActiveVpn {
                shutdown: shutdown_tx,
                join,
            }),
            tunnel_server: Some("203.0.113.1:8443".into()),
            last_error: None,
            phase: VpnPhase::Connected,
            recovery_pending: false,
            pending_import: None,
            epoch: 0,
            connect_token: 0,
        };
        let copy = snapshot_copy_from_inner(&inner);
        let snap = assemble_state_snapshot(
            &copy,
            &inner,
            Some(TunnelProbe {
                connected: false,
                ..TunnelProbe::default()
            }),
            false,
        );
        assert!(
            snap.connected,
            "desktop must ignore mobile probe and use vpn.is_some()"
        );
    }

    #[test]
    fn android_snapshot_error_timeout_is_not_success() {
        use super::android_snapshot_error;
        let err = android_snapshot_error(&None, false, Some("connect_ui_thread_timeout".into()));
        assert!(err.is_some());
        assert!(err.as_ref().unwrap().contains("Таймаут"));
        assert!(android_snapshot_error(&None, false, Some("".into())).is_none());
        assert!(android_snapshot_error(&None, false, Some("   ".into())).is_none());
    }

    #[test]
    fn bump_epoch_increments() {
        let mut inner = Inner {
            cfg: SavedConfig::default(),
            proxy_backup: None,
            vpn: None,
            tunnel_server: None,
            last_error: None,
            phase: VpnPhase::Idle,
            recovery_pending: false,
            pending_import: None,
            epoch: 0,
            connect_token: 0,
        };
        bump_epoch(&mut inner);
        assert_eq!(inner.epoch, 1);
    }
}

#[cfg(test)]
mod android_connect_error_tests {
    use super::{android_snapshot_error, map_android_jni_connect_error};

    #[test]
    fn map_android_jni_connect_error_known_codes() {
        for (code, expect_substr) in [
            ("vpn_permission_denied", "отклонено"),
            ("vpn_permission_timeout", "ожидания"),
            ("vpn_permission_ui_unavailable", "запрос"),
        ] {
            let msg = map_android_jni_connect_error(code);
            assert!(!msg.is_empty(), "code {code}");
            assert!(msg.contains(expect_substr), "code {code}: {msg}");
        }
    }

    #[test]
    fn map_android_jni_connect_error_unknown_passthrough() {
        let raw = "custom_native_start_failure";
        assert_eq!(map_android_jni_connect_error(raw), raw);
    }

    #[test]
    fn map_android_jni_connect_error_empty_is_empty() {
        assert!(map_android_jni_connect_error("").is_empty());
        assert!(map_android_jni_connect_error("   ").is_empty());
    }

    #[test]
    fn android_snapshot_error_overlay_inactive_tunnel() {
        let err = android_snapshot_error(&None, false, Some("vpn_permission_denied".into()));
        assert_eq!(err.as_deref(), Some("Разрешение VPN отклонено"));
    }

    #[test]
    fn android_snapshot_error_active_tunnel_ignores_jni() {
        let err = android_snapshot_error(&None, true, Some("vpn_tunnel_start_failed".into()));
        assert!(err.is_none());
    }

    #[test]
    fn android_snapshot_error_last_error_wins_over_jni() {
        let rust_err = Some("Rust ошибка".into());
        let err = android_snapshot_error(&rust_err, false, Some("vpn_permission_denied".into()));
        assert_eq!(err, rust_err);
    }
}

#[cfg(test)]
mod main_thread_safety_tests {
    //! Регрессии фризов, которые лечились только перезапуском приложения.

    use super::{lock_inner, Inner, SavedConfig, VpnPhase};
    use std::sync::{Arc, Mutex};

    fn source() -> String {
        include_str!("lib.rs").replace("\r\n", "\n")
    }

    /// Синхронная `#[tauri::command] fn` исполняется в IPC-обработчике: на десктопе это
    /// главный поток, на Android — JavaBridge с синхронным `postMessage` страницы.
    /// Стоило такой команде подождать `Inner`, как вставало окно (или весь JS WebView),
    /// а вместе с трей-вызовами под локом это давало вечный deadlock.
    #[test]
    fn every_ipc_command_is_async() {
        let src = source();
        let mut checked = 0;
        for chunk in src.split("#[tauri::command]\n").skip(1) {
            let decl = chunk
                .lines()
                .map(str::trim)
                .find(|l| !l.starts_with("#["))
                .unwrap_or_default();
            if decl.is_empty() || decl.starts_with("//") {
                continue;
            }
            assert!(
                decl.starts_with("async fn ") || decl.starts_with("pub async fn "),
                "IPC command must be async (runs off the main/JavaBridge thread): {decl}"
            );
            checked += 1;
        }
        assert!(
            checked >= 15,
            "expected to find the command set, checked {checked}"
        );
    }

    /// Tray API (`set_tooltip`, `set_menu`) блокируется до выполнения на главном потоке.
    /// Под `Inner` это взаимная блокировка с любой командой, ждущей `Inner` на главном потоке.
    #[test]
    fn tray_is_never_touched_while_inner_is_locked() {
        let src = source();
        for (i, line) in src.lines().enumerate() {
            let l = line.trim();
            if l.starts_with("sync_tray_tooltip_i18n(") || l.starts_with("apply_tray_menu_locale(")
            {
                assert!(
                    !l.contains("&g."),
                    "line {}: tray update must use a copy taken before dropping the Inner guard: {l}",
                    i + 1
                );
            }
        }
    }

    #[test]
    fn mobile_session_label_matches_manual_profile_server() {
        use crate::config::TunnelProfile;
        let mut cfg = SavedConfig::default();
        cfg.profiles = vec![TunnelProfile {
            id: "p1".into(),
            server: " vpn.example.com:8443 ".into(),
            sni: "cdn.example.com".into(),
            ..TunnelProfile::default()
        }];
        cfg.active_profile_id = "p1".into();
        // Ровно то, с чем UI сравнивает `tunnelServer` (после trim).
        assert_eq!(super::mobile_session_label(&cfg), "vpn.example.com:8443");

        cfg.profiles[0].server.clear();
        cfg.profiles[0].from_invite = "biba://x".into();
        assert_eq!(
            super::mobile_session_label(&cfg),
            super::display_host_line(&cfg),
            "invite profile keeps the display label"
        );
    }

    #[test]
    fn lock_inner_survives_poisoned_mutex() {
        let inner = Arc::new(Mutex::new(Inner {
            cfg: SavedConfig::default(),
            proxy_backup: None,
            vpn: None,
            tunnel_server: None,
            last_error: None,
            phase: VpnPhase::Idle,
            recovery_pending: false,
            pending_import: None,
            epoch: 0,
            connect_token: 0,
        }));
        let poisoner = Arc::clone(&inner);
        let _ = std::thread::spawn(move || {
            let _held = poisoner.lock().expect("lock");
            panic!("отравляем мьютекс");
        })
        .join();
        assert!(inner.is_poisoned());
        lock_inner(&inner).last_error = Some("still usable".into());
        assert_eq!(
            lock_inner(&inner).last_error.as_deref(),
            Some("still usable")
        );
    }
}

#[cfg(test)]
mod ios_connect_tests {
    /// iOS `connect_inner` is `cfg(ios)` and does not compile on Linux CI; assert source order instead.
    #[test]
    fn ios_connect_loads_bypass_cache_before_start_json() {
        let src = include_str!("lib.rs").replace("\r\n", "\n");
        let marker = "#[cfg(target_os = \"ios\")]\nfn connect_inner";
        let ios_block = src
            .split_once(marker)
            .expect("ios connect_inner")
            .1
            .split("\n#[tauri::command]")
            .next()
            .expect("ios connect_inner block");
        assert!(
            ios_block.contains("start_json_with_bypass_cache"),
            "iOS connect_inner must load bypass cache via shared helper"
        );
        assert!(
            !ios_block.contains("g.cfg.start_config_json()"),
            "iOS connect_inner must not call start_config_json without loading bypass cache first"
        );
    }
}
