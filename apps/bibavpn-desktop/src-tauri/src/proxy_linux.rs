//! Системный прокси Linux:
//! 1) GNOME GSettings (`org.gnome.system.proxy`) — браузеры / часть GNOME-стека
//! 2) Session env (`ALL_PROXY` / `http_proxy` …) через systemd --user + dbus —
//!    для приложений, читающих env (на COSMIC libproxy+gsettings часто даёт `direct://`)
//! 3) Telegram Desktop (официальный бинарник): «Use system proxy» на Linux не работает
//!    (force-disabled upstream) — открываем `tg://socks?server=…&port=…` (явный SOCKS5)
//!
//! Split-tunnel: весь список в `ignore-hosts` и в маршрутизаторе локального
//! прокси. В `NO_PROXY` помещается только ограниченный префикс списка.

use gio::glib::{ToVariant, Variant, VariantTy};
use gio::prelude::SettingsExt;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const SCHEMA: &str = "org.gnome.system.proxy";
const SCHEMA_HTTP: &str = "org.gnome.system.proxy.http";
const SCHEMA_HTTPS: &str = "org.gnome.system.proxy.https";
const SCHEMA_SOCKS: &str = "org.gnome.system.proxy.socks";
const SCHEMA_FTP: &str = "org.gnome.system.proxy.ftp";

// Every inherited KEY=value counts against execve's per-string limit (32 pages)
// and the total argv + env budget. Leave room for both spellings and other vars.
const MAX_NO_PROXY_BYTES: usize = 16 * 1024;
const SYSTEMD_MANAGER: &str = "org.freedesktop.systemd1.Manager";

const PROXY_ENV_KEYS: &[&str] = &[
    "ALL_PROXY",
    "all_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpSlotBackup {
    enabled: bool,
    host: String,
    port: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostPortBackup {
    host: String,
    port: i32,
}

type ProxyEnv = HashMap<String, String>;

#[derive(Debug, Clone)]
struct EnvBackup {
    original: ProxyEnv,
    applied: ProxyEnv,
    activation_updated: bool,
}

#[derive(Debug, Clone)]
pub struct ProxyBackup {
    original: ProxySettings,
    applied: Option<ProxySettings>,
    env: Option<EnvBackup>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProxySettings {
    mode: String,
    use_same_proxy: bool,
    ignore_hosts: String,
    http: HttpSlotBackup,
    https: HostPortBackup,
    socks: HostPortBackup,
    ftp: HostPortBackup,
}

fn gsettings_available() -> bool {
    Command::new("gsettings")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn gsettings_get(schema: &str, key: &str) -> Result<String, String> {
    let out = Command::new("gsettings")
        .args(["get", schema, key])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("gsettings get {schema} {key}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let msg = err.trim();
        return Err(format!(
            "gsettings get {schema} {key}: {}",
            if msg.is_empty() { "failed" } else { msg }
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn gsettings_set(schema: &str, key: &str, value: &str) -> Result<(), String> {
    let settings_schema = gio::SettingsSchemaSource::default()
        .and_then(|source| source.lookup(schema, true))
        .ok_or_else(|| format!("gsettings schema {schema} is unavailable"))?;
    let settings = gio::Settings::new_full(&settings_schema, None::<&gio::SettingsBackend>, None);
    set_gsettings_value(&settings, key, value)
        .map_err(|e| format!("gsettings set {schema} {key}: {e}"))
}

fn set_gsettings_value(settings: &gio::Settings, key: &str, value: &str) -> Result<(), String> {
    let schema = settings
        .settings_schema()
        .ok_or("settings schema is unavailable")?;
    if !schema.has_key(key) {
        return Err(format!("unknown settings key {key}"));
    }
    let value_type = schema.key(key).value_type();
    let value =
        gio::glib::Variant::parse(Some(value_type.as_ref()), value).map_err(|e| e.to_string())?;
    // Keep the entire value out of execve argv: a single Linux argument is
    // capped at 32 pages (typically 128 KiB), independently of total ARG_MAX.
    settings.set_value(key, &value).map_err(|e| e.to_string())?;
    gio::Settings::sync();
    Ok(())
}

fn parse_gvariant_string(raw: &str) -> String {
    let t = raw.trim();
    if t == "''" || t == "\"\"" {
        return String::new();
    }
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\'')) || (t.starts_with('"') && t.ends_with('"')))
    {
        return t[1..t.len() - 1].replace("\\'", "'").replace("\\\"", "\"");
    }
    t.to_string()
}

fn parse_gvariant_bool(raw: &str) -> bool {
    matches!(raw.trim(), "true" | "True" | "1")
}

fn parse_gvariant_i32(raw: &str) -> i32 {
    raw.trim().parse().unwrap_or(0)
}

fn format_gvariant_string(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn read_http_slot() -> Result<HttpSlotBackup, String> {
    Ok(HttpSlotBackup {
        enabled: parse_gvariant_bool(&gsettings_get(SCHEMA_HTTP, "enabled")?),
        host: parse_gvariant_string(&gsettings_get(SCHEMA_HTTP, "host")?),
        port: parse_gvariant_i32(&gsettings_get(SCHEMA_HTTP, "port")?),
    })
}

fn read_host_port(schema: &str) -> Result<HostPortBackup, String> {
    Ok(HostPortBackup {
        host: parse_gvariant_string(&gsettings_get(schema, "host")?),
        port: parse_gvariant_i32(&gsettings_get(schema, "port")?),
    })
}

fn write_http_slot(slot: &HttpSlotBackup) -> Result<(), String> {
    gsettings_set(SCHEMA_HTTP, "host", &format_gvariant_string(&slot.host))?;
    gsettings_set(SCHEMA_HTTP, "port", &slot.port.to_string())?;
    gsettings_set(
        SCHEMA_HTTP,
        "enabled",
        if slot.enabled { "true" } else { "false" },
    )?;
    Ok(())
}

fn write_host_port(schema: &str, slot: &HostPortBackup) -> Result<(), String> {
    gsettings_set(schema, "host", &format_gvariant_string(&slot.host))?;
    gsettings_set(schema, "port", &slot.port.to_string())?;
    Ok(())
}

fn normalize_ignore_host(host: &str) -> String {
    let t = host.trim();
    if let Some(rest) = t.strip_prefix("*.") {
        format!(".{rest}")
    } else {
        t.to_string()
    }
}

fn parse_ignore_hosts_list(raw: &str) -> Result<Vec<String>, String> {
    // gsettings prints an empty string array as `@as []`.
    Variant::parse(Some(VariantTy::STRING_ARRAY), raw)
        .map_err(|e| format!("gsettings ignore-hosts: {e}"))?
        .get::<Vec<String>>()
        .ok_or_else(|| "gsettings ignore-hosts: ожидался список строк".to_string())
}

fn format_ignore_hosts_list(hosts: &[String]) -> String {
    let mut parts = Vec::with_capacity(hosts.len());
    for h in hosts {
        parts.push(format_gvariant_string(h));
    }
    format!("[{}]", parts.join(", "))
}

fn merge_ignore_hosts(existing_raw: &str, split_tunnel_hosts: &[String]) -> Result<String, String> {
    let mut hosts = parse_ignore_hosts_list(existing_raw)?;
    let mut seen: HashSet<_> = hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
    for h in split_tunnel_hosts {
        let n = normalize_ignore_host(h);
        if !n.is_empty() && seen.insert(n.to_ascii_lowercase()) {
            hosts.push(n);
        }
    }
    for req in [
        "localhost",
        "127.0.0.0/8",
        "::1",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
        "fe80::/10",
        "*.local",
        "tauri.localhost",
        "steamloopback.host",
        ".steamloopback.host",
        "client-update.steamstatic.com",
        "client-update.akamai.steamstatic.com",
        "client-update.fastly.steamstatic.com",
    ] {
        if seen.insert(req.to_string()) {
            hosts.push(req.to_string());
        }
    }
    Ok(format_ignore_hosts_list(&hosts))
}

fn schema_exists() -> bool {
    gsettings_get(SCHEMA, "mode").is_ok()
}

fn session_bus() -> Result<gio::DBusConnection, String> {
    gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .map_err(|e| format!("D-Bus session: {e}"))
}

fn systemd_call(
    bus: &gio::DBusConnection,
    interface: &str,
    method: &str,
    args: &Variant,
) -> Result<Variant, String> {
    bus.call_sync(
        Some("org.freedesktop.systemd1"),
        "/org/freedesktop/systemd1",
        interface,
        method,
        Some(args),
        None,
        gio::DBusCallFlags::NONE,
        5000,
        gio::Cancellable::NONE,
    )
    .map_err(|e| format!("systemd --user {method}: {e}"))
}

fn read_systemd_user_environment(bus: &gio::DBusConnection) -> Result<ProxyEnv, String> {
    // Avoid systemctl show-environment's shell quoting when restoring values.
    let response = systemd_call(
        bus,
        "org.freedesktop.DBus.Properties",
        "Get",
        &(SYSTEMD_MANAGER, "Environment").to_variant(),
    )?;
    let vars = response
        .get::<(Variant,)>()
        .and_then(|(env,)| env.get::<Vec<String>>())
        .ok_or("systemd --user: неверный формат Environment")?;
    Ok(vars
        .iter()
        .filter_map(|line| line.split_once('='))
        .filter(|(k, _)| PROXY_ENV_KEYS.contains(k))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect())
}

fn no_proxy_list(split_tunnel_hosts: &[String]) -> String {
    let mut list = String::from(concat!(
        "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,",
        "169.254.0.0/16,100.64.0.0/10,fc00::/7,fe80::/10,*.local,tauri.localhost"
    ));
    let mut seen: HashSet<_> = list.split(',').map(str::to_owned).collect();
    for host in split_tunnel_hosts {
        let normalized = normalize_ignore_host(host);
        let domain = normalized.trim_start_matches('.');
        if domain.is_empty() || !seen.insert(domain.to_ascii_lowercase()) {
            continue;
        }
        // D-Bus accepts much larger strings, but the next program launched
        // with that environment would fail with E2BIG. Only append whole hosts.
        if list.len() + 1 + domain.len() > MAX_NO_PROXY_BYTES {
            tracing::info!(target: "bibavpn_desktop", "NO_PROXY ограничен {MAX_NO_PROXY_BYTES} байтами, полный список применяет локальный прокси");
            break;
        }
        list.push(',');
        list.push_str(domain);
    }
    list
}

fn proxy_env_assignments(
    http_host: &str,
    http_port: i32,
    socks_host: &str,
    socks_port: i32,
    split_tunnel_hosts: &[String],
) -> ProxyEnv {
    let http = format!("http://{http_host}:{http_port}");
    // Qt / Telegram read all_proxy; socks5h = DNS via proxy.
    let socks = format!("socks5h://{socks_host}:{socks_port}");
    let no_proxy = no_proxy_list(split_tunnel_hosts);
    HashMap::from([
        ("ALL_PROXY".into(), socks.clone()),
        ("all_proxy".into(), socks),
        ("HTTP_PROXY".into(), http.clone()),
        ("http_proxy".into(), http.clone()),
        ("HTTPS_PROXY".into(), http.clone()),
        ("https_proxy".into(), http),
        ("NO_PROXY".into(), no_proxy.clone()),
        ("no_proxy".into(), no_proxy),
    ])
}

fn update_systemd_environment(
    bus: &gio::DBusConnection,
    unset: &[&str],
    set: &ProxyEnv,
) -> Result<(), String> {
    let assignments: Vec<_> = set.iter().map(|(k, v)| format!("{k}={v}")).collect();
    systemd_call(
        bus,
        SYSTEMD_MANAGER,
        "UnsetAndSetEnvironment",
        &(unset, assignments).to_variant(),
    )?;
    Ok(())
}

fn update_activation_environment(bus: &gio::DBusConnection, vars: &ProxyEnv) -> Result<(), String> {
    bus.call_sync(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "UpdateActivationEnvironment",
        Some(&(vars,).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        5000,
        gio::Cancellable::NONE,
    )
    .map_err(|e| format!("D-Bus UpdateActivationEnvironment: {e}"))?;
    Ok(())
}

fn apply_session_env(vars: ProxyEnv, backup: &mut Option<EnvBackup>) -> Result<(), String> {
    let bus = session_bus()?;
    // Never treat a failed snapshot as an empty environment. A reconnect keeps
    // the original values from before the first successful apply.
    let current = read_systemd_user_environment(&bus)?;
    update_systemd_environment(&bus, &[], &vars)?;
    let snapshot = backup.get_or_insert_with(|| EnvBackup {
        original: current,
        applied: ProxyEnv::new(),
        activation_updated: false,
    });
    snapshot.applied = vars;
    update_activation_environment(&bus, &snapshot.applied)?;
    snapshot.activation_updated = true;
    Ok(())
}

impl EnvBackup {
    fn restore_values(&self, current: &ProxyEnv) -> (Vec<&'static str>, ProxyEnv) {
        let mut unset = Vec::new();
        let mut set = ProxyEnv::new();
        for &key in PROXY_ENV_KEYS {
            // Do not undo a user's replacement. Accept already-restored values
            // so that a failed activation update can be retried independently.
            if current.get(key) != self.applied.get(key)
                && current.get(key) != self.original.get(key)
            {
                continue;
            }
            match self.original.get(key) {
                Some(value) => {
                    set.insert(key.to_string(), value.clone());
                }
                None => unset.push(key),
            }
        }
        (unset, set)
    }
}

fn activation_values(unset: &[&str], set: &ProxyEnv) -> ProxyEnv {
    // The activation API has neither Get nor Unset. Mirror the systemd snapshot,
    // using empty strings for absent keys even in mixed backups.
    let mut vars = set.clone();
    vars.extend(unset.iter().map(|&k| (k.to_string(), String::new())));
    vars
}

fn restore_session_env(backup: &EnvBackup) -> Result<(), String> {
    let bus = session_bus()?;
    let current = read_systemd_user_environment(&bus)?;
    let (unset, set) = backup.restore_values(&current);
    if unset.is_empty() && set.is_empty() {
        return Ok(());
    }
    // Restore systemd last in case the bus also forwards those empty values.
    let activation = if backup.activation_updated {
        update_activation_environment(&bus, &activation_values(&unset, &set))
    } else {
        Ok(())
    };
    combine_results(activation, update_systemd_environment(&bus, &unset, &set))
}

fn combine_results(first: Result<(), String>, second: Result<(), String>) -> Result<(), String> {
    match (first, second) {
        (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        (a, b) => a.and(b),
    }
}

/// Official Telegram Desktop ignores «Use system proxy» on non-sandboxed Linux.
/// Explicit SOCKS5 via deep link is the supported path (user confirms in Telegram UI).
fn open_telegram_socks(host: &str, port: i32) {
    let url = format!("tg://socks?server={host}&port={port}");
    // Prefer xdg-open / gio so the desktop MimeType handler forwards %U to the running instance.
    for (bin, args) in [
        ("xdg-open", vec![url.as_str()]),
        ("gio", vec!["open", url.as_str()]),
    ] {
        let ok = Command::new(bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            notify_telegram_socks(host, port);
            return;
        }
    }
    // Fallback: launch binary with URL (may start a second process that hands off via local socket).
    if let Some(exe) = find_telegram_exe() {
        let mut cmd = Command::new(exe);
        cmd.arg(&url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
        }
        let _ = cmd.spawn();
    }
    notify_telegram_socks(host, port);
}

fn find_telegram_exe() -> Option<PathBuf> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return None;
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        if name.to_str().and_then(|s| s.parse::<i32>().ok()).is_none() {
            continue;
        }
        let Ok(comm) = fs::read_to_string(ent.path().join("comm")) else {
            continue;
        };
        let comm = comm.trim();
        if comm != "Telegram" && comm != "telegram-desktop" {
            continue;
        }
        if let Ok(exe) = fs::read_link(ent.path().join("exe")) {
            if exe.exists() {
                return Some(exe);
            }
        }
    }
    if let Ok(home) = env::var("HOME") {
        let p = PathBuf::from(home).join("opt/Telegram/Telegram");
        if p.is_file() {
            return Some(p);
        }
    }
    for candidate in ["/usr/bin/telegram-desktop", "/usr/bin/Telegram"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    which_bin("telegram-desktop").or_else(|| which_bin("Telegram"))
}

fn which_bin(name: &str) -> Option<PathBuf> {
    let out = Command::new("which")
        .arg(name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

fn notify_telegram_socks(host: &str, port: i32) {
    let body = format!(
        "В Telegram подтвердите SOCKS5 {host}:{port}\n\
         (или Settings → Advanced → Connection type → SOCKS5).\n\
         «Use system proxy» на Linux в официальном Telegram не работает."
    );
    let _ = Command::new("notify-send")
        .args([
            "--app-name=BibaVPN",
            "--urgency=normal",
            "Telegram: нужен явный SOCKS5",
            &body,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn read_backup() -> io::Result<ProxyBackup> {
    if !gsettings_available() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "gsettings не найден (нужен GLib/GNOME proxy stack)",
        ));
    }
    if !schema_exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "схема org.gnome.system.proxy недоступна",
        ));
    }
    Ok(ProxyBackup {
        original: read_settings().map_err(io::Error::other)?,
        applied: None,
        env: None,
    })
}

fn read_settings() -> Result<ProxySettings, String> {
    Ok(ProxySettings {
        mode: parse_gvariant_string(&gsettings_get(SCHEMA, "mode")?),
        use_same_proxy: parse_gvariant_bool(&gsettings_get(SCHEMA, "use-same-proxy")?),
        ignore_hosts: gsettings_get(SCHEMA, "ignore-hosts")?,
        http: read_http_slot()?,
        https: read_host_port(SCHEMA_HTTPS)?,
        socks: read_host_port(SCHEMA_SOCKS)?,
        ftp: read_host_port(SCHEMA_FTP)?,
    })
}

impl ProxySettings {
    fn write_changes(&self, before: &Self) -> Result<(), String> {
        if self.http != before.http {
            write_http_slot(&self.http)?;
        }
        for (schema, slot, previous) in [
            (SCHEMA_HTTPS, &self.https, &before.https),
            (SCHEMA_SOCKS, &self.socks, &before.socks),
            (SCHEMA_FTP, &self.ftp, &before.ftp),
        ] {
            if slot != previous {
                write_host_port(schema, slot)?;
            }
        }
        if self.use_same_proxy != before.use_same_proxy {
            gsettings_set(SCHEMA, "use-same-proxy", &self.use_same_proxy.to_string())?;
        }
        if self.ignore_hosts != before.ignore_hosts {
            gsettings_set(SCHEMA, "ignore-hosts", &self.ignore_hosts)?;
        }
        // Activate manual mode only after all endpoints have been written.
        if self.mode != before.mode {
            gsettings_set(SCHEMA, "mode", &format_gvariant_string(&self.mode))?;
        }
        Ok(())
    }

    fn restore_target(&self, applied: &Self, current: &Self) -> Self {
        let mut target = self.clone();
        // A slot belongs to us only as a whole. Even another loopback port
        // can belong to a different proxy selected while Biba was connected.
        if current.http != applied.http {
            target.http.clone_from(&current.http);
        }
        if current.https != applied.https {
            target.https.clone_from(&current.https);
        }
        if current.socks != applied.socks {
            target.socks.clone_from(&current.socks);
        }
        if current.ftp != applied.ftp {
            target.ftp.clone_from(&current.ftp);
        }
        let replaced = target.http != self.http
            || target.https != self.https
            || target.socks != self.socks
            || target.ftp != self.ftp;
        if replaced
            || current.mode != applied.mode
            || current.use_same_proxy != applied.use_same_proxy
        {
            target.mode.clone_from(&current.mode);
            target.use_same_proxy = current.use_same_proxy;
        }
        if current.ignore_hosts != applied.ignore_hosts {
            target.ignore_hosts.clone_from(&current.ignore_hosts);
        }
        target
    }
}

fn split_host_port(hp: &str) -> Result<(String, i32), String> {
    let (h, p) = hp
        .rsplit_once(':')
        .ok_or_else(|| format!("неверный host:port: {hp}"))?;
    let port: u16 = p.parse().map_err(|_| format!("неверный порт: {p}"))?;
    Ok((h.to_string(), i32::from(port)))
}

pub fn apply_proxy(
    http_host_port: &str,
    socks_host_port: &str,
    _prior_proxy_override: Option<&str>,
    split_tunnel_hosts: &[String],
    backup: &mut ProxyBackup,
) -> Result<(), String> {
    let (http_host, http_port) = split_host_port(http_host_port)?;
    let (socks_host, socks_port) = split_host_port(socks_host_port)?;
    // The tunnel may have taken seconds to start. Refresh the snapshot just
    // before applying and roll a partial write back to this exact state.
    let previous = read_settings()?;
    let original = if backup.applied.is_some() {
        &backup.original
    } else {
        &previous
    };
    let desired = ProxySettings {
        mode: "manual".into(),
        use_same_proxy: false,
        ignore_hosts: merge_ignore_hosts(&original.ignore_hosts, split_tunnel_hosts)?,
        http: HttpSlotBackup {
            enabled: true,
            host: http_host.clone(),
            port: http_port,
        },
        https: HostPortBackup {
            host: http_host.clone(),
            port: http_port,
        },
        socks: HostPortBackup {
            host: socks_host.clone(),
            port: socks_port,
        },
        ftp: HostPortBackup {
            host: String::new(),
            port: 0,
        },
    };
    if let Err(e) = desired.write_changes(&previous) {
        return match read_settings().and_then(|partial| previous.write_changes(&partial)) {
            Ok(()) => Err(e),
            Err(re) => Err(format!("{e}; откат настроек прокси: {re}")),
        };
    }
    if backup.applied.is_none() {
        backup.original = previous;
    }
    backup.applied = Some(desired);

    // Minimal sessions may have no systemd user manager. Keep GSettings active
    // and make any loss of environment-based proxying visible in the log.
    let vars = proxy_env_assignments(
        &http_host,
        http_port,
        &socks_host,
        socks_port,
        split_tunnel_hosts,
    );
    if let Err(e) = apply_session_env(vars, &mut backup.env) {
        tracing::warn!(target: "bibavpn_desktop", "Прокси в окружении сеанса Linux: {e}");
    }
    // Telegram: do not rely on system proxy / env — open explicit SOCKS5 deep link.
    open_telegram_socks(&socks_host, socks_port);

    Ok(())
}

pub fn restore(backup: &ProxyBackup) -> Result<(), String> {
    let settings = match &backup.applied {
        Some(applied) => read_settings().and_then(|current| {
            backup
                .original
                .restore_target(applied, &current)
                .write_changes(&current)
        }),
        None => Ok(()),
    };
    // Always try both independent backends, even when GSettings failed.
    let environment = backup.env.as_ref().map_or(Ok(()), restore_session_env);
    combine_results(settings, environment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_ignore_hosts_preserves_all_entries_and_restores_empty_list() {
        let schema = gio::SettingsSchemaSource::default()
            .and_then(|source| source.lookup(SCHEMA, true))
            .expect("GNOME proxy settings schema");
        let backend = gio::memory_settings_backend_new();
        let settings = gio::Settings::new_full(&schema, Some(&backend), None);
        let hosts: Vec<String> = (0..4096)
            .map(|i| format!("long-subdomain-{i:05}.bypass.example.test"))
            .collect();
        let serialized = merge_ignore_hosts("@as []", &hosts).unwrap();
        let merged = parse_ignore_hosts_list(&serialized).unwrap();
        assert!(merged.starts_with(&hosts));
        assert!(serialized.len() > 128 * 1024);
        set_gsettings_value(&settings, "ignore-hosts", &serialized).unwrap();
        assert_eq!(
            settings.value("ignore-hosts").get::<Vec<String>>().unwrap(),
            merged
        );
        assert!(set_gsettings_value(&settings, "ignore-hosts", "['unterminated]").is_err());
        assert_eq!(
            settings.value("ignore-hosts").get::<Vec<String>>().unwrap(),
            merged
        );
        set_gsettings_value(&settings, "ignore-hosts", "[]").unwrap();
        assert_eq!(
            settings.value("ignore-hosts").get::<Vec<String>>().unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn normalize_star_domains() {
        assert_eq!(normalize_ignore_host("*.example.com"), ".example.com");
        assert_eq!(normalize_ignore_host("example.com"), "example.com");
    }

    #[test]
    fn parse_gvariant_string_does_not_panic_on_bare_quote() {
        assert_eq!(parse_gvariant_string("'"), "'");
        assert_eq!(parse_gvariant_string("\""), "\"");
        assert_eq!(parse_gvariant_string("'value'"), "value");
    }

    #[test]
    fn merge_adds_loopback_and_split() {
        let merged = merge_ignore_hosts("['localhost']", &["*.bank.ru".into()]).unwrap();
        assert!(merged.contains("localhost"));
        assert!(merged.contains(".bank.ru"));
        assert!(merged.contains("127.0.0.0/8"));
        assert!(merged.contains("10.0.0.0/8"));
        assert!(merged.contains("192.168.0.0/16"));
    }

    #[test]
    fn proxy_env_contains_private_cidrs_in_no_proxy() {
        let map = proxy_env_assignments("127.0.0.1", 8080, "127.0.0.1", 1080, &[]);
        let no = map.get("NO_PROXY").unwrap();
        assert!(no.contains("192.168.0.0/16"), "{no}");
        assert!(no.contains("10.0.0.0/8"), "{no}");
    }

    #[test]
    fn proxy_env_contains_socks_and_http() {
        let map = proxy_env_assignments("127.0.0.1", 8080, "127.0.0.1", 1080, &[]);
        assert_eq!(map.get("all_proxy").unwrap(), "socks5h://127.0.0.1:1080");
        assert_eq!(map.get("https_proxy").unwrap(), "http://127.0.0.1:8080");
        assert!(map.get("no_proxy").unwrap().contains("localhost"));
    }

    #[test]
    fn no_proxy_includes_split_tunnel_hosts() {
        let map = proxy_env_assignments(
            "127.0.0.1",
            8080,
            "127.0.0.1",
            1080,
            &["*.sberbank.ru".into(), "tinkoff.ru".into()],
        );
        let no = map.get("NO_PROXY").unwrap();
        assert!(no.contains("sberbank.ru"), "{no}");
        assert!(no.contains("tinkoff.ru"), "{no}");
    }

    #[test]
    fn large_split_list_exports_only_a_bounded_prefix_of_whole_domains() {
        let hosts: Vec<_> = (0..4096)
            .map(|i| format!("long-subdomain-{i:05}.bypass.example.test"))
            .collect();
        assert!(hosts.join(",").len() > 128 * 1024);
        let vars = proxy_env_assignments("127.0.0.1", 8080, "127.0.0.1", 1080, &hosts);
        let value = &vars["NO_PROXY"];
        assert_eq!(value, &vars["no_proxy"]);
        assert!(value.len() <= MAX_NO_PROXY_BYTES);
        let defaults = no_proxy_list(&[]);
        let split = value
            .strip_prefix(&defaults)
            .unwrap()
            .strip_prefix(',')
            .unwrap();
        let count = split.split(',').count();
        assert!(count < hosts.len());
        assert_eq!(split, hosts[..count].join(","));
        assert!(value.len() + 1 + hosts[count].len() > MAX_NO_PROXY_BYTES);
    }

    #[test]
    fn no_proxy_accepts_exact_byte_limit_and_never_splits_utf8() {
        let defaults = no_proxy_list(&[]);
        let room = MAX_NO_PROXY_BYTES - defaults.len() - 1;
        let exact = "a".repeat(room);
        assert_eq!(no_proxy_list(&[exact]).len(), MAX_NO_PROXY_BYTES);
        let oversized = format!("{}я", "a".repeat(room - 1));
        assert_eq!(no_proxy_list(&[oversized]), defaults);
    }

    #[test]
    fn restore_keeps_replaced_env_keys_and_clears_only_missing_originals() {
        let original = ProxyEnv::from([
            ("HTTP_PROXY".into(), "http://previous:3128".into()),
            ("NO_PROXY".into(), "*.example.test,localhost".into()),
            ("no_proxy".into(), String::new()),
        ]);
        let backup = EnvBackup {
            original: original.clone(),
            applied: proxy_env_assignments("127.0.0.1", 8080, "127.0.0.1", 1080, &[]),
            activation_updated: true,
        };
        let mut current = backup.applied.clone();
        current.insert("all_proxy".into(), "socks5://127.0.0.1:9999".into());
        let (unset, set) = backup.restore_values(&current);
        assert_eq!(set, original);
        assert_eq!(
            unset,
            ["ALL_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"]
        );
        let activation = activation_values(&unset, &set);
        assert_eq!(activation["HTTP_PROXY"], "http://previous:3128");
        assert_eq!(activation["ALL_PROXY"], "");
        assert!(!activation.contains_key("all_proxy"));
    }

    #[test]
    fn restore_preserves_a_replacement_proxy_and_user_edited_exceptions() {
        let empty = HostPortBackup {
            host: String::new(),
            port: 0,
        };
        let original = ProxySettings {
            mode: "none".into(),
            use_same_proxy: true,
            ignore_hosts: "@as []".into(),
            http: HttpSlotBackup {
                enabled: false,
                host: String::new(),
                port: 0,
            },
            https: empty.clone(),
            socks: empty.clone(),
            ftp: empty,
        };
        let applied = ProxySettings {
            mode: "manual".into(),
            use_same_proxy: false,
            ignore_hosts: "['localhost']".into(),
            http: HttpSlotBackup {
                enabled: true,
                host: "127.0.0.1".into(),
                port: 8080,
            },
            https: HostPortBackup {
                host: "127.0.0.1".into(),
                port: 8080,
            },
            socks: HostPortBackup {
                host: "127.0.0.1".into(),
                port: 1080,
            },
            ftp: original.ftp.clone(),
        };
        assert_eq!(original.restore_target(&applied, &applied), original);
        let mut current = applied.clone();
        current.http.port = 3128;
        current.ignore_hosts = "['private.example']".into();
        let restored = original.restore_target(&applied, &current);
        assert_eq!(restored.http, current.http);
        assert_eq!(restored.mode, "manual");
        assert!(!restored.use_same_proxy);
        assert_eq!(restored.ignore_hosts, current.ignore_hosts);
        assert_eq!(restored.https, original.https);
        assert_eq!(restored.socks, original.socks);
    }
}
