import React, { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useT } from "../ThemeContext.jsx";
import { Btn, Field, CheckRow, ScreenHeader } from "../ui/primitives.jsx";
import { t, tlsProfileSpecs } from "../i18n.js";
import { setLanguageFromCfg } from "../i18n.js";
import { getActiveProfile, patchActiveProfile } from "../profileUtils.js";
import {
  mergedAndroidSplitPackages,
  migrateAndroidSplitFields,
} from "../androidSplitPackages.js";
import { groupBypassPresets, allSplitPresetIds } from "../splitPresets.js";
import { useBypassPresets, presetLabel } from "../useBypassPresets.js";
import { MONO, SANS, SEMANTIC } from "../theme.js";

const U8_MAX = 255;
const U32_MAX = 4294967295;
/** Предел для Rust `u64`/`usize`: больше `JSON.stringify` пишет `1e+21`, и serde это не примет. */
const SAFE_MAX = Number.MAX_SAFE_INTEGER;

/**
 * Целое в `[min, max]` для числовых полей профиля (в Rust это `u8`/`u32`/`u64`/`usize`).
 * Раньше уходило `Number(v) || 0`: дробь (`1.5`), минус или `1e30` роняли `save_config_cmd`
 * ошибкой serde — и из настроек нельзя было уйти, пока не перезапустишь приложение.
 */
function intIn(v, min, max, fallback = min) {
  if (String(v).trim() === "") return fallback;
  const n = Math.trunc(Number(v));
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

/** @param {{ theme: object, title: React.ReactNode, children: React.ReactNode }} p */
function SettingsSection({ theme, title, children }) {
  return (
    <section
      style={{
        display: "flex",
        flexDirection: "column",
        gap: 14,
        minWidth: 0,
      }}
    >
      <div
        style={{
          fontFamily: SANS,
          fontSize: 15,
          fontWeight: 600,
          color: theme.text,
          paddingBottom: 10,
          borderBottom: `1px solid ${theme.line}`,
        }}
      >
        {title}
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>{children}</div>
    </section>
  );
}

/** @param {{ cfg: import('../vpnTypes').SavedConfig, setCfg: (fn: (c: import('../vpnTypes').SavedConfig) => import('../vpnTypes').SavedConfig) => void, boringAvailable: boolean, onBack?: () => void, onPersist: () => Promise<boolean>, onSave: () => Promise<void>, saveError?: { message: string, at: number } | null, onDiscardChanges?: () => Promise<void>, onApplyInvite: () => Promise<void>, onRefreshFromControlPlane?: () => Promise<void>, lastError: string | null, onClearError: () => Promise<void> }} props */
export function SettingsScreen({
  cfg,
  setCfg,
  boringAvailable,
  onBack,
  onPersist,
  onSave,
  saveError,
  onDiscardChanges,
  onApplyInvite,
  onRefreshFromControlPlane,
  lastError,
  onClearError,
}) {
  const { theme } = useT();
  const { presets: bypassPresets, loading: bypassLoading, error: bypassError, configured: bypassConfigured } =
    useBypassPresets();
  const splitGroups = useMemo(() => groupBypassPresets(bypassPresets), [bypassPresets]);
  const p = getActiveProfile(cfg);
  const isAndroid = useMemo(
    () => /Android/i.test(typeof navigator !== "undefined" ? navigator.userAgent : ""),
    [],
  );
  const isMobile = useMemo(
    () => /Android|iPhone|iPad/i.test(typeof navigator !== "undefined" ? navigator.userAgent : ""),
    [],
  );
  const [updateState, setUpdateState] = useState({ kind: "idle", progress: 0, version: "", message: "" });

  async function handleUpdate() {
    if (isMobile || updateState.kind === "checking" || updateState.kind === "downloading") return;
    if (!(await onPersist())) {
      setUpdateState({ kind: "error", progress: 0, version: "", message: t("update_save_failed") });
      return;
    }
    setUpdateState({ kind: "checking", progress: 0, version: "", message: "" });
    try {
      const { check } = await import("@tauri-apps/plugin-updater");
      const update = await check();
      if (!update) {
        setUpdateState({ kind: "current", progress: 0, version: "", message: "" });
        return;
      }
      setUpdateState({ kind: "downloading", progress: 0, version: update.version, message: "" });
      let downloaded = 0;
      let contentLength = 0;
      await update.downloadAndInstall((event) => {
        if (event.event === "Started") {
          contentLength = event.data.contentLength || 0;
          downloaded = 0;
        } else if (event.event === "Progress") {
          downloaded += event.data.chunkLength;
          setUpdateState((current) => ({
            ...current,
            progress: contentLength > 0 ? Math.min(100, Math.round((downloaded / contentLength) * 100)) : 0,
          }));
        }
      });
      setUpdateState({ kind: "ready", progress: 100, version: update.version, message: "" });
      const { relaunch } = await import("@tauri-apps/plugin-process");
      await relaunch();
    } catch (error) {
      console.error(error);
      setUpdateState({
        kind: "error",
        progress: 0,
        version: "",
        message: String(error).replace(/^Error:\s*/, ""),
      });
    }
  }

  function updateStatus() {
    if (isMobile) return t("update_mobile_hint");
    if (updateState.kind === "checking") return t("update_checking");
    if (updateState.kind === "downloading") {
      return t("update_downloading", { version: updateState.version, progress: String(updateState.progress) });
    }
    if (updateState.kind === "current") return t("update_current");
    if (updateState.kind === "ready") return t("update_ready", { version: updateState.version });
    if (updateState.kind === "error") return t("update_failed", { error: updateState.message });
    return t("update_hint");
  }

  // Миграция нужна только при изменении полей split-tunnel (а не на каждый ввод
  // в любом поле): иначе Android пересчитывает пакеты пресетов при каждом символе.
  const splitPresetIds = p?.split_tunnel_preset_ids;
  const splitPkgs = p?.android_split_tunnel_packages;
  const manualPkgs = p?.android_manual_split_packages;
  const profileId = p?.id;
  const splitMigration = useMemo(() => {
    if (!isAndroid || !p) return null;
    return migrateAndroidSplitFields(p, bypassPresets);
  }, [isAndroid, profileId, splitPresetIds, splitPkgs, manualPkgs, bypassPresets]);
  useEffect(() => {
    if (!splitMigration) return;
    setCfg((c) => patchActiveProfile(c, splitMigration));
  }, [splitMigration, setCfg]);

  /** Уход с вкладки не удался — показываем почему, даже если форма прокручена вниз. */
  const saveErrorRef = useRef(/** @type {HTMLDivElement | null} */ (null));
  useEffect(() => {
    if (saveError) saveErrorRef.current?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [saveError]);

  if (!p) return null;

  function patchP(patch) {
    setCfg((c) => patchActiveProfile(c, patch));
  }

  function setSplitEnabled(on) {
    setCfg((c) => {
      const cur = getActiveProfile(c);
      if (!cur) return c;
      if (!isAndroid) {
        let ids = [...cur.split_tunnel_preset_ids];
        if (on && ids.length === 0) ids = allSplitPresetIds(bypassPresets);
        return patchActiveProfile(c, {
          split_tunnel_enabled: on,
          split_tunnel_preset_ids: ids,
        });
      }
      if (!on) {
        return patchActiveProfile(c, {
          split_tunnel_enabled: false,
          split_tunnel_preset_ids: [],
          android_manual_split_packages: [],
          android_split_tunnel_packages: [],
        });
      }
      let ids = [...cur.split_tunnel_preset_ids];
      if (ids.length === 0) ids = allSplitPresetIds(bypassPresets);
      const manual = [...(cur.android_manual_split_packages || [])];
      return patchActiveProfile(c, {
        split_tunnel_enabled: true,
        split_tunnel_preset_ids: ids,
        android_manual_split_packages: manual,
        android_split_tunnel_packages: mergedAndroidSplitPackages(bypassPresets, ids, manual),
      });
    });
  }

  function togglePreset(id, on) {
    setCfg((c) => {
      const cur = getActiveProfile(c);
      if (!cur) return c;
      const set = new Set(cur.split_tunnel_preset_ids);
      if (on) set.add(id);
      else set.delete(id);
      const newIds = [...set];
      if (!isAndroid) {
        return patchActiveProfile(c, {
          split_tunnel_preset_ids: newIds,
        });
      }
      const manual = [...(cur.android_manual_split_packages || [])];
      return patchActiveProfile(c, {
        split_tunnel_preset_ids: newIds,
        android_split_tunnel_packages: mergedAndroidSplitPackages(bypassPresets, newIds, manual),
      });
    });
  }

  async function handlePickInstalledApp() {
    try {
      const v = await invoke("pick_installed_package_cmd");
      if (v == null || typeof v !== "string") return;
      const pkg = v.trim();
      if (!pkg) return;
      setCfg((c) => {
        const cur = getActiveProfile(c);
        if (!cur) return c;
        const manual = new Set([...(cur.android_manual_split_packages || [])]);
        manual.add(pkg);
        const arr = [...manual].sort();
        return patchActiveProfile(c, {
          android_manual_split_packages: arr,
          android_split_tunnel_packages: mergedAndroidSplitPackages(bypassPresets, cur.split_tunnel_preset_ids, arr),
        });
      });
      // Не зовём onPersist здесь: его замыкание ещё со старым черновиком (без нового пакета),
      // и последующая перезагрузка черновика стирала выбор. Сохранится при уходе / «Сохранить».
    } catch (e) {
      console.error(e);
    }
  }

  function removeManualPkg(pkg) {
    setCfg((c) => {
      const cur = getActiveProfile(c);
      if (!cur) return c;
      const manual = (cur.android_manual_split_packages || []).filter((x) => x !== pkg);
      return patchActiveProfile(c, {
        android_manual_split_packages: manual,
        android_split_tunnel_packages: mergedAndroidSplitPackages(bypassPresets, cur.split_tunnel_preset_ids, manual),
      });
    });
  }

  async function handleApplyInvite() {
    if (await onPersist()) await onApplyInvite();
  }

  const boringWarn = p.tls_stack === "boring" && !boringAvailable;

  return (
    <div
      style={{
        flex: 1,
        minHeight: 0,
        overflow: "hidden",
        background: theme.bg,
        display: "flex",
        flexDirection: "column",
      }}
    >
      <ScreenHeader
        title={t("settings_heading")}
        leading={onBack ? <Btn kind="ghost" onClick={async () => { if (await onPersist()) onBack(); }}>{t("back_aria")}</Btn> : null}
      />

      <div
        style={{
          flex: 1,
          minHeight: 0,
          overflow: "auto",
          WebkitOverflowScrolling: "touch",
          padding: "14px 16px 32px",
          display: "flex",
          flexDirection: "column",
          gap: 22,
        }}
      >
        {saveError && (
          <div
            ref={saveErrorRef}
            role="alert"
            style={{
              padding: "10px 12px",
              borderRadius: 4,
              border: `1px solid ${SEMANTIC.err}`,
              background: SEMANTIC.errSoft,
              color: SEMANTIC.err,
              fontFamily: SANS,
              fontSize: 13,
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <span>{t("settings_save_failed", { error: saveError.message })}</span>
            {onDiscardChanges && (
              <button
                type="button"
                onClick={() => onDiscardChanges()}
                style={{
                  alignSelf: "flex-start",
                  background: theme.clear,
                  border: `1px solid ${SEMANTIC.err}`,
                  color: SEMANTIC.err,
                  fontFamily: SANS,
                  fontSize: 13,
                  padding: "6px 10px",
                  cursor: "pointer",
                }}
              >
                {t("btn_discard_changes")}
              </button>
            )}
          </div>
        )}
        {lastError && (
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 4,
              border: `1px solid ${SEMANTIC.err}`,
              background: SEMANTIC.errSoft,
              color: SEMANTIC.err,
              fontFamily: SANS,
              fontSize: 13,
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <span>{lastError}</span>
            <button
              type="button"
              onClick={() => onClearError()}
              style={{
                alignSelf: "flex-start",
                background: theme.clear,
                border: `1px solid ${SEMANTIC.err}`,
                color: SEMANTIC.err,
                fontFamily: SANS,
                fontSize: 13,
                padding: "6px 10px",
                cursor: "pointer",
              }}
            >
              {t("btn_clear")}
            </button>
          </div>
        )}
        <SettingsSection theme={theme} title={t("settings_group_profile")}>
          <Field
            label={t("profile_rename")}
            value={p.name}
            onChange={(v) => patchP({ name: v })}
          />
          <Field
            label={t("label_invite_uri")}
            value={p.from_invite}
            onChange={(v) => patchP({ from_invite: v })}
          />
          <Field
            label={t("label_passphrase")}
            value={p.invite_passphrase}
            type="password"
            onChange={(v) => patchP({ invite_passphrase: v })}
          />
          <Btn kind="primary" block onClick={handleApplyInvite}>
            {t("btn_apply_invite")}
          </Btn>
          {p.control_plane_base_url && p.control_plane_instance_id ? (
            <Btn kind="secondary" block onClick={() => onRefreshFromControlPlane?.()}>
              {t("btn_refresh_control_plane")}
            </Btn>
          ) : null}
        </SettingsSection>

        <SettingsSection theme={theme} title={t("settings_group_updates")}>
          <Btn
            kind="secondary"
            block
            onClick={() => void handleUpdate()}
            disabled={isMobile || updateState.kind === "checking" || updateState.kind === "downloading"}
          >
            {updateState.kind === "checking" ? t("update_checking") : t("btn_check_updates")}
          </Btn>
          <p role="status" style={{ color: theme.textDim, fontSize: 13, margin: 0 }}>
            {updateStatus()}
          </p>
        </SettingsSection>

        <SettingsSection theme={theme} title={t("settings_group_endpoint")}>
          <Field label={t("label_server")} value={p.server} onChange={(v) => patchP({ server: v })} />
          <Field label={t("label_token")} value={p.token} onChange={(v) => patchP({ token: v })} />
          <Field label={t("label_sni")} value={p.sni} onChange={(v) => patchP({ sni: v })} />
          <Field
            label={t("label_psk")}
            value={p.psk}
            type="password"
            onChange={(v) => patchP({ psk: v })}
          />
          <CheckRow
            label={t("insecure_tls")}
            checked={p.insecure}
            onChange={(v) => patchP({ insecure: v })}
          />
        </SettingsSection>

        <details>
          <summary style={{ fontFamily: SANS, fontSize: 15, fontWeight: 600, cursor: "pointer" }}>
            {t("more_summary")}
          </summary>
          <div style={{ display: "flex", flexDirection: "column", gap: 22, paddingTop: 18 }}>
        <SettingsSection theme={theme} title={t("settings_group_transport")}>
          <CheckRow
            label="use_tcp_mux"
            checked={p.use_tcp_mux}
            onChange={(v) => patchP({ use_tcp_mux: v })}
          />
          <Field label="ws_path" value={p.ws_path} placeholder={t("ws_path_ph")} onChange={(v) => patchP({ ws_path: v })} />
          <Field label="pad_mode" value={p.pad_mode} placeholder={t("pad_mode_ph")} onChange={(v) => patchP({ pad_mode: v })} />
          <Field
            label="ws_headers"
            value={p.ws_headers}
            rows={3}
            placeholder={t("ws_headers_ph")}
            onChange={(v) => patchP({ ws_headers: v })}
          />
          <Field
            label="ws_ping_secs"
            type="number"
            value={String(p.ws_ping_secs)}
            onChange={(v) => patchP({ ws_ping_secs: intIn(v, 0, SAFE_MAX) })}
          />
        </SettingsSection>

        <SettingsSection theme={theme} title={t("settings_group_shaping")}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 10 }}>
            <Field
              label="max_pad"
              type="number"
              value={String(p.max_pad)}
              onChange={(v) => patchP({ max_pad: intIn(v, 0, U8_MAX) })}
            />
            <Field
              label="decoy_max"
              type="number"
              value={String(p.decoy_max)}
              onChange={(v) => patchP({ decoy_max: intIn(v, 0, U8_MAX) })}
            />
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 10 }}>
            <Field
              label="junk_frames"
              type="number"
              value={String(p.junk_frames)}
              onChange={(v) => patchP({ junk_frames: intIn(v, 0, U32_MAX) })}
            />
            <Field
              label="early_ws_frames"
              type="number"
              value={String(p.early_ws_frames)}
              onChange={(v) => patchP({ early_ws_frames: intIn(v, 0, U8_MAX) })}
            />
          </div>
          <Field
            label="max_ws_binary"
            type="number"
            value={String(p.max_ws_binary)}
            onChange={(v) => patchP({ max_ws_binary: intIn(v, 1024, SAFE_MAX) })}
          />
          <div className="settings-field-grid" style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 8 }}>
            <Field
              label="ping jitter %"
              type="number"
              value={String(p.ws_ping_jitter_percent)}
              onChange={(v) =>
                patchP({ ws_ping_jitter_percent: intIn(v, 0, 50) })
              }
            />
            <Field
              label="bin jitter ms"
              type="number"
              value={String(p.ws_binary_send_jitter_ms)}
              onChange={(v) =>
                patchP({ ws_binary_send_jitter_ms: intIn(v, 0, U8_MAX) })
              }
            />
            <Field
              label="dummy_interval_secs"
              type="number"
              value={String(p.dummy_interval_secs)}
              onChange={(v) => patchP({ dummy_interval_secs: intIn(v, 0, SAFE_MAX) })}
            />
          </div>
          <CheckRow
            label="decoy_gets"
            checked={p.decoy_gets}
            onChange={(v) => patchP({ decoy_gets: v })}
          />
          {p.decoy_gets && (
            <>
              <Field
                label={t("decoy_interval_s")}
                type="number"
                value={String(p.decoy_gets_interval_secs)}
                onChange={(v) =>
                  patchP({ decoy_gets_interval_secs: intIn(v, 1, SAFE_MAX) })
                }
              />
              <Field
                label="decoy_gets_paths"
                value={p.decoy_gets_paths}
                onChange={(v) => patchP({ decoy_gets_paths: v })}
              />
            </>
          )}
        </SettingsSection>

        <SettingsSection theme={theme} title={t("settings_group_udp")}>
          <div className="settings-field-grid" style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 8 }}>
            <Field label="udp_max_pad" value={p.udp_max_pad} onChange={(v) => patchP({ udp_max_pad: v })} />
            <Field
              label="udp_max_ws_binary"
              value={p.udp_max_ws_binary}
              onChange={(v) => patchP({ udp_max_ws_binary: v })}
            />
            <Field
              label="udp_mux_reply_timeout_secs"
              value={p.udp_mux_reply_timeout_secs}
              onChange={(v) => patchP({ udp_mux_reply_timeout_secs: v })}
            />
          </div>
        </SettingsSection>

        <SettingsSection theme={theme} title={t("settings_group_tls")}>
          <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span style={{ fontFamily: SANS, fontSize: 13, color: theme.textDim }}>
              tls_profile
            </span>
            <select
              value={p.tls_profile}
              onChange={(e) => patchP({ tls_profile: e.target.value })}
              style={{
                padding: "10px 12px",
                borderRadius: 4,
                border: `1px solid ${theme.lineHi}`,
                background: theme.bgInk,
                color: theme.text,
              }}
            >
              {tlsProfileSpecs().map(([val, key]) => (
                <option key={val} value={val}>
                  {key.startsWith("tls_") ? t(key) : key}
                </option>
              ))}
            </select>
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span style={{ fontFamily: SANS, fontSize: 13, color: theme.textDim }}>
              {t("tls_stack_label")}
            </span>
            <select
              value={p.tls_stack || "rustls"}
              onChange={(e) => patchP({ tls_stack: e.target.value })}
              style={{
                padding: "10px 12px",
                borderRadius: 4,
                border: `1px solid ${theme.lineHi}`,
                background: theme.bgInk,
                color: theme.text,
              }}
            >
              <option value="rustls">rustls</option>
              <option value="boring" disabled={!boringAvailable}>
                boring {!boringAvailable ? "(off)" : ""}
              </option>
            </select>
          </label>
          {boringWarn && (
            <p style={{ color: SEMANTIC.warn, fontFamily: SANS, fontSize: 13, margin: 0 }}>
              {t("boring_unavailable")}
            </p>
          )}
          <p style={{ color: theme.textDim, fontSize: 13, margin: 0 }}>{t("pin_rustls_only")}</p>
          <Field
            label="pin_cert_pem"
            value={p.pin_cert_pem}
            rows={4}
            onChange={(v) => patchP({ pin_cert_pem: v })}
            disabled={p.tls_stack === "boring"}
          />
          <Field
            label={t("fingerprint_label")}
            value={p.fingerprint}
            onChange={(v) => patchP({ fingerprint: v })}
          />
        </SettingsSection>

        <SettingsSection theme={theme} title={t("settings_group_stealth")}>
          <Field
            label={t("proto_label")}
            type="number"
            value={String(p.proto)}
            onChange={(v) => patchP({ proto: intIn(v, 1, U8_MAX, 3) })}
          />
          <Field
            label={t("proto_domain_label")}
            value={p.proto_domain}
            onChange={(v) => patchP({ proto_domain: v })}
          />
          <Field
            label={t("stealth_profile_label")}
            value={p.stealth_profile}
            onChange={(v) => patchP({ stealth_profile: v })}
          />
          <Field
            label={t("decoy_mode_label")}
            value={p.decoy_mode}
            onChange={(v) => patchP({ decoy_mode: v })}
          />
          <Field
            label={t("desync_mode_label")}
            value={p.desync_mode}
            onChange={(v) => patchP({ desync_mode: v })}
          />
          <Field
            label={t("tcp_fooling_label")}
            value={p.tcp_fooling}
            onChange={(v) => patchP({ tcp_fooling: v })}
          />
          <CheckRow
            label={t("tls_fragment_label")}
            checked={p.tls_fragment}
            onChange={(v) => patchP({ tls_fragment: v })}
          />
          <Field
            label={t("ws_parallel_label")}
            type="number"
            value={String(p.ws_parallel)}
            onChange={(v) => patchP({ ws_parallel: intIn(v, 1, 4) })}
          />
          <Field
            label={t("idle_decoy_label")}
            type="number"
            value={String(p.idle_decoy_secs)}
            onChange={(v) => patchP({ idle_decoy_secs: intIn(v, 0, SAFE_MAX) })}
          />
        </SettingsSection>

        <SettingsSection theme={theme} title={t("settings_group_reality")}>
          <Field
            label={t("reality_target_label")}
            value={p.reality_target}
            onChange={(v) => patchP({ reality_target: v })}
          />
          <Field
            label={t("reality_pk_label")}
            value={p.reality_public_key}
            onChange={(v) => patchP({ reality_public_key: v })}
          />
          <Field
            label={t("reality_sid_label")}
            value={p.reality_short_id}
            onChange={(v) => patchP({ reality_short_id: v })}
          />
        </SettingsSection>

        <SettingsSection theme={theme} title={t("settings_group_ws_http")}>
          <Field label={t("ws_host_label")} value={p.ws_host} onChange={(v) => patchP({ ws_host: v })} />
          <Field label={t("ws_origin_label")} value={p.ws_origin} onChange={(v) => patchP({ ws_origin: v })} />
          <Field label={t("ws_ua_label")} value={p.ws_user_agent} onChange={(v) => patchP({ ws_user_agent: v })} />
          <Field
            label={t("ws_al_label")}
            value={p.ws_accept_language}
            onChange={(v) => patchP({ ws_accept_language: v })}
          />
          <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 10 }}>
            <Field
              label={t("ws_jmin_label")}
              type="number"
              value={String(p.ws_jitter_min_ms)}
              onChange={(v) =>
                patchP({ ws_jitter_min_ms: intIn(v, 0, U8_MAX) })
              }
            />
            <Field
              label={t("ws_jmax_label")}
              type="number"
              value={String(p.ws_jitter_max_ms)}
              onChange={(v) =>
                patchP({ ws_jitter_max_ms: intIn(v, 0, U8_MAX) })
              }
            />
          </div>
        </SettingsSection>
          </div>
        </details>

        <SettingsSection theme={theme} title={t("settings_group_split")}>
          {isAndroid && (
            <p style={{ color: theme.textDim, fontSize: 12 }}>{t("android_split_note")}</p>
          )}
          <CheckRow
            label={t("split_tunnel_enable")}
            checked={p.split_tunnel_enabled}
            onChange={setSplitEnabled}
          />
          <p style={{ color: theme.textDim, fontSize: 13, margin: 0 }}>{t("split_tunnel_reconnect")}</p>
          {bypassLoading && (
            <p style={{ color: theme.textDim, fontSize: 13, margin: 0 }}>{t("split_tunnel_presets_loading")}</p>
          )}
          {!bypassConfigured && !bypassLoading && (
            <p style={{ color: SEMANTIC.warn, fontSize: 13, margin: 0 }}>{t("split_tunnel_api_not_configured")}</p>
          )}
          {bypassError && (
            <p style={{ color: SEMANTIC.warn, fontSize: 13, margin: 0 }}>{bypassError}</p>
          )}
          {isAndroid && (
            <div style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 10 }}>
              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span style={{ fontFamily: SANS, fontSize: 13, color: theme.textDim }}>
                  {t("android_routing_mode_label")}
                </span>
                <select
                  value={p.android_vpn_routing_mode?.trim() || "system_vpn"}
                  onChange={(e) => patchP({ android_vpn_routing_mode: e.target.value })}
                  style={{
                    padding: "10px 12px",
                    borderRadius: 4,
                    border: `1px solid ${theme.lineHi}`,
                    background: theme.bgInk,
                    color: theme.text,
                  }}
                >
                  <option value="system_vpn">{t("android_routing_system")}</option>
                </select>
              </label>
              <CheckRow
                label={t("android_battery_saver_label")}
                checked={Boolean(p.android_screen_off_battery_saver)}
                onChange={(v) => patchP({ android_screen_off_battery_saver: v })}
              />
              {p.split_tunnel_enabled && splitGroups.length > 0 && (
                <>
                  <div style={{ display: "flex", flexDirection: "column", gap: 14, marginTop: 10 }}>
                    {splitGroups.map((g) => (
                      <div key={g.groupKey}>
                        <div
                          style={{
                            fontFamily: SANS,
                            fontSize: 13,
                            color: theme.textDim,
                            marginBottom: 8,
                          }}
                        >
                          {t(g.groupKey)}
                        </div>
                        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                          {g.presets.map((preset) => (
                            <CheckRow
                              key={preset.id}
                              label={presetLabel(bypassPresets, preset.id)}
                              checked={p.split_tunnel_preset_ids.includes(preset.id)}
                              onChange={(on) => togglePreset(preset.id, on)}
                            />
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                  <Btn kind="solid" block onClick={() => void handlePickInstalledApp()}>
                    {t("android_split_pick")}
                  </Btn>
                  {(p.android_manual_split_packages || []).length > 0 && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      <span style={{ fontFamily: SANS, fontSize: 13, color: theme.textDim }}>
                        {t("android_split_added")}
                      </span>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                        {(p.android_manual_split_packages || []).map((pkg) => (
                          <button
                            key={pkg}
                            type="button"
                            onClick={() => removeManualPkg(pkg)}
                            style={{
                              fontFamily: MONO,
                              fontSize: 12,
                              padding: "6px 10px",
                              borderRadius: 4,
                              border: `1px solid ${theme.line}`,
                              background: theme.panel,
                              color: theme.text,
                              cursor: "pointer",
                            }}
                          >
                            {pkg} ×
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  <Field
                    label={t("android_manual_packages_label")}
                    value={(p.android_manual_split_packages || []).join("\n")}
                    onChange={(v) => {
                      const manual = v
                        .split(/\r?\n/)
                        .map((x) => x.trim())
                        .filter(Boolean);
                      patchP({
                        android_manual_split_packages: manual,
                        android_split_tunnel_packages: mergedAndroidSplitPackages(
                          bypassPresets,
                          p.split_tunnel_preset_ids,
                          manual,
                        ),
                      });
                    }}
                    rows={5}
                    hint={t("android_manual_packages_hint")}
                  />
                </>
              )}
            </div>
          )}
          {p.split_tunnel_enabled && !isAndroid && splitGroups.length > 0 && (
            <div style={{ display: "flex", flexDirection: "column", gap: 14, marginTop: 8 }}>
              {splitGroups.map((g) => (
                <div key={g.groupKey}>
                  <div
                    style={{
                      fontFamily: SANS,
                      fontSize: 13,
                      color: theme.textDim,
                      marginBottom: 8,
                    }}
                  >
                    {t(g.groupKey)}
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {g.presets.map((preset) => (
                      <CheckRow
                        key={preset.id}
                        label={presetLabel(bypassPresets, preset.id)}
                        checked={p.split_tunnel_preset_ids.includes(preset.id)}
                        onChange={(on) => togglePreset(preset.id, on)}
                      />
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </SettingsSection>

        <SettingsSection theme={theme} title={t("settings_group_platform")}>
          <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span style={{ fontFamily: SANS, fontSize: 13, color: theme.textDim }}>
              {t("lang_label")}
            </span>
            <select
              value={cfg.ui_locale}
              onChange={(e) => {
                const ui_locale = e.target.value;
                setCfg((c) => ({ ...c, ui_locale }));
                setLanguageFromCfg({ ui_locale });
              }}
              style={{
                padding: "10px 12px",
                borderRadius: 4,
                border: `1px solid ${theme.lineHi}`,
                background: theme.bgInk,
                color: theme.text,
              }}
            >
              <option value="auto">{t("lang_auto")}</option>
              <option value="ru">{t("lang_ru")}</option>
              <option value="en">{t("lang_en")}</option>
            </select>
          </label>
        </SettingsSection>
      </div>

      <div
        style={{
          flexShrink: 0,
          position: "sticky",
          bottom: 0,
          left: 0,
          right: 0,
          padding: "12px 16px 20px",
          borderTop: `1px solid ${theme.line}`,
          background: theme.bgInk,
        }}
      >
        <Btn kind="solid" block onClick={onSave}>
          {t("btn_save")}
        </Btn>
      </div>
    </div>
  );
}
