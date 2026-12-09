import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useT } from "../ThemeContext.jsx";
import { SEMANTIC, MONO, SANS } from "../theme.js";
import { getLang, t } from "../i18n.js";
import { getActiveProfile } from "../profileUtils.js";
import { startVisiblePolling } from "../visiblePolling.js";
import { ScreenHeader } from "../ui/primitives.jsx";

/** Длительность сессии с момента перехода в connected (локальные часы). */
function formatSessionUptime(elapsedMs) {
  if (elapsedMs <= 0) return "0:00";
  const totalSec = Math.floor(elapsedMs / 1000);
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  if (h > 0) return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  return `${m}:${String(s).padStart(2, "0")}`;
}

/**
 * ПиНГ и аптайм живут в отдельном компоненте: их секундные тики и опрос статуса
 * не должны перерисовывать весь экран подключения (на Android WebView это
 * заметно как «подвисание» интерфейса).
 */
function ConnectStats({ snap }) {
  const { theme } = useT();
  const sessionStartedAt = snap?.sessionStartedAt ?? null;
  /** Ререндер только этого компонента раз в секунду для локального аптайма. */
  const [, setTick] = useState(0);
  const [rttMs, setRttMs] = useState(null);

  const connected = Boolean(snap?.connected);

  useEffect(() => {
    if (!connected) setRttMs(null);
  }, [connected]);

  useEffect(() => {
    if (!connected || sessionStartedAt == null) return;
    return startVisiblePolling({ task: () => setTick((x) => x + 1), intervalMs: 1000 });
  }, [connected, sessionStartedAt]);

  useEffect(() => {
    if (!connected) return;
    let cancelled = false;
    async function probe() {
      try {
        const v = await invoke("measure_server_rtt_cmd");
        if (!cancelled) setRttMs(typeof v === "number" ? v : null);
      } catch {
        if (!cancelled) setRttMs(null);
      }
    }
    const stop = startVisiblePolling({ task: probe, intervalMs: 30000 });
    return () => {
      cancelled = true;
      stop();
    };
  }, [connected]);

  const uptimeStr = connected && sessionStartedAt != null
    ? formatSessionUptime(Date.now() - sessionStartedAt)
    : "—";

  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
        borderTop: `1px solid ${theme.line}`,
        borderBottom: `1px solid ${theme.line}`,
      }}
    >
      {[
        {
          l: t("connect_stat_latency"),
          v: connected && typeof rttMs === "number" ? String(rttMs) : "—",
          u: connected && typeof rttMs === "number" ? "ms" : "",
        },
        {
          l: t("connect_stat_uptime"),
          v: uptimeStr,
          u: "",
        },
      ].map((s, i) => (
        <div
          key={s.l}
          style={{
            padding: "14px 6px",
            textAlign: "center",
            borderLeft: i > 0 ? `1px solid ${theme.line}` : "none",
          }}
        >
          <div
            style={{
              fontFamily: SANS,
              fontSize: 12,
              color: theme.textDim,
              marginBottom: 6,
            }}
          >
            {s.l}
          </div>
          <div style={{ fontFamily: MONO, fontVariantNumeric: "tabular-nums", fontSize: 18, color: theme.text, fontWeight: 500 }}>
            {s.v}
            {s.u && (
              <span style={{ fontFamily: SANS, fontSize: 12, color: theme.textDim, marginLeft: 4 }}>{s.u}</span>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}

/** @param {{ snap: import('../vpnTypes').StateSnapshot, connectPending: boolean, busy: boolean, cancelable: boolean, reconnecting: boolean, onSettings: () => void, onToggleConnect: () => void, onToggleMesh: (enabled: boolean) => void, meshBusy: boolean, meshError: string, onSwapPeer: () => void, swapBusy: boolean, swapError: string, swapResult: import('../vpnTypes').MeshPeerSwapResult | null, onClearError: () => void }} props */
export function ConnectScreen({
  snap,
  connectPending,
  busy,
  cancelable,
  reconnecting,
  onSettings,
  onToggleConnect,
  onToggleMesh,
  meshBusy,
  meshError,
  onSwapPeer,
  swapBusy,
  swapError,
  swapResult,
  onClearError,
}) {
  const { theme, accent } = useT();

  if (!snap) return null;

  const cs = snap.error
    ? "error"
    : snap.connected
      ? "connected"
      : connectPending
        ? "connecting"
        : "idle";

  const profile = getActiveProfile(snap.cfg);
  const meshEnabled = Boolean(profile?.yb_mesh_enabled);
  const swapAvailable = snap.capabilities?.meshPeerSwapAvailable !== false;
  const meshDisabled = busy || meshBusy || swapBusy || connectPending || (!profile?.yb_mesh_endpoint && !meshEnabled);
  const swapDisabled = busy || meshBusy || swapBusy || connectPending ||
    !snap.connected || snap.phase !== "connected" || !meshEnabled || !swapAvailable;
  const peerButtonStyle = {
    flex: 1,
    minWidth: 0,
    minHeight: 44,
    padding: "10px 12px",
    borderRadius: 4,
    fontFamily: SANS,
    fontSize: 14,
    fontWeight: 500,
    whiteSpace: "nowrap",
    transition: "background 160ms ease, color 160ms ease, border-color 160ms ease",
  };
  const ringColor =
    cs === "connected"
      ? accent.hex
      : cs === "connecting"
        ? SEMANTIC.warn
        : cs === "error"
          ? SEMANTIC.err
          : theme.textDim;

  const connectingLabel = reconnecting ? t("status_reconnecting") : t("status_handshaking");
  const stateLabel =
    cs === "connected"
      ? t("status_connected")
      : cs === "connecting"
        ? connectingLabel
        : t("status_disconnected");

  // Пока туннель поднимается/пересобирается, кнопка — «Отменить», а не заблокированный круг:
  // блокируем её только на время самого invoke.
  const btnLabel = snap.connected
    ? t("cta_disconnect")
    : cancelable
      ? t("cta_cancel")
      : t("cta_connect");
  const canTap = snap.connected || cancelable || snap.canConnect;
  const tapDisabled = !canTap || busy;

  const serverName = profile?.yb_mesh_enabled ? (profile.name || snap.displayHost) : snap.displayHost;

  const inviteMode = Boolean(profile?.has_invite);
  const serverMismatch =
    snap.connected &&
    snap.tunnelServer &&
    !inviteMode &&
    String(profile?.server || "").trim() !== String(snap.tunnelServer).trim();

  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        flex: 1,
        minHeight: 0,
        overflow: "hidden",
        boxSizing: "border-box",
        background: "transparent",
      }}
    >
      <ScreenHeader title={t("wordmark_alt")} />

      <div
        style={{
          flex: 1,
          minHeight: 0,
          overflow: "auto",
          WebkitOverflowScrolling: "touch",
          padding: "32px 22px 24px",
          display: "flex",
          flexDirection: "column",
          gap: 26,
          boxSizing: "border-box",
        }}
      >
        <div role="status" aria-live="polite"
          style={{
            alignSelf: "center",
          }}
        >
          <span
            style={{
              fontFamily: SANS,
              fontSize: 16,
              color: ringColor,
              fontWeight: 500,
            }}
          >
            {stateLabel}
          </span>
        </div>

        <div style={{ display: "flex", justifyContent: "center", padding: "8px 0 4px" }}>
          <button
            type="button"
            disabled={tapDisabled}
            onClick={onToggleConnect}
            style={{
              width: 220,
              height: 220,
              borderRadius: "50%",
              background: theme.panel,
              border: `1.5px solid ${ringColor}`,
              cursor: tapDisabled ? "not-allowed" : "pointer",
              padding: 0,
              position: "relative",
              transition: "border-color 200ms ease, opacity 160ms ease, transform 160ms ease",
              opacity: tapDisabled ? 0.45 : 1,
            }}
          >
            <div
              style={{
                position: "absolute",
                inset: 14,
                borderRadius: "50%",
                background: theme.clear,
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
              }}
            >
              <svg width="48" height="48" viewBox="0 0 48 48" fill="none" aria-hidden>
                <path
                  d="M24 8 V24"
                  stroke={ringColor}
                  strokeWidth="2.5"
                  strokeLinecap="round"
                />
                <path
                  d="M14 16 a14 14 0 1 0 20 0"
                  stroke={ringColor}
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  fill="none"
                />
              </svg>
              <div
                style={{
                  fontFamily: SANS,
                  fontSize: 16,
                  color: ringColor,
                  marginTop: 10,
                  fontWeight: 500,
                }}
              >
                {btnLabel}
              </div>
            </div>
          </button>
        </div>

        <div style={{ alignSelf: "center", width: "100%", maxWidth: 300, minWidth: 0, display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ display: "flex", gap: 8 }}>
            <button
              type="button"
              aria-pressed={meshEnabled}
              disabled={meshDisabled}
              onClick={() => onToggleMesh(!meshEnabled)}
              style={{
                ...peerButtonStyle,
                border: `1px solid ${meshEnabled ? theme.text : theme.line}`,
                background: meshEnabled ? theme.text : theme.panel,
                color: meshEnabled ? theme.panel : theme.textDim,
                cursor: meshDisabled ? "not-allowed" : "pointer",
                opacity: meshDisabled ? 0.55 : 1,
              }}
            >
              {t("mesh_toggle")}
            </button>
            <button
              type="button"
              disabled={swapDisabled}
              aria-busy={swapBusy}
              aria-label={t("mesh_swap")}
              aria-describedby={swapBusy || swapResult ? "mesh-swap-status" : undefined}
              onClick={onSwapPeer}
              style={{
                ...peerButtonStyle,
                border: `1px solid ${swapBusy ? theme.text : theme.line}`,
                background: theme.panel,
                color: swapDisabled && !swapBusy ? theme.textDim : theme.text,
                cursor: swapDisabled ? "not-allowed" : "pointer",
                opacity: swapDisabled && !swapBusy ? 0.55 : 1,
              }}
            >
              {t("mesh_swap")}
            </button>
          </div>
          {meshError && <div role="alert" style={{ color: SEMANTIC.err, fontFamily: SANS, fontSize: 12, overflowWrap: "anywhere" }}>{meshError}</div>}
          {(swapBusy || swapResult) && <div id="mesh-swap-status" role="status" aria-live="polite" aria-atomic="true" style={{ color: theme.textDim, fontFamily: SANS, fontSize: 12, lineHeight: 1.5, textAlign: "center", overflowWrap: "anywhere" }}>
            {swapBusy ? t("mesh_swap_searching") : t("mesh_swap_result", {
              peer: swapResult.peerUri.split("?")[0],
              speed: new Intl.NumberFormat(getLang(), { maximumFractionDigits: 2 }).format(swapResult.downloadMbps),
            })}
          </div>}
          {swapError && <div role="alert" style={{ color: SEMANTIC.err, fontFamily: SANS, fontSize: 12, lineHeight: 1.5, textAlign: "center", overflowWrap: "anywhere" }}>{t("mesh_swap_error", { error: swapError })}</div>}
        </div>

        <button
          type="button"
          onClick={onSettings}
          style={{
            alignSelf: "center",
            textAlign: "center",
            maxWidth: 300,
            width: "100%",
            background: theme.panel,
            border: `1px solid ${theme.line}`,
            borderRadius: 4,
            padding: "12px 16px",
            cursor: "pointer",
            color: theme.text,
          }}
        >
          <div
            style={{
              fontFamily: SANS,
              fontSize: 13,
              color: theme.textDim,
              marginBottom: 4,
            }}
          >
            {t("server_label")}
          </div>
          <div style={{ fontFamily: SANS, fontSize: 16, fontWeight: 500 }}>
            {serverName}
          </div>
          {snap.serverSubtitle && snap.serverSubtitle !== serverName && <div
            style={{
              fontFamily: SANS,
              fontSize: 13,
              color: theme.textDim,
              marginTop: 4,
            }}
          >
            {snap.serverSubtitle}
          </div>}
        </button>

        <ConnectStats snap={snap} />

        {serverMismatch && (
          <p
            style={{
              color: SEMANTIC.warn,
              fontFamily: SANS,
              fontSize: 13,
              textAlign: "center",
              margin: 0,
            }}
          >
            {t("warn_server_changed")}
          </p>
        )}

        {serverMismatch && (
          <p
            style={{
              color: theme.textDim,
              fontFamily: MONO,
              fontSize: 11,
              textAlign: "center",
              margin: 0,
            }}
          >
            {t("active_server", { host: snap.tunnelServer })}
          </p>
        )}

        {snap.error && (
          <button
            type="button"
            onClick={onClearError}
            style={{
              background: SEMANTIC.errFill,
              border: `1px solid ${SEMANTIC.err}`,
              color: SEMANTIC.err,
              borderRadius: 4,
              padding: "10px 12px",
              fontFamily: SANS,
              fontSize: 13,
              cursor: "pointer",
              textAlign: "center",
            }}
          >
            {snap.error}
          </button>
        )}
      </div>
    </div>
  );
}
