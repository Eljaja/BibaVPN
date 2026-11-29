import React, { useRef, useState } from "react";
import { useT } from "../ThemeContext.jsx";
import { Btn, ScreenHeader } from "../ui/primitives.jsx";
import { t } from "../i18n.js";
import { addProfile, removeProfile, setActiveProfileId } from "../profileUtils.js";
import { MONO, SANS, SEMANTIC } from "../theme.js";

/** @param {{ cfg: import('../vpnTypes').SavedConfig, saveError?: { message: string, at: number } | null, onSave: (c: import('../vpnTypes').SavedConfig) => Promise<void>, profileChecks: ReturnType<import('../useProfileChecks.jsx').useProfileChecks> }} props */
export function ProfilesScreen({ cfg, saveError, onSave, profileChecks }) {
  const { theme, accent } = useT();
  const [pending, setPending] = useState(false);
  const pendingRef = useRef(false);
  const { checks, starting, ready, error, start, stop } = profileChecks;
  const locked = pending || !ready || starting || checks.running;
  const results = new Map(checks.results.map((result) => [result.profileId, result]));
  const summary = {
    completed: String(checks.completed), total: String(checks.total),
    passed: String(checks.results.filter((result) => result.status === "passed").length),
    failed: String(checks.results.filter((result) => result.status === "failed").length),
  };

  /** Одна операция за раз: иначе два быстрых тапа сохранят один и тот же старый `cfg`. */
  async function run(mutate) {
    if (pendingRef.current || starting || checks.running) return;
    pendingRef.current = true;
    setPending(true);
    try {
      await onSave(mutate(cfg));
    } finally {
      pendingRef.current = false;
      setPending(false);
    }
  }

  const handleAdd = () => run(addProfile);
  const handleSelect = (id) => run((c) => setActiveProfileId(c, id));
  const handleDelete = (id) => run((c) => removeProfile(c, id));

  return (
    <div style={{ flex: 1, minHeight: 0, background: theme.bg, display: "flex", flexDirection: "column" }}>
      <ScreenHeader title={t("nav_profiles")} />
      <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column", padding: "20px 18px 24px", gap: 14, overflow: "auto" }}>

      {saveError && (
        <div
          role="alert"
          style={{
            padding: "10px 12px",
            borderRadius: 4,
            border: `1px solid ${SEMANTIC.err}`,
            background: SEMANTIC.errSoft,
            color: SEMANTIC.err,
            fontFamily: SANS,
            fontSize: 13,
          }}
        >
          {t("profile_save_failed", { error: saveError.message })}
        </div>
      )}

      <Btn kind="primary" block onClick={handleAdd} disabled={locked}>
        + {t("profile_new")}
      </Btn>

      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        <Btn block onClick={start} disabled={locked || !ready || cfg.profiles.length === 0}>
          {t("profile_check_all")}
        </Btn>
        {error && <div role="alert" style={{ color: SEMANTIC.err, fontSize: 12 }}>{t(error)}</div>}
        {checks.total > 0 && (
          <div role="status" aria-live="polite" style={{ fontFamily: SANS, fontSize: 13, color: theme.text }}>
            {t(checks.cancelling ? "profile_checks_cancelling" : checks.running
              ? "profile_checks_progress" : checks.cancelled ? "profile_checks_cancelled" : "profile_checks_done", summary)}
          </div>
        )}
        {checks.running && (
          <>
            <progress value={checks.completed} max={Math.max(1, checks.total)}
              aria-label={t("profile_checks_progress", summary)} style={{ width: "100%", accentColor: accent.hex }} />
            <Btn block onClick={stop} disabled={checks.cancelling}>{t("profile_check_cancel")}</Btn>
          </>
        )}
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        {cfg.profiles.map((p) => {
          const isActive = p.id === cfg.active_profile_id;
          const result = results.get(p.id);
          const resultColor = result?.status === "passed" ? SEMANTIC.ok
            : result?.status === "failed" ? SEMANTIC.err
              : result?.status === "checking" ? SEMANTIC.warn : theme.textDim;
          return (
            <div
              key={p.id}
              style={{
                border: `1px solid ${isActive ? accent.hex : theme.line}`,
                borderRadius: 4,
                padding: 12,
                background: theme.panel,
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                <div style={{ flex: 1, minWidth: 0, color: theme.text, overflowWrap: "anywhere" }}>
                  <div style={{ fontFamily: SANS, fontWeight: 600 }}>{p.name}</div>
                  <div style={{ fontFamily: MONO, fontSize: 12, color: theme.textDim }}>
                    {p.server.trim() ||
                      (String(p.from_invite || "").trim() ? t("display_invite") : "—")}
                  </div>
                </div>
                {isActive && (
                  <span
                    style={{
                      fontFamily: SANS,
                      fontSize: 12,
                      color: accent.hex,
                    }}
                  >
                    {t("profile_active")}
                  </span>
                )}
              </div>
              <div style={{ fontFamily: SANS, fontSize: 13, color: resultColor }}>
                {t(`profile_check_${result?.status || "untested"}`)}
                {result?.errorCode && (
                  <div style={{ marginTop: 4, lineHeight: 1.5 }}>{t(`profile_check_${result.errorCode}`)}</div>
                )}
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                {!isActive && (
                  <Btn kind="ghost" disabled={locked} onClick={() => handleSelect(p.id)}>
                    {t("profile_select")}
                  </Btn>
                )}
                <Btn
                  kind="ghost"
                  danger
                  disabled={locked || cfg.profiles.length <= 1}
                  onClick={() => handleDelete(p.id)}
                >
                  {t("profile_delete")}
                </Btn>
              </div>
            </div>
          );
        })}
      </div>
      </div>
    </div>
  );
}
