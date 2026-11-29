import React from "react";
import { useT } from "../ThemeContext.jsx";
import { SANS } from "../theme.js";
import { t } from "../i18n.js";

export function BottomNav({ value, onChange }) {
  const { theme, accent } = useT();
  const items = [
    { id: "connect", label: t("nav_connect") },
    { id: "profiles", label: t("nav_profiles") },
    { id: "settings", label: t("nav_settings") },
  ];
  return (
    <nav
      role="navigation"
      aria-label={t("wordmark_alt")}
      style={{
        position: "relative",
        zIndex: 100,
        flexShrink: 0,
        display: "flex",
        alignItems: "stretch",
        borderTop: `1px solid ${theme.line}`,
        background: theme.bgInk,
        padding: "8px 6px 12px",
      }}
    >
      {items.map(({ id, label }) => {
        const active = value === id;
        return (
          <button
            key={id}
            type="button"
            onClick={() => onChange(/** @type {typeof id} */ (id))}
            aria-current={active ? "page" : undefined}
            style={{
              flex: 1,
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "center",
              gap: 4,
              background: active ? accent.soft : theme.clear,
              border: "none",
              cursor: "pointer",
              minHeight: 44,
              padding: "10px 4px",
              borderRadius: 4,
            }}
          >
            <span
              style={{
                fontFamily: SANS,
                fontSize: 13,
                color: active ? accent.hex : theme.textDim,
                fontWeight: active ? 600 : 400,
              }}
            >
              {label}
            </span>
          </button>
        );
      })}
    </nav>
  );
}
