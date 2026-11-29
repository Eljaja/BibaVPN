import React, { useState } from "react";
import { useT } from "../ThemeContext.jsx";
import { SEMANTIC, MONO, SANS } from "../theme.js";

export function Btn({
  kind = "ghost",
  block,
  children,
  onClick,
  disabled,
  danger,
}) {
  const { theme, accent } = useT();
  const base = {
    fontFamily: SANS,
    fontSize: 14,
    padding: "12px 18px",
    borderRadius: 4,
    cursor: disabled ? "not-allowed" : "pointer",
    opacity: disabled ? 0.4 : 1,
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    gap: 10,
    width: block ? "100%" : "auto",
    border: `1px solid ${theme.clear}`,
    fontWeight: 500,
    transition: "background-color 120ms, border-color 120ms, color 120ms, opacity 120ms",
    userSelect: "none",
  };
  let sx;
  if (kind === "primary") {
    sx = {
      background: danger ? SEMANTIC.errFill : accent.soft,
      border: `1px solid ${danger ? SEMANTIC.err : accent.hex}`,
      color: danger ? SEMANTIC.err : accent.hex,
    };
  } else if (kind === "solid") {
    sx = { background: accent.hex, color: theme.bg, fontWeight: 600 };
  } else {
    sx = {
      background: theme.clear,
      border: `1px solid ${danger ? SEMANTIC.err : theme.line}`,
      color: danger ? SEMANTIC.err : theme.text,
    };
  }
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      style={{ ...base, ...sx }}
    >
      {children}
    </button>
  );
}

export function ScreenHeader({ title, leading }) {
  const { theme } = useT();
  return (
    <header style={{ flexShrink: 0, padding: "16px 18px", borderBottom: `1px solid ${theme.line}`, display: "flex", alignItems: "center", gap: 10 }}>
      {leading}
      <h1 style={{ margin: 0, minWidth: 0, fontFamily: SANS, fontSize: 22, lineHeight: 1.2, fontWeight: 600, color: theme.text }}>{title}</h1>
    </header>
  );
}

export function TermHeading({ children, muted, style }) {
  const { theme } = useT();
  return (
    <div
      style={{
        fontFamily: SANS,
        fontSize: 14,
        fontWeight: 500,
        display: "flex",
        gap: 8,
        alignItems: "center",
        color: muted ? theme.textDim : theme.text,
        ...style,
      }}
    >
      <span>{children}</span>
    </div>
  );
}

export function KV({ label, value, accent: useAccent, mono = true, hint }) {
  const { theme, accent } = useT();
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
      <div
        style={{
          fontFamily: SANS,
          fontSize: 12,
          color: theme.textDim,
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
        }}
      >
        <span>{label}</span>
        {hint && (
          <span
            style={{
              color: theme.textMute,
              textTransform: "none",
              letterSpacing: 0,
            }}
          >
            {hint}
          </span>
        )}
      </div>
      <div
        style={{
          fontFamily: mono ? MONO : SANS,
          fontSize: 15,
          fontWeight: 500,
          color: useAccent ? accent.hex : theme.text,
          whiteSpace: "nowrap",
          overflow: "hidden",
          textOverflow: "ellipsis",
        }}
      >
        {value}
      </div>
    </div>
  );
}

export function ExpandSection({ label, summary, defaultOpen = false, children }) {
  const { theme } = useT();
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div
      style={{
        border: `1px solid ${theme.line}`,
        borderRadius: 4,
        background: theme.panel,
      }}
    >
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        style={{
          width: "100%",
          padding: "14px 14px",
          background: theme.clear,
          border: "none",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
          cursor: "pointer",
          color: theme.text,
        }}
      >
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            alignItems: "flex-start",
            gap: 3,
          }}
        >
          <span
            style={{
              fontFamily: SANS,
              fontSize: 14,
              color: theme.text,
            }}
          >
            {label}
          </span>
          {summary && (
            <span
              style={{
                fontFamily: SANS,
                fontSize: 12,
                color: theme.textDim,
              }}
            >
              {summary}
            </span>
          )}
        </div>
        <span
          style={{
            fontFamily: SANS,
            fontSize: 18,
            color: theme.textDim,
            transition: "transform .2s",
            transform: open ? "rotate(90deg)" : "rotate(0deg)",
          }}
        >
          ›
        </span>
      </button>
      {open && (
        <div style={{ borderTop: `1px solid ${theme.line}`, padding: 14 }}>
          {children}
        </div>
      )}
    </div>
  );
}

export function Field({
  label,
  value,
  onChange,
  type = "text",
  placeholder,
  rows,
  disabled,
  hint,
}) {
  const { theme } = useT();
  const common = {
    width: "100%",
    minWidth: 0,
    padding: "10px 12px",
    fontFamily: SANS,
    fontSize: 16,
    borderRadius: 4,
    border: `1px solid ${theme.lineHi}`,
    background: theme.bgInk,
    color: theme.text,
  };
  return (
    <label style={{ display: "flex", flexDirection: "column", minWidth: 0, gap: 6 }}>
      <span
        style={{
          fontFamily: SANS,
          fontSize: 13,
          color: theme.textDim,
          overflowWrap: "anywhere",
        }}
      >
        {label}
      </span>
      {rows ? (
        <textarea
          style={{ ...common, resize: "vertical", minHeight: rows * 22 }}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          rows={rows}
          disabled={disabled}
        />
      ) : (
        <input
          style={common}
          type={type}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          disabled={disabled}
        />
      )}
      {hint && (
        <span style={{ fontFamily: SANS, fontSize: 12, color: theme.textDim, lineHeight: 1.4 }}>
          {hint}
        </span>
      )}
    </label>
  );
}

export function CheckRow({ label, checked, onChange, disabled }) {
  const { theme, accent } = useT();
  return (
    <label
      style={{
        display: "flex",
        alignItems: "center",
        gap: 10,
        cursor: disabled ? "default" : "pointer",
        fontFamily: SANS,
        fontSize: 14,
        color: theme.text,
      }}
    >
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        disabled={disabled}
        style={{ accentColor: accent.hex }}
      />
      {label}
    </label>
  );
}
