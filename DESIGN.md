# BibaVPN interface

The React interface in `apps/bibavpn-desktop/ui/` is shared by desktop and Android. It uses a dark background, a white primary accent, and restrained colors for connection and check results. The launcher icon and existing BibaVPN assets remain unchanged.

## Sources of truth

- `ui/src/index.css`: CSS tokens, global typography, focus, reduced motion, and responsive bounds.
- `ui/src/theme.js`: theme values exposed to React components.
- `ui/src/ui/primitives.jsx`: buttons, fields, checkboxes, and disclosures.
- `ui/src/screens/`: connection, profiles, and settings screens.
- `ui/src/i18n.js`: Russian and English interface text.

Paths above are relative to `apps/bibavpn-desktop/`. Reuse these tokens and components instead of adding another palette or font stack.

## Text and typography

Use the body sans face for headings, labels, navigation, buttons, errors, and help. Reserve monospace for addresses, package identifiers, and measurements. Labels use sentence case without extra letter spacing.

State what the user can do or what happened. Do not add slogans, claims of protection, instructions that repeat a button, or explanations of internal implementation. Keep concrete constraints where they affect an action. Errors and profile-check progress remain visible.

The interface applies the writing guidance in [no-ai-slop](https://github.com/petergyang/no-ai-slop) and the app-screen checks in [Hallmark](https://github.com/nutlope/hallmark). This is a VPN application, so marketing heroes, stock photographs, and promotional sections do not apply.

## Layout

Keep the three existing destinations: connection, profiles, and settings. The main connection action, current status, selected server, and actual session measurements lead the connection screen. Do not display metrics that the client does not measure.

Profiles show the saved endpoints, selection actions, and per-profile check results. Batch checking has one start action, progress, and a stop action. Avoid a paragraph describing the check next to these controls.

Settings put common profile and connection controls first. Technical transport settings remain available under Advanced. Keep all existing field bindings, persistence behavior, and security constraints.

Use a bounded, centered application container on wide screens. Each scrolling screen must fit within the shell, leaving navigation and footer actions visible. Android content must respect system bars, display cutouts, and the on-screen keyboard across all screens and dialogs. Save and navigation actions remain above the keyboard.

## States and accessibility

- Use native disabled controls as well as a visible disabled treatment.
- Give interactive controls an immediate visible keyboard focus indicator.
- Keep readable text and control contrast on dark surfaces.
- Prevent horizontal scrolling at narrow widths.
- Respect reduced-motion preferences. Animation conveys state, not decoration.
- Keep connection and check errors actionable and separate from success results.

## Verification

Check the actual Android app after changing shared UI or system insets. Exercise all three screens, both interface languages, Advanced settings, profile-check progress and cancellation, and navigation during a check. Verify narrow and wide layouts with Hallmark's app scope and inspect the rendered result. Preserve saved profiles when updating the installed APK.
