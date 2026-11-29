/** Regenerate every platform icon from src-tauri/icons/icon.png. */
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { run } from "@tauri-apps/cli";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(scriptDir, "..", "..");
const iconsDir = path.join(root, "src-tauri", "icons");
const uiPublic = path.join(root, "ui", "public");

const generatedDir = fs.mkdtempSync(path.join(os.tmpdir(), "bibavpn-icons-"));
try {
  await run([
    "icon",
    path.join(iconsDir, "icon.png"),
    "--output", generatedDir,
    "--ios-color", "#0c0f12",
  ]);
  // Generate without existing platform artwork, and keep the master unchanged.
  fs.rmSync(path.join(generatedDir, "icon.png"));
  fs.cpSync(generatedDir, iconsDir, { recursive: true });
} finally {
  fs.rmSync(generatedDir, { recursive: true, force: true });
}

// Android's adaptive icon background must match the Tauri source artwork.
fs.writeFileSync(
  path.join(iconsDir, "android", "values", "ic_launcher_background.xml"),
  '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n  <color name="ic_launcher_background">#0c0f12</color>\n</resources>\n',
);
fs.mkdirSync(uiPublic, { recursive: true });
fs.copyFileSync(path.join(iconsDir, "32x32.png"), path.join(uiPublic, "favicon.png"));
console.log("Updated desktop, Android, iOS, and favicon assets from", path.join(iconsDir, "icon.png"));
