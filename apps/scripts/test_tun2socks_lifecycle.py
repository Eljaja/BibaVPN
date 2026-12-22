#!/usr/bin/env python3
"""Run the Android engine ownership regressions on a host JVM, without Android/ADB."""
from pathlib import Path

if __package__:
    from .run_kotlin_driver import run_kotlin_driver
else:
    from run_kotlin_driver import run_kotlin_driver

ROOT = Path(__file__).resolve().parents[2]
LIFECYCLE = ROOT / "apps/bibavpn-desktop/src-tauri/android-bibavpn-extras/java/dev/bibavpn/Tun2socksLifecycle.kt"
DRIVER = ROOT / "apps/scripts/tun2socks_lifecycle_driver.kt"


if __name__ == "__main__":
    run_kotlin_driver(LIFECYCLE, DRIVER, "Tun2socks_lifecycle_driverKt")
