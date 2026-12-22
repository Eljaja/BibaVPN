#!/usr/bin/env python3
"""Run the Android wake, handover, and recovery regressions on a host JVM."""
from pathlib import Path

if __package__:
    from .run_kotlin_driver import run_kotlin_driver
else:
    from run_kotlin_driver import run_kotlin_driver

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "apps/bibavpn-desktop/src-tauri/android-bibavpn-extras/java/dev/bibavpn/UnlockRestartPolicy.kt"
DRIVER = ROOT / "apps/scripts/unlock_restart_policy_driver.kt"


def test_restart_policy() -> None:
    run_kotlin_driver(POLICY, DRIVER, "Unlock_restart_policy_driverKt")


if __name__ == "__main__":
    test_restart_policy()
