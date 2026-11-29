import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { startVisiblePolling } from "./visiblePolling.js";

/** State lives above the tab screens; the backend owns the run and survives WebView reloads. */
export function useProfileChecks(configRevision) {
  const [checks, setChecks] = useState({ revision: -1, running: false, completed: 0, total: 0, results: [] });
  const [ready, setReady] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState("");
  const startingRef = useRef(false);
  const mounted = useRef(false);

  const accept = useCallback((next) => {
    if (!mounted.current) return;
    setChecks((previous) => next.revision >= previous.revision ? next : previous);
    setReady(true);
    setError((previous) => previous === "profile_checks_unavailable" ? "" : previous);
  }, []);

  const refresh = useCallback(async () => {
    try {
      accept(await invoke("get_profile_checks_cmd"));
    } catch {
      if (mounted.current) setError("profile_checks_unavailable");
    }
  }, [accept]);

  useEffect(() => {
    mounted.current = true;
    let unlisten = () => {};
    let disposed = false;
    (async () => {
      try {
        const un = await listen("profile-checks", (event) => accept(event.payload));
        if (disposed) un();
        else unlisten = un;
      } catch {
        // Visible polling also recovers missed events and runs started before this WebView mounted.
      }
    })();
    const stopPolling = startVisiblePolling({ task: refresh, intervalMs: 2000 });
    return () => {
      mounted.current = false;
      disposed = true;
      unlisten();
      stopPolling();
    };
  }, [accept, refresh]);

  useEffect(() => { refresh(); }, [configRevision, refresh]);

  const start = useCallback(async () => {
    if (startingRef.current || checks.running || !ready) return;
    startingRef.current = true;
    setStarting(true);
    setError("");
    try {
      accept(await invoke("check_all_profiles_cmd"));
    } catch (failure) {
      if (mounted.current) {
        setError(String(failure) === "profile_checks_running"
          ? "profile_checks_locked" : "profile_checks_start_failed");
      }
      await refresh();
    } finally {
      startingRef.current = false;
      if (mounted.current) setStarting(false);
    }
  }, [accept, checks.running, ready, refresh]);

  const stop = useCallback(async () => {
    try {
      accept(await invoke("cancel_profile_checks_cmd"));
    } catch {
      if (mounted.current) setError("profile_checks_unavailable");
    }
  }, [accept]);

  return { checks, ready, starting, error, start, stop };
}
