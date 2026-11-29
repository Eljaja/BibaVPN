import assert from "node:assert/strict";
import test from "node:test";
import { removeFailedProfiles, removeProfile } from "./profileUtils.js";

function config(ids = ["a", "b", "c"], active = "b") {
  return {
    active_profile_id: active,
    profiles: ids.map((id) => ({ id, name: id, server: `${id}.example` })),
    language: "ru",
    settings: { split: ["example.org"] },
  };
}

test("bulk removal only removes explicit failures and preserves survivors and settings", () => {
  const cfg = config(["failed", "passed", "pending", "checking", "cancelled", "untested", "unknown"], "passed");
  const results = ["failed", "passed", "pending", "checking", "cancelled", "untested"]
    .map((status) => ({ profileId: status, status }));
  const next = removeFailedProfiles(cfg, results);
  assert.deepEqual(next.profiles.map((profile) => profile.id), ["passed", "pending", "checking", "cancelled", "untested", "unknown"]);
  assert.equal(next.active_profile_id, "passed");
  assert.equal(next.settings, cfg.settings);
  assert.equal(next.language, cfg.language);
  assert.equal(next.profiles[0], cfg.profiles[1]);
  assert.equal(cfg.profiles.length, 7);
});

test("a failed connected profile survives bulk removal even when another profile is selected", () => {
  const cfg = config();
  const next = removeFailedProfiles(cfg, [
    { profileId: "a", status: "failed" },
    { profileId: "b", status: "failed" },
  ], "a");
  assert.deepEqual(next.profiles, [cfg.profiles[0], cfg.profiles[2]]);
  assert.equal(next.active_profile_id, "a");
});

test("all failures retain the selected existing profile instead of creating an empty replacement", () => {
  const cfg = config();
  const next = removeFailedProfiles(cfg, cfg.profiles.map((profile) => ({ profileId: profile.id, status: "failed" })));
  assert.deepEqual(next.profiles, [cfg.profiles[1]]);
  assert.equal(next.active_profile_id, "b");
});

test("removing the selected profile selects a survivor without changing its data", () => {
  const cfg = config();
  const next = removeProfile(cfg, "b");
  assert.deepEqual(next.profiles, [cfg.profiles[0], cfg.profiles[2]]);
  assert.equal(next.active_profile_id, "a");
  assert.equal(next.settings, cfg.settings);
});

test("last-profile, missing-profile and non-failed removals are no-ops", () => {
  const cfg = config(["a"], "a");
  assert.equal(removeProfile(cfg, "a"), cfg);
  assert.equal(removeProfile(cfg, "missing"), cfg);
  assert.equal(removeFailedProfiles(cfg, [{ profileId: "a", status: "passed" }]), cfg);
  assert.equal(removeFailedProfiles(cfg, [{ profileId: "a", status: "failed" }], "a"), cfg);
});
