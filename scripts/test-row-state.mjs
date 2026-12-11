/* Frontend row-state regression tests (v0.2.9).
 * Run: node scripts/test-row-state.mjs
 * Simulates ping-progress and country-progress events interleaving
 * in both orders, plus the built-in-row ping visibility contract. */
import assert from "node:assert";
import {
  pingBand, applyPingToProfiles, mergeCountry, rowPingState,
  parseNameFlags, sortByPingLive, resortBucket,
} from "../src/rowState.ts";

// Android color bands, boundaries included.
assert.equal(pingBand(undefined), "idle");
assert.equal(pingBand(0), "green");
assert.equal(pingBand(400), "green");
assert.equal(pingBand(401), "yellow");
assert.equal(pingBand(700), "yellow");
assert.equal(pingBand(701), "orange");
assert.equal(pingBand(1000), "orange");
assert.equal(pingBand(1001), "red");
assert.equal(pingBand(-2), "red");

// Interleaving: country first, then ping — ping must land.
let profiles = [
  { id: "a", pingMs: undefined },
  { id: "b", pingMs: 120 },
];
let countries = {};
countries = mergeCountry(countries, { id: "a", code: "NL", country: "Netherlands" });
profiles = applyPingToProfiles(profiles, "a", { kind: "delay", ms: 250 });
assert.equal(profiles[0].pingMs, 250);
assert.equal(profiles[1].pingMs, 120, "other row untouched");
assert.equal(countries.a.code, "NL", "country survives ping update");

// Interleaving: ping first, then country — ping must survive.
profiles = applyPingToProfiles(profiles, "b", { kind: "failed", reason: "timeout" });
countries = mergeCountry(countries, { id: "b", code: "DE", country: "Germany" });
assert.equal(profiles[1].pingMs, -2);
assert.equal(countries.b.code, "DE");
assert.equal(countries.a.code, "NL", "other country untouched");

// Skipped outcome changes nothing (same array reference).
const before = profiles;
assert.equal(applyPingToProfiles(profiles, "a", { kind: "skipped" }), before);

// Row ping visibility: V2Ray rows always show ping state —
// including built-in subscription rows (the v0.2.8 bug hid the
// whole meta line for them, so Test all appeared to do nothing).
assert.deepEqual(rowPingState("v2ray", true, undefined, undefined),
  { visible: true, kind: "testing" });
assert.deepEqual(rowPingState("v2ray", false, { kind: "delay", ms: 88 }, undefined),
  { visible: true, kind: "delay", ms: 88 });
assert.deepEqual(rowPingState("v2ray", false, { kind: "failed", reason: "x" }, 50),
  { visible: true, kind: "failed" });
assert.deepEqual(rowPingState("v2ray", false, undefined, 300),
  { visible: true, kind: "delay", ms: 300 });
assert.deepEqual(rowPingState("v2ray", false, undefined, -2),
  { visible: true, kind: "failed" });
assert.deepEqual(rowPingState("v2ray", false, undefined, undefined),
  { visible: true, kind: "untested" });
// Ping stays V2Ray-only.
assert.equal(rowPingState("wireguard", false, { kind: "delay", ms: 10 }, 10).visible, false);
assert.equal(rowPingState("masque", true, undefined, undefined).visible, false);


// Flag emoji in names split into real-flag parts (v0.2.10:
// «Cyber6 - 🇮🇹» must never render as «Cyber6 - IT» letters).
assert.deepEqual(parseNameFlags("Cyber6 - \u{1F1EE}\u{1F1F9}"),
  [{ kind: "text", text: "Cyber6 - " }, { kind: "flag", code: "IT" }]);
assert.deepEqual(parseNameFlags("\u{1F1F3}\u{1F1F1} NL \u{1F1E9}\u{1F1EA}"),
  [{ kind: "flag", code: "NL" }, { kind: "text", text: " NL " },
   { kind: "flag", code: "DE" }]);
assert.deepEqual(parseNameFlags("plain"), [{ kind: "text", text: "plain" }]);

// Live ping sort (Android): measured asc, untested by name in
// the middle, failed last, selected always first.
const rows = [
  { id: "sel", name: "Zulu", pingMs: undefined },
  { id: "slow", name: "Slow", pingMs: 900 },
  { id: "fast", name: "Fast", pingMs: 80 },
  { id: "mid-b", name: "Beta", pingMs: undefined },
  { id: "mid-a", name: "Alpha", pingMs: undefined },
  { id: "dead", name: "Dead", pingMs: -2 },
];
assert.deepEqual(
  sortByPingLive(rows, {}, new Set(), "sel").map((p) => p.id),
  ["sel", "fast", "slow", "mid-a", "mid-b", "dead"]);
// Selected pinned first even when failed / slowest.
assert.equal(sortByPingLive(rows, { sel: { kind: "failed", reason: "x" } },
  new Set(), "sel")[0].id, "sel");
// Streaming outcomes re-rank: newly measured jumps ahead of
// untested, newly failed drops last, still-testing stays middle
// (its stale stored ping does not count mid-test).
const streamed = sortByPingLive(rows, {
  "mid-b": { kind: "delay", ms: 50 },
  fast: { kind: "failed", reason: "timeout" },
}, new Set(["slow", "mid-a"]), "sel").map((p) => p.id);
assert.deepEqual(streamed, ["sel", "mid-b", "mid-a", "slow", "dead", "fast"]);
// No selected id: pure Android order.
assert.deepEqual(sortByPingLive(rows, {}, new Set(), null).map((p) => p.id),
  ["fast", "slow", "mid-a", "mid-b", "sel", "dead"]);
// Re-sort cadence: every 5 completed tests.
assert.equal(resortBucket(0), 0);
assert.equal(resortBucket(4), 0);
assert.equal(resortBucket(5), 1);
assert.equal(resortBucket(9), 1);
assert.equal(resortBucket(10), 2);

console.log("row-state tests: all passed");
