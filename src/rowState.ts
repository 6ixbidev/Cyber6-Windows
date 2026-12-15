/* Pure config-row state helpers (v0.2.9 regression-proofing).
 *
 * The v0.2.8 bug: pressing Test all on the built-in Cyber6
 * subscription showed only the country under each config — the
 * ping result was measured but the row never rendered it (the
 * meta line was gated on !builtin). These helpers pin the state
 * contract independently of rendering: ping-progress and
 * country-progress streams must never wipe each other, whatever
 * order they interleave in. */

export type PingOutcome =
  | { kind: "delay"; ms: number }
  | { kind: "failed"; reason: string }
  | { kind: "skipped" };

export interface RowProfile {
  id: string;
  pingMs?: number;
}

export interface RowCountry {
  id: string;
  code?: string | null;
  country?: string | null;
}

/** Android ping color bands: <=400 green, 400-700 yellow,
 *  700-1000 orange, >1000 (and failed) red. */
export function pingBand(ms?: number): "idle" | "green" | "yellow" | "orange" | "red" {
  if (ms == null) return "idle";
  if (ms < 0) return "red";
  if (ms <= 400) return "green";
  if (ms <= 700) return "yellow";
  if (ms <= 1000) return "orange";
  return "red";
}

/** Apply one streamed ping result to the profile list. Only the
 *  target row's pingMs changes; every other field (and row) is
 *  untouched, so a country update landing in the same tick can
 *  never erase it. Skipped outcomes change nothing. */
export function applyPingToProfiles<T extends RowProfile>(
  profiles: T[], id: string, outcome: PingOutcome,
): T[] {
  if (outcome.kind === "skipped") return profiles;
  const pingMs = outcome.kind === "delay" ? outcome.ms : -2;
  return profiles.map((p) => (p.id === id ? { ...p, pingMs } : p));
}

/** Merge one streamed country answer. Countries live in their
 *  own map, keyed by profile id — merging one must not disturb
 *  ping outcomes or other rows' countries. */
export function mergeCountry<C extends RowCountry>(
  countries: Record<string, C>, answer: C,
): Record<string, C> {
  return { ...countries, [answer.id]: answer };
}

/** What a config row shows for ping, for EVERY row including
 *  built-in subscription configs (v0.2.9: built-in rows hid the
 *  whole meta line, so Test all looked like it did nothing). */
export function rowPingState(
  section: string,
  testing: boolean,
  outcome: PingOutcome | undefined,
  storedPingMs: number | undefined,
): { visible: boolean; kind: "testing" | "failed" | "delay" | "untested"; ms?: number } {
  if (section !== "v2ray") return { visible: false, kind: "untested" };
  if (testing) return { visible: true, kind: "testing" };
  if (outcome?.kind === "delay") return { visible: true, kind: "delay", ms: outcome.ms };
  if (outcome?.kind === "failed") return { visible: true, kind: "failed" };
  if (storedPingMs != null && storedPingMs >= 0)
    return { visible: true, kind: "delay", ms: storedPingMs };
  if (storedPingMs != null && storedPingMs < 0) return { visible: true, kind: "failed" };
  return { visible: true, kind: "untested" };
}

/** Split a config name into text / flag-emoji parts (v0.2.10).
 *  Windows renders regional-indicator pairs as bare letters
 *  («Cyber6 - IT»), so the UI renders the real flag image inline
 *  in place of each pair, exactly like Android «Cyber6 - 🇮🇹».
 *  The underlying name is never modified. */
export type NamePart = { kind: "text"; text: string } | { kind: "flag"; code: string };
export function parseNameFlags(name: string): NamePart[] {
  const parts: NamePart[] = [];
  const re = /[\u{1F1E6}-\u{1F1FF}]{2}/gu;
  let last = 0;
  for (const m of name.matchAll(re)) {
    const idx = m.index ?? 0;
    if (idx > last) parts.push({ kind: "text", text: name.slice(last, idx) });
    const code = [...m[0]]
      .map((c) => String.fromCharCode(65 + (c.codePointAt(0) ?? 0) - 0x1f1e6))
      .join("");
    parts.push({ kind: "flag", code });
    last = idx + m[0].length;
  }
  if (last < name.length) parts.push({ kind: "text", text: name.slice(last) });
  return parts.length ? parts : [{ kind: "text", text: name }];
}

export interface SortableProfile extends RowProfile { name: string; pinned?: boolean }

/** Ordering rule for EVERY sort (default / name / ping, incl.
 *  live ping re-sorts): selected first, then pinned, then the
 *  rest — each group keeping the order the active sort gave it. */
export function orderSelectedPinned<T extends SortableProfile>(
  profiles: T[], selectedId: string | null | undefined,
): T[] {
  const sel = profiles.find((p) => p.id === selectedId);
  const rest = profiles.filter((p) => p.id !== selectedId);
  const pinned = rest.filter((p) => p.pinned);
  const others = rest.filter((p) => !p.pinned);
  return [...(sel ? [sel] : []), ...pinned, ...others];
}

/** Long IPv6 for the COUNTRY card: >18 chars shorten with a
 *  middle «…» to ≤18 chars so the IP Point line under it always
 *  shows (full address stays in the tooltip). */
export function shortenIp(ip: string): string {
  if (!ip.includes(":") || ip.length <= 18) return ip;
  return `${ip.slice(0, 8)}…${ip.slice(-9)}`;
}

/** IP Point colour band: 80+ green, 55–79 yellow, 35–54
 *  orange, <35 red. */
export function ipPointBand(n: number): "green" | "yellow" | "orange" | "red" {
  if (n >= 80) return "green";
  if (n >= 55) return "yellow";
  if (n >= 35) return "orange";
  return "red";
}

/** Android live ping sort (user rule 2026-12-09): measured
 *  configs first by ascending ping, untested (incl. currently
 *  testing) in the middle by name, timeouts/failed last by name.
 *  The selected config is ALWAYS first, in every state. */
export function sortByPingLive<T extends SortableProfile>(
  profiles: T[],
  outcomes: Record<string, PingOutcome>,
  testingIds: ReadonlySet<string>,
  selectedId: string | null | undefined,
): T[] {
  const rank = (p: T): number => {
    if (testingIds.has(p.id) && !outcomes[p.id]) return 1;
    const o = outcomes[p.id];
    if (o?.kind === "delay") return 0;
    if (o?.kind === "failed") return 2;
    if (p.pingMs != null && p.pingMs >= 0) return 0;
    if (p.pingMs != null && p.pingMs < 0) return 2;
    return 1;
  };
  const ms = (p: T): number => {
    const o = outcomes[p.id];
    return o?.kind === "delay" ? o.ms : (p.pingMs ?? Number.MAX_SAFE_INTEGER);
  };
  const sorted = [...profiles].sort((a, b) =>
    rank(a) - rank(b)
    || (rank(a) === 0 ? ms(a) - ms(b) || a.name.localeCompare(b.name)
      : a.name.localeCompare(b.name)));
  // Selected first, then pinned (by ping among themselves),
  // then the rest — same rule as every other sort.
  return orderSelectedPinned(sorted, selectedId);
}

/** Android re-sort cadence during a ping test: re-sort after
 *  every 5 completed tests (not on every result, not only at
 *  the end). Returns the cadence bucket for a completed count. */
export function resortBucket(done: number): number {
  return Math.floor(done / 5);
}
