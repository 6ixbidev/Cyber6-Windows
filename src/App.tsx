import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { strings, Strings } from "./i18n";
import cyber6Logo from "./assets/cyber6-logo.png";
import { FlagIcon, NameWithFlags, countryCodeFromName } from "./flags";
import { applyPingToProfiles, ipPointBand, mergeCountry, orderSelectedPinned, pingBand, resortBucket, rowPingState, shortenIp, sortByPingLive } from "./rowState";
import {
  AppData, ConnState, ConnStatus, Family, Language, NetworkInfo, PingOutcome, PingProgressEvent,
  PickedApp, PingResult, Profile, ProfileCountry, Protocol, RoutingRule, ScanHit, ScanProgressEvent, Settings, SniHit,
  SpeedResult, Subscription, UpdateInfo, UsageDay, defaultData,
} from "./types";

/**
 * Cyber6 Windows frontend — recreation of the Android UI
 * (MainActivity hero/drawer/import sheet, ProfileDetailActivity,
 * SettingsActivity grouping, Scanner/SpeedTest/Routing/PerApp/Usage).
 * Share VPN screens/controls are intentionally omitted (user rule).
 * In a plain browser (dev) state persists to localStorage and every
 * backend-only action fails gracefully with a notice.
 */
const inTauri = "__TAURI_INTERNALS__" in window;

/** Backend connect-guard rejection ("already connecting/connected;
 *  disconnect first"). This raw internal message must never reach
 *  the user: connect paths retry through it, and say() maps any
 *  other surfacing of it to a clean localized message. */
const CONNECT_GUARD = /already connecting|already connected|disconnect first/i;
const isConnectGuard = (err: unknown) => CONNECT_GUARD.test(String(err));

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke: tauriInvoke } = await import("@tauri-apps/api/core");
  return tauriInvoke<T>(cmd, args);
}

/* Per-app tunnel entries: bare exe names typed by hand
   (chrome.exe) and full exe paths picked in File Explorer.
   Dedupe mirrors cyber6-core `process_entries_duplicate`:
   case-insensitive, a bare name duplicates a path with the
   same basename, two same-basename paths in different
   folders are different apps. */
const isProcessPath = (entry: string) => entry.includes("\\") || entry.includes("/");
const processBasename = (entry: string) => entry.split(/[\\/]/).pop() ?? entry;
function processDuplicate(a: string, b: string): boolean {
  const x = a.toLowerCase(), y = b.toLowerCase();
  if (x === y) return true;
  if (!isProcessPath(a) && isProcessPath(b)) return x === processBasename(b).toLowerCase();
  if (isProcessPath(a) && !isProcessPath(b)) return processBasename(a).toLowerCase() === y;
  return false;
}
/** Merge new entries into the selection; returns the merged
 *  list and how many were actually added (rest were dupes). */
function mergeProcessEntries(existing: string[], added: string[]): { list: string[]; addedCount: number } {
  const list = [...existing];
  let addedCount = 0;
  for (const raw of added) {
    const entry = raw.trim();
    if (entry && !list.some((e) => processDuplicate(e, entry))) {
      list.push(entry);
      addedCount++;
    }
  }
  return { list, addedCount };
}

/* ---------------- vendored QR encoder (byte mode, EC level L, v1–9) ----------------
   No QR library exists in package.json and no new deps are allowed, so a
   compact encoder lives here. Returns a module matrix, or null if too long. */
const QR_L: { ec: number; blocks: [number, number][] }[] = [
  { ec: 7, blocks: [[1, 19]] }, { ec: 10, blocks: [[1, 34]] },
  { ec: 15, blocks: [[1, 55]] }, { ec: 20, blocks: [[1, 80]] },
  { ec: 26, blocks: [[1, 108]] }, { ec: 18, blocks: [[2, 68]] },
  { ec: 20, blocks: [[2, 78]] }, { ec: 24, blocks: [[2, 97]] },
  { ec: 30, blocks: [[2, 116]] },
];
const QR_ALIGN = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46]];
const QR_REMAINDER = [0, 7, 7, 7, 7, 7, 0, 0, 0];
const QR_VERSION_INFO: Record<number, number> = { 7: 0x07c94, 8: 0x085bc, 9: 0x09a99 };
const GF_EXP = new Array(512).fill(0), GF_LOG = new Array(256).fill(0);
for (let i = 0, x = 1; i < 255; i++) { GF_EXP[i] = x; GF_LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
const gfMul = (a: number, b: number) => (a && b ? GF_EXP[GF_LOG[a] + GF_LOG[b]] : 0);

function qrMatrix(text: string): boolean[][] | null {
  const bytes = new TextEncoder().encode(text);
  let version = 0, dataCw = 0;
  for (let v = 1; v <= 9; v++) {
    const total = QR_L[v - 1].blocks.reduce((s, [n, d]) => s + n * d, 0);
    if (4 + 8 + bytes.length * 8 <= total * 8) { version = v; dataCw = total; break; }
  }
  if (!version) return null;
  const bits: number[] = [];
  const push = (val: number, len: number) => { for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1); };
  push(0b0100, 4); push(bytes.length, 8);
  bytes.forEach((b) => push(b, 8));
  push(0, Math.min(4, dataCw * 8 - bits.length));
  while (bits.length % 8) bits.push(0);
  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  for (let pad = 0xec; data.length < dataCw; pad ^= 0xec ^ 0x11) data.push(pad);
  // split into blocks, Reed–Solomon EC, interleave
  const { ec, blocks } = QR_L[version - 1];
  const gen = [1];
  for (let i = 0; i < ec; i++) { const g = new Array(gen.length + 1).fill(0); gen.forEach((c, j) => { g[j] ^= c; g[j + 1] ^= gfMul(c, GF_EXP[i]); }); gen.splice(0, gen.length, ...g); }
  const dataBlocks: number[][] = [], ecBlocks: number[][] = [];
  let off = 0;
  for (const [count, len] of blocks) for (let k = 0; k < count; k++) {
    const block = data.slice(off, off + len); off += len; dataBlocks.push(block);
    const rem = new Array(ec).fill(0);
    for (const b of block) { const f = b ^ rem.shift()!; rem.push(0); gen.slice(1).forEach((c, j) => { rem[j] ^= gfMul(c, f); }); }
    ecBlocks.push(rem);
  }
  const finalBits: number[] = [];
  const interleave = (arrs: number[][]) => { for (let i = 0; ; i++) { let any = false; for (const a of arrs) if (i < a.length) { any = true; push2(a[i]); } if (!any) break; } };
  const push2 = (val: number) => { for (let i = 7; i >= 0; i--) finalBits.push((val >> i) & 1); };
  interleave(dataBlocks); interleave(ecBlocks);
  for (let i = 0; i < QR_REMAINDER[version - 1]; i++) finalBits.push(0);
  // matrix + function patterns
  const size = version * 4 + 17;
  const m: (boolean | null)[][] = Array.from({ length: size }, () => new Array(size).fill(null));
  const set = (x: number, y: number, v: boolean) => { if (x >= 0 && y >= 0 && x < size && y < size) m[y][x] = v; };
  const finder = (cx: number, cy: number) => {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      set(cx + dx, cy + dy, d !== 2 && d !== 4);
    }
  };
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  // Alignment before timing: patterns centred on the timing lines exist.
  for (const cy of QR_ALIGN[version - 1]) for (const cx of QR_ALIGN[version - 1]) {
    if (m[cy][cx] !== null) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++)
      set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }
  for (let i = 8; i < size - 8; i++) {
    if (m[6][i] === null) set(i, 6, i % 2 === 0);
    if (m[i][6] === null) set(6, i, i % 2 === 0);
  }
  set(8, size - 8, true); // dark module
  for (let i = 0; i < 9; i++) { if (m[8][i] === null) m[8][i] = false; if (m[i][8] === null) m[i][8] = false; }
  for (let i = 0; i < 8; i++) { if (m[8][size - 1 - i] === null) m[8][size - 1 - i] = false; if (m[size - 1 - i][8] === null) m[size - 1 - i][8] = false; }
  if (version >= 7) {
    const info = QR_VERSION_INFO[version];
    for (let i = 0; i < 18; i++) { const bit = ((info >> i) & 1) === 1; set(Math.floor(i / 3), i % 3 + size - 11, bit); set(i % 3 + size - 11, Math.floor(i / 3), bit); }
  }
  // data placement (mask 2: column % 3 === 0) + format info for EC-L/mask2
  let bitIdx = 0, upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const y = upward ? size - 1 - vert : vert;
      for (const x of [right, right - 1]) {
        if (m[y][x] === null) {
          let bit = bitIdx < finalBits.length ? finalBits[bitIdx++] === 1 : false;
          if (x % 3 === 0) bit = !bit;
          m[y][x] = bit;
        }
      }
    }
    upward = !upward;
  }
  let fmt = 0b01010 << 10; // EC level L (01) + mask 010
  let rem = fmt;
  for (let i = 14; i >= 10; i--) if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
  fmt = (fmt | rem) ^ 0x5412;
  const fmtBit = (i: number) => ((fmt >> i) & 1) === 1;
  for (let i = 0; i <= 5; i++) set(8, i, fmtBit(i));
  set(8, 7, fmtBit(6)); set(8, 8, fmtBit(7)); set(7, 8, fmtBit(8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, fmtBit(i));
  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, fmtBit(i));
  for (let i = 8; i < 15; i++) set(8, size - 15 + i, fmtBit(i));
  set(8, size - 8, true);
  return m.map((row) => row.map((c) => c === true));
}

function QrSvg({ text, tooLong }: { text: string; tooLong: string }) {
  const matrix = useMemo(() => qrMatrix(text), [text]);
  if (!matrix) return <p className="hint">{tooLong}</p>;
  const n = matrix.length, quiet = 4, total = n + quiet * 2;
  const d = matrix.flatMap((row, y) => row.map((c, x) => (c ? `M${x + quiet} ${y + quiet}h1v1h-1z` : ""))).join("");
  return (
    <div className="qr-box">
      <svg viewBox={`0 0 ${total} ${total}`} width={260} height={260} role="img" aria-label="QR">
        <rect width={total} height={total} fill="#fff" />
        <path d={d} fill="#000" />
      </svg>
    </div>
  );
}

/* ---------------- browser-dev fallback parser (Rust is authoritative) ---------------- */
const PROTOCOL_BY_SCHEME: Record<string, Protocol> = {
  vless: "vless", vmess: "vmess", trojan: "trojan", ss: "shadowsocks",
  hysteria2: "hysteria2", hy2: "hysteria2", tuic: "tuic",
};
function hash(s: string): number { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return h; }
function parseLinkLocal(raw: string): Profile | null {
  const text = raw.trim();
  if (text.includes("[Interface]")) {
    const endpoint = /Endpoint\s*=\s*([^\s:]+):(\d+)/i.exec(text);
    if (!endpoint) return null;
    const awg = /\b(Jc|Jmin|Jmax|S1|H1)\s*=/i.test(text);
    return { id: `local-${Math.abs(hash(text))}`, name: endpoint[1], family: "wireGuard",
      protocol: awg ? "amneziaWg" : "wireGuard", server: endpoint[1], port: Number(endpoint[2]),
      params: {}, rawLink: text, createdAt: Date.now() };
  }
  const protocol = PROTOCOL_BY_SCHEME[text.split("://")[0]?.toLowerCase()];
  if (!protocol) return null;
  try {
    if (protocol === "vmess") {
      const json = JSON.parse(atob(text.slice("vmess://".length)));
      return { id: `local-${Math.abs(hash(text))}`, name: json.ps || json.add, family: "v2ray",
        protocol, server: json.add, port: Number(json.port), params: {}, rawLink: text, createdAt: Date.now() };
    }
    const url = new URL(text);
    return { id: `local-${Math.abs(hash(text))}`, name: decodeURIComponent(url.hash.slice(1)) || url.hostname,
      family: "v2ray", protocol, server: url.hostname, port: Number(url.port),
      params: Object.fromEntries(url.searchParams), rawLink: text, createdAt: Date.now() };
  } catch { return null; }
}

const BADGE: Record<Protocol, string> = {
  vless: "VLESS", vmess: "VMESS", trojan: "TROJAN", shadowsocks: "SS",
  hysteria2: "HY2", tuic: "TUIC", wireGuard: "WG", amneziaWg: "AWG", masque: "MASQUE",
};
const GLYPH: Record<string, string> = { VLESS: "VL", VMESS: "VM", TROJAN: "TR", SS: "SS", HY2: "H2", TUIC: "TU", WG: "WG", AWG: "AW", MASQUE: "MQ" };
const TINT: Record<string, string> = { VLESS: "#159bff", VMESS: "#b388ff", TROJAN: "#ff8a80", SS: "#64ffda", HY2: "#ff80c8", TUIC: "#4fc3f7", WG: "#69f0ae", AWG: "#ffcc80", MASQUE: "#ffb74d" };

function formatBytes(n: number): string {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"]; let v = n, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

/* Hero Download/Upload rate math. Totals are session-cumulative
   bytes from the backend; the rate is the delta over the real
   interval between the two samples that produced them.
   - Unchanged totals => rate 0. (The old code skipped the
     update when totals were unchanged, so the last burst's
     rate stayed on the cards forever while idle.)
   - A new session (profile/state change, or totals going
     backwards on switch/resume/recovery) re-baselines: totals
     shown, rate 0, never a diff against the old session.
   - Samples landing <0.5 s after the previous one (queued /
     overlapping polls resolving together) keep the previous
     baseline and rate; dividing their delta by ~0 produced
     absurd fake speeds. The next regular poll then averages
     over the full interval.
   Returns the traffic to show (null = keep previous rates,
   update totals only) and the sample to baseline on next. */
type TrafficSample = { down: number; up: number; at: number; pid: string | null; state: ConnState };
function nextTraffic(
  prev: TrafficSample | null,
  s: { downloadBytes: number; uploadBytes: number; profileId?: string | null; state: ConnState },
  now: number,
): { rates: { downRate: number; upRate: number } | null; sample: TrafficSample | null } {
  const pid = s.profileId ?? null;
  if (s.state !== "connected")
    return { rates: { downRate: 0, upRate: 0 }, sample: null };
  const sample: TrafficSample = { down: s.downloadBytes, up: s.uploadBytes, at: now, pid, state: s.state };
  if (!prev || prev.pid !== pid || prev.state !== "connected"
      || s.downloadBytes < prev.down || s.uploadBytes < prev.up)
    return { rates: { downRate: 0, upRate: 0 }, sample };
  const dt = (now - prev.at) / 1000;
  if (dt < 0.5) return { rates: null, sample: prev };
  return {
    rates: {
      downRate: (s.downloadBytes - prev.down) / dt,
      upRate: (s.uploadBytes - prev.up) / dt,
    },
    sample,
  };
}
function pingColor(ms?: number): string {
  // Android bands (rowState.pingBand): <=400 green, 400-700
  // yellow, 700-1000 orange, >1000/failed red.
  switch (pingBand(ms)) {
    case "green": return "var(--good)";
    case "yellow": return "var(--ping-yellow)";
    case "orange": return "var(--ping-orange)";
    case "red": return "var(--red)";
    default: return "var(--idle-dot)";
  }
}
function downloadFile(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  const a = document.createElement("a"); a.href = url; a.download = name; a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 4000);
}
async function copyText(text: string): Promise<boolean> {
  try { await navigator.clipboard.writeText(text); return true; } catch { return false; }
}

function Toggle({ on, onClick, label }: { on: boolean; onClick: () => void; label: string }) {
  return <button className={on ? "toggle on" : "toggle"} aria-pressed={on} aria-label={label} onClick={onClick}><span /></button>;
}
function SettingRow({ label, sub, children, onClick }: { label: string; sub?: string; children?: React.ReactNode; onClick?: () => void }) {
  const inner = (<><span className="grow">{label}{sub && <small>{sub}</small>}</span>{children}</>);
  return onClick
    ? <button className="setting-row" onClick={onClick}>{inner}<span className="val">›</span></button>
    : <div className="setting-row">{inner}</div>;
}

/**
 * Connect hero ring — exact port of Android ConnectButtonView
 * (Widgets.kt onDraw, 248dp view => 248-unit viewBox, 1 unit = 1dp):
 * rOut=114, glass band r=92 (glow stroke 38 @ alpha 30/255, band
 * stroke 26 @ 95/255, neon core r=86 stroke 5 @ 255, edge lines
 * r=107/77 stroke 1.6 @ 130/255), disc r=74 with the radial sheen
 * (centre offset -0.35r/-0.4r, radius 1.5r, stops accent@70/255,
 * DISC_FILL@0.55, accent@46/255), power glyph r=17 at cy-16
 * (280° arc from -50°, stem -1.32r..-0.08r, stroke 4.6) and the
 * 14.5 bold label at cy+34, letter-spacing .08em (ASCII only —
 * CSS letter-spacing would break Persian joining).
 *
 * Animation (all transform/opacity, compositor-only):
 *  - CONNECTING chase arc: 105° segment on r=86, stroke 8, round
 *    caps, white-hot 16° tip, 1100 ms/rev linear (arcAnimator).
 *  - CONNECTING sonar wave: 1400 ms linear (sonarAnimator).
 *  - CONNECTED pulse wave: 2600 ms linear, fainter (pulseAnimator).
 *  - Accent colour: 450 ms Argb transition (setAccent animator;
 *    same 450 ms as the status headline / card chrome in
 *    MainActivity), accelerate-decelerate easing.
 *  - Press: whole ring scales to .965 in 110 ms, back in 160 ms.
 * (Android's sonar/pulse/sweep animators run but their phases are
 * not drawn in the current onDraw; the waves here realise the
 * documented intent at the animator timings. The 7000 ms sweep
 * gradient highlight and gradientEnd() are likewise undrawn on
 * Android, so they are not invented here.)
 *
 * Isolation: memoized on (mode, accent, label) with a stable
 * onPress, so the 2 s stats poll / 1 s timer / stage-text changes
 * never re-render it. The arc layer is ALWAYS mounted and only
 * play-state/opacity toggle, so its phase never resets between
 * Finding/Smart/Connecting substates (Android keeps arcAngle
 * across modes the same way) and it stops the moment the mode
 * resolves. Only the wave layer remounts on a real mode change,
 * matching Android restarting sonar/pulse phase from 0 per mode.
 */
type RingMode = "idle" | "connecting" | "connected" | "error";
const HeroRing = memo(function HeroRing({ mode, accent, label, ariaLabel, onPress }: {
  mode: RingMode; accent: string; label: string; ariaLabel: string; onPress: () => void;
}) {
  const wave = mode === "connecting" ? "sonar" : mode === "connected" ? "pulse" : "off";
  return (
    <div className={mode === "error" ? "ring-wrap ring-error" : "ring-wrap"} style={{
      "--accent": accent,
      // Android: connected glow uses STATE_GREEN_SOFT, not the accent.
      "--glow-accent": mode === "connected" ? "#3da56b" : accent,
    } as React.CSSProperties}>
      <svg key={wave} className={`ring-wave-svg ${wave}`} viewBox="0 0 248 248" aria-hidden>
        <circle className="ring-wave" cx="124" cy="124" r="107" />
      </svg>
      <svg className="ring-static" viewBox="0 0 248 248" aria-hidden>
        <defs>
          <radialGradient id="ring-disc-grad" gradientUnits="userSpaceOnUse"
            cx="98.1" cy="94.4" r="111">
            <stop offset="0" className="disc-stop-a" />
            <stop offset="0.55" className="disc-stop-b" />
            <stop offset="1" className="disc-stop-c" />
          </radialGradient>
        </defs>
        <circle className="ring-glow" cx="124" cy="124" r="92" />
        <circle className="ring-band" cx="124" cy="124" r="92" />
        <circle className="ring-core" cx="124" cy="124" r="86" />
        <circle className="ring-edge" cx="124" cy="124" r="107" />
        <circle className="ring-edge" cx="124" cy="124" r="77" />
        <circle className="ring-disc" cx="124" cy="124" r="74" fill="url(#ring-disc-grad)" />
        {/* Power glyph: 280° arc from -50° + stem, r=17 at (124,108). */}
        <path className="ring-glyph" d="M134.93 94.98 A17 17 0 1 1 113.07 94.98" />
        <path className="ring-glyph" d="M124 85.56 L124 106.64" />
        <text className={/^[\x00-\x7F]+$/.test(label) ? "ring-label-svg ls" : "ring-label-svg"}
          x="124" y="158" textAnchor="middle">{label}</text>
      </svg>
      <svg className={mode === "connecting" ? "ring-arc-svg spinning" : "ring-arc-svg"}
        viewBox="0 0 248 248" aria-hidden>
        {/* r=86, circumference 540.4: 105° = 157.6, tip 16° = 24.0. */}
        <circle className="ring-arc" cx="124" cy="124" r="86" strokeDasharray="157.6 382.8" />
        <circle className="ring-arc-tip" cx="124" cy="124" r="86"
          strokeDasharray="24 516.4" strokeDashoffset="-133.6" />
      </svg>
      <button className="ring-btn" onClick={onPress} aria-label={ariaLabel} />
    </div>
  );
});

/** Android GlyphView line icons (Widgets.kt), same normalized paths:
 *  Bolt=V2Ray, Shield=WireGuard, Mask=MASQUE, Signal/Globe/Gauge/List
 *  for the info-card columns. Stroke-only, currentColor. */
function Glyph({ kind, size = 22 }: { kind: string; size?: number }) {
  const common = {
    fill: "none", stroke: "currentColor", strokeWidth: 1.8,
    strokeLinecap: "round" as const, strokeLinejoin: "round" as const,
  };
  return (
    <svg className="glyph-svg" viewBox="0 0 24 24" width={size} height={size} aria-hidden>
      {kind === "bolt" && <path {...common} d="M13.2 3.4 6.7 13h4.3l-1 7.6 7.3-10h-4.6z" />}
      {kind === "shield" && (<>
        <path {...common} d="M12 2.6 19.7 5.3v6.2c0 4.8-3.2 7.9-7.7 9.9-4.5-2-7.7-5.1-7.7-9.9V5.3z" />
        <path {...common} d="m8.6 12 2.7 2.7 4.3-5.5" />
      </>)}
      {kind === "mask" && (<>
        <rect {...common} x="1.9" y="7.2" width="20.2" height="9.6" rx="4.8" />
        <circle cx="8.2" cy="12" r="1.25" fill="currentColor" />
        <circle cx="15.8" cy="12" r="1.25" fill="currentColor" />
      </>)}
      {kind === "signal" && (<>
        <path {...common} d="M5.6 10.4a9 9 0 0 1 12.8 0" />
        <path {...common} d="M8.3 13.1a5.2 5.2 0 0 1 7.4 0" />
        <circle cx="12" cy="16.6" r="1.5" fill="currentColor" />
      </>)}
      {kind === "globe" && (<>
        <circle {...common} cx="12" cy="12" r="8.6" />
        <ellipse {...common} cx="12" cy="12" rx="4.3" ry="8.6" />
        <path {...common} d="M3.4 12h17.2" />
      </>)}
      {kind === "gauge" && (<>
        <path {...common} d="M4.2 19.5a9.1 9.1 0 1 1 15.6 0" />
        <path {...common} d="m12 13.4 4.4-4.9" />
        <circle cx="12" cy="13.4" r="1.4" fill="currentColor" />
      </>)}
      {kind === "list" && (<>
        {[6.7, 12, 17.3].map((y) => (
          <g key={y}>
            <circle cx="4.8" cy={y} r="1.3" fill="currentColor" />
            <path {...common} d={`M8.2 ${y}h12.4`} />
          </g>
        ))}
      </>)}
    </svg>
  );
}

/** One config card, memoized with a stable key (profile id) and
 *  stable callbacks: select/pin reorders reuse the same DOM
 *  nodes — no flicker, no vanish, no entry-animation replay.
 *  The small pushpin sits at the card's physical top-right in
 *  its own touch area, clear of the Details button (the card
 *  reserves a right column for it in styles.css); pinned cards
 *  get a brighter border + glow. */
const ConfigCard = memo(function ConfigCard({ p, isSel, builtin, section, outcome,
  testing, pinging, countryCode, countryLabel, t,
  onSelect, onPin, onDetails, onPing, onContext, registerRef }: {
  p: Profile; isSel: boolean; builtin: boolean; section: Family;
  outcome?: PingOutcome; testing: boolean; pinging: boolean;
  countryCode?: string | null; countryLabel: string; t: Strings;
  onSelect: (p: Profile) => void; onPin: (p: Profile) => void;
  onDetails: (id: string) => void; onPing: (id: string) => void;
  onContext: (p: Profile) => void;
  registerRef: (id: string, el: HTMLDivElement | null) => void;
}) {
  const rp = rowPingState(section, testing, outcome, p.pingMs);
  return (
    <div ref={(el) => registerRef(p.id, el)}
      className={`config${isSel ? " selected" : ""}${p.pinned ? " pinned" : ""}`}
      onClick={() => onSelect(p)} role="button" tabIndex={0}
      onKeyDown={(e) => e.key === "Enter" && onSelect(p)}
      onContextMenu={(e) => { e.preventDefault(); onContext(p); }}>
      <button type="button" className={p.pinned ? "pin-btn pinned" : "pin-btn"}
        aria-pressed={!!p.pinned} aria-label={p.pinned ? t.unpin : t.pin}
        title={p.pinned ? t.unpin : t.pin}
        onClick={(e) => { e.stopPropagation(); onPin(p); }}
        onKeyDown={(e) => e.stopPropagation()}
        onContextMenu={(e) => e.stopPropagation()}>
        <svg viewBox="0 0 24 24" width="17" height="17" aria-hidden>
          <path d="M16 9V4h1c.55 0 1-.45 1-1s-.45-1-1-1H7c-.55 0-1 .45-1 1s.45 1 1 1h1v5c0 1.66-1.34 3-3 3H4v2h7v7h2v-7h7v-2h-1c-1.66 0-3-1.34-3-3z"
            fill={p.pinned ? "currentColor" : "none"}
            stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
        </svg>
      </button>
      {!builtin && (
        <span className="proto-icon" style={{ color: TINT[BADGE[p.protocol]], borderColor: TINT[BADGE[p.protocol]], background: `${TINT[BADGE[p.protocol]]}26` }}>
          {GLYPH[BADGE[p.protocol]]}
        </span>
      )}
      <div className="config-main">
        <strong><NameWithFlags name={p.name} /></strong>
        <small dir="ltr">{p.server}:{p.port}</small>
        <span className="config-meta">
          <span className="config-country">
            <FlagIcon code={countryCode} />
            <span>{countryLabel}</span>
          </span>
          {/* Ping state on EVERY V2Ray row, built-in
              subscription rows included (v0.2.9). */}
          {rp.visible && (<>
            <span className="pdot" style={{
              background: rp.kind === "testing" ? "var(--neon)"
                : rp.kind === "failed" ? "var(--red)" : pingColor(rp.ms) }} />
            {!builtin && BADGE[p.protocol]}
            <span style={{ color: rp.kind === "delay" ? pingColor(rp.ms)
              : rp.kind === "failed" ? "var(--red)" : undefined }}>
              {!builtin ? " · " : ""}{rp.kind === "testing" ? t.testing
                : rp.kind === "failed" ? t.testFailed
                : rp.kind === "delay" ? `${rp.ms} ms` : t.notTested}
            </span>
          </>)}
        </span>
      </div>
      <div className="config-actions">
        <button className="outline small" onClick={(e) => { e.stopPropagation(); onDetails(p.id); }}>
          {t.details} ›</button>
        {section === "v2ray" && (
          <button className="outline small" disabled={testing || pinging}
            onClick={(e) => { e.stopPropagation(); onPing(p.id); }}>
            {testing ? "…" : t.pingBtn}</button>
        )}
        {/* Spacer keeps card height identical selected or not,
            so selecting never clips/shifts the list. */}
        <span className="selected-mark" style={{ visibility: isSel ? "visible" : "hidden" }}>
          ✓ {t.selected}</span>
      </div>
    </div>
  );
});

type View = "home" | "profiles" | "general" | "routing" | "v2raySettings" | "wgSettings"
  | "masqueSettings" | "support" | "backup" | "speed" | "usage" | "scanner" | "masqueEndpoints" | "masqueSni" | "detail" | "log";

/** Legacy «Add site — Iran mode» entries (section removed as
 *  redundant with Routing rules) fold into Domain/Direct rules. */
function iranSitesToRules(sites: unknown, rules: RoutingRule[]): RoutingRule[] {
  if (!Array.isArray(sites)) return rules;
  const out = [...rules];
  for (const raw of sites) {
    const site = String(raw).trim().toLowerCase()
      .replace(/^https?:\/\//, "").split("/")[0].trim();
    if (site && !out.some((r) => r.kind === "domain" && r.action === "direct"
      && r.value.toLowerCase() === site))
      out.push({ kind: "domain", value: site, action: "direct" });
  }
  return out;
}

export default function App() {
  const [data, setData] = useState<AppData>(() => {
    try {
      const saved = localStorage.getItem(inTauri ? "cyber6-windows-overlay" : "cyber6-windows-data");
      if (saved) {
        const parsed = JSON.parse(saved);
        if (!inTauri) {
          const settings = { ...defaultData.settings, ...parsed.settings };
          settings.routingRules = iranSitesToRules(parsed.settings?.iranSites, settings.routingRules ?? []);
          delete settings.iranSites;
          return { ...defaultData, ...parsed, settings };
        }
        // Tauri: backend is authoritative; only frontend-only prefs overlay.
        // Legacy overlay iranSites ride along as pending direct rules,
        // merged into the backend rules on first refresh (see refresh()).
        const { iranSites, ...overlay } = parsed;
        return { ...defaultData, settings: { ...defaultData.settings, ...overlay,
          routingRules: iranSitesToRules(iranSites, []) } };
      }
    } catch { /* defaults */ }
    return defaultData;
  });
  const [section, setSection] = useState<Family>("v2ray");
  const [view, setView] = useState<View>("home");
  const [drawer, setDrawer] = useState(false);
  const [conn, setConn] = useState<ConnState>("disconnected");
  const [scanLabel, setScanLabel] = useState("");
  /* Health verdict (Android healthFailReason/healthRetryAt):
     named reason + retry countdown under the hero title,
     Retry button skips the countdown. retryIn ticks locally
     each second and re-syncs from every backend poll. */
  const [failReason, setFailReason] = useState<"noInternet" | "configDead" | null>(null);
  const [retryIn, setRetryIn] = useState<number | null>(null);
  const [failTunnelUp, setFailTunnelUp] = useState(false);
  const [smartTesting, setSmartTesting] = useState(false);
  const applyVerdict = (st: ConnStatus) => {
    setFailReason((cur) => (cur === (st.failReason ?? null) ? cur : (st.failReason ?? null)));
    setRetryIn((cur) => (cur === (st.retryInSecs ?? null) ? cur : (st.retryInSecs ?? null)));
    setFailTunnelUp((cur) => (cur === !!st.failTunnelUp ? cur : !!st.failTunnelUp));
    setSmartTesting((cur) => (cur === !!st.smartTesting ? cur : !!st.smartTesting));
  };
  useEffect(() => {
    if (retryIn == null || retryIn <= 0) return;
    const id = window.setInterval(
      () => setRetryIn((cur) => (cur == null ? cur : Math.max(0, cur - 1))), 1000);
    return () => window.clearInterval(id);
  }, [retryIn != null]);
  const [connectedId, setConnectedId] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [noticeOk, setNoticeOk] = useState(false);
  const noticeTimer = useRef<number | null>(null);
  const [traffic, setTraffic] = useState({ down: 0, up: 0, downRate: 0, upRate: 0 });
  const [sessionSec, setSessionSec] = useState(0);
  const [importOpen, setImportOpen] = useState(false);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [scannerId, setScannerId] = useState<string | null>(null);
  const [group, setGroup] = useState<string>("all"); // all | manual | subscription id
  const [search, setSearch] = useState("");
  /* Sort mode lives in persisted Settings (backend data.json),
     so closing and reopening the app restores the same sort. */
  const sort = data.settings.configSortMode ?? "default";
  const setSort = (mode: "default" | "ping" | "name") =>
    updateSettings({ configSortMode: mode });
  const [pinging, setPinging] = useState(false);
  const [pingOutcomes, setPingOutcomes] = useState<Record<string, PingOutcome>>({});
  const [pingTesting, setPingTesting] = useState<ReadonlySet<string>>(new Set());
  const [pingProgress, setPingProgress] = useState({ done: 0, total: 0 });
  const [livePingOrder, setLivePingOrder] = useState<string[] | null>(null);
  const [logCount, setLogCount] = useState<number | null>(null);
  const [netInfo, setNetInfo] = useState<NetworkInfo | null>(null);
  const [netLoading, setNetLoading] = useState(false);
  const [countries, setCountries] = useState<Record<string, ProfileCountry>>({});
  /* Best-effort exe icons for picked-path entries, keyed by
     path; null = extraction failed, row shows name + path. */
  const [appIcons, setAppIcons] = useState<Record<string, string | null>>({});
  /* Fetch icons for saved picked paths (e.g. after restart);
     picked-now icons arrive with the picker result itself. */
  useEffect(() => {
    if (!inTauri) return;
    for (const entry of data.settings.tunnelProcesses) {
      if (!isProcessPath(entry) || entry in appIcons) continue;
      setAppIcons((m) => ({ ...m, [entry]: null }));
      invoke<string | null>("app_icon", { path: entry })
        .then((icon) => { if (icon) setAppIcons((m) => ({ ...m, [entry]: icon })); })
        .catch(() => undefined);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data.settings.tunnelProcesses]);
  const [pingPulse, setPingPulse] = useState(0);
  const [menu, setMenu] = useState<null | { title: ReactNode; items: { label: string; danger?: boolean; action: () => void }[] }>(null);
  const [subMenuId, setSubMenuId] = useState<string | null>(null);
  const [addSubOpen, setAddSubOpen] = useState(false);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [busy, setBusy] = useState("");
  const [, setHelperOk] = useState<boolean | null>(null);
  const [appVersion, setAppVersion] = useState(__APP_VERSION__);
  /* Update prompt: a real dialog that stays until the user
     chooses Download/Later — the old auto-check only toasted
     (auto-dismissed in seconds, no way to act on it), so an
     available update on app open was effectively invisible. */
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateOpening, setUpdateOpening] = useState(false);
  const updateCheckedRef = useRef(false);
  useEffect(() => {
    if (!inTauri || updateCheckedRef.current) return;
    updateCheckedRef.current = true;
    invoke<UpdateInfo>("check_update").then((info) => {
      if (info.available) setUpdateInfo(info);
    }).catch(() => undefined); // auto-check failure stays silent (offline etc.)
  }, []);
  useEffect(() => {
    if (!inTauri) return;
    import("@tauri-apps/api/app").then(({ getVersion }) => getVersion())
      .then((v) => { if (v) setAppVersion(v); }).catch(() => undefined);
  }, []);
  const [stageLog, setStageLog] = useState<string[]>([]);
  const connectTimer = useRef<number | null>(null);
  // Manual cancel while Connecting must land on blue Disconnected,
  // never red — even if the connect promise/poll resolves late
  // with an error caused by the cancel itself.
  const manualCancelRef = useRef(false);
  // Connect-press bookkeeping: generation invalidates stale
  // attempts/retries; started-at debounces accidental double-clicks
  // (a second press must not instantly cancel the first).
  const connectGenRef = useRef(0);
  const connectStartedAtRef = useRef(0);
  const lastTraffic = useRef<TrafficSample | null>(null);
  // Status polls can overlap (a slow core-stats read outlasts
  // the 2 s interval); only the newest poll may apply, or an
  // older sample landing late moves totals/rates backwards.
  const trafficPollSeq = useRef(0);
  const trafficAppliedSeq = useRef(0);
  const backStack = useRef<View[]>([]);
  const pingRun = useRef<{ id: number; cancelled: boolean; ids: Set<string> }>({ id: 0, cancelled: false, ids: new Set() });
  const lastResortBucket = useRef(0);
  const rowRefs = useRef(new Map<string, HTMLDivElement>());
  /* Config-list scroll preservation across select/pin reorders:
     capture the scroller's scrollTop before the reorder and
     restore it in a layout effect after — the list must not
     jump, flicker or replay any entry animation. */
  const mainRef = useRef<HTMLElement | null>(null);
  const pendingListScrollRef = useRef<number | null>(null);
  const pingingRef = useRef(false);
  const preserveListScroll = useCallback(() => {
    pendingListScrollRef.current = mainRef.current?.scrollTop ?? null;
    // Kill any in-flight row glide so select/pin never animates.
    rowRefs.current.forEach((el) => el.getAnimations?.().forEach((a) => a.cancel()));
  }, []);
  const prevRowRects = useRef(new Map<string, number>());
  const prevRowOrder = useRef<string>("");
  const connRef = useRef<ConnState>("disconnected");
  const connectedIdRef = useRef<string | null>(null);
  // Session-timer bookkeeping: previous (state, profile) pair, and
  // the last backend elapsed sync, so a poll-driven switch/resume
  // keeps the backend's (already reset) value while a purely local
  // switch/resume resets to 0 immediately, before the next poll.
  const prevConnRef = useRef<{ conn: ConnState; id: string | null }>({ conn: "disconnected", id: null });
  const sessionSyncRef = useRef<{ id: string | null; state: ConnState; at: number } | null>(null);

  const t: Strings = strings[data.settings.language];
  const rtl = data.settings.language === "fa";
  // Safety net: the raw backend connect-guard message is never
  // shown, whichever path surfaces it — always the clean text.
  /* Every status message is a transient toast: it appears, then
     auto-dismisses — never fixed text pinned to a page (the old
     inline notice stayed at the top of the profiles screen
     forever, e.g. "Added" after a subscription update).
     durationMs=0 keeps a progress message (e.g. contacting
     Cloudflare) until the next say() replaces it. */
  const say = (msg: string, ok = false, durationMs?: number) => {
    if (noticeTimer.current !== null) { window.clearTimeout(noticeTimer.current); noticeTimer.current = null; }
    const text = isConnectGuard(msg) ? t.connectionBusy : msg;
    setNotice(text);
    setNoticeOk(ok);
    if (!text) return;
    const ms = durationMs ?? Math.min(ok ? 8000 : 12000,
      Math.max(ok ? 3000 : 6000, text.length * 60));
    if (ms > 0) noticeTimer.current = window.setTimeout(() => {
      noticeTimer.current = null; setNotice("");
    }, ms);
  };
  useEffect(() => () => {
    if (noticeTimer.current !== null) window.clearTimeout(noticeTimer.current);
  }, []);

  /* Session timer: the backend's sessionElapsedSecs is
     authoritative (it resets on every successful connect, switch,
     Smart re-pick and resume); the UI only ticks +1 s locally
     between the 2 s polls and re-syncs on every poll. Entering
     connecting/disconnected/failed always zeroes it, so time can
     never carry over across a protocol/server switch. Guarded
     setState: an unchanged value must not re-render (ring
     isolation — no renders beyond the existing 1 s tick). */
  const resetSession = () => setSessionSec((s) => (s === 0 ? s : 0));
  const syncSessionFromBackend = (s: ConnStatus) => {
    if (s.state === "connecting" || s.state === "disconnected" || s.state === "failed") {
      resetSession(); return;
    }
    if (!Number.isFinite(s.sessionElapsedSecs)) return;
    sessionSyncRef.current = { id: s.profileId ?? null, state: s.state, at: Date.now() };
    const elapsed = Math.max(0, Math.floor(s.sessionElapsedSecs));
    setSessionSec((prev) => (prev === elapsed || (elapsed === 0 && s.state === "scanning" && prev > 0) ? prev : elapsed));
  };

  /* theme: System resolves via prefers-color-scheme, live-updated */
  const [systemDark, setSystemDark] = useState(() => window.matchMedia("(prefers-color-scheme: dark)").matches);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const on = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener("change", on); return () => mq.removeEventListener("change", on);
  }, []);
  const resolvedTheme = data.settings.theme === "system" ? (systemDark ? "dark" : "light") : data.settings.theme;
  useEffect(() => {
    if (inTauri)
      invoke("set_titlebar_theme", { dark: resolvedTheme === "dark" }).catch(() => undefined);
  }, [resolvedTheme]);
  useEffect(() => {
    document.documentElement.lang = data.settings.language;
    document.documentElement.dir = rtl ? "rtl" : "ltr";
    document.documentElement.dataset.theme = resolvedTheme;
  }, [data.settings.language, resolvedTheme, rtl]);

  /* persist: browser = whole state; Tauri = frontend-only overlay
     (theme incl. System, perProcessMode — backend Settings has no
     System theme, so it must not be lost on reload). */
  useEffect(() => {
    try {
      if (!inTauri) localStorage.setItem("cyber6-windows-data", JSON.stringify(data));
      else localStorage.setItem("cyber6-windows-overlay", JSON.stringify({
        theme: data.settings.theme,
        perProcessMode: data.settings.perProcessMode ?? "all",
        // Instant restore on launch; backend Settings (loaded by
        // refresh) remains authoritative for the sort mode.
        configSortMode: data.settings.configSortMode ?? "default",
      }));
    } catch { /* storage unavailable */ }
  }, [data]);

  const legacyRulesMerged = useRef(false);
  async function refresh() {
    if (!inTauri) return;
    const fresh = await invoke<AppData>("get_state").catch(() => null);
    if (fresh && !legacyRulesMerged.current) {
      legacyRulesMerged.current = true;
      const pending = data.settings.routingRules ?? [];
      const merged = iranSitesToRules(
        pending.filter((r) => r.kind === "domain" && r.action === "direct").map((r) => r.value),
        fresh.settings.routingRules ?? []);
      if (merged.length !== (fresh.settings.routingRules ?? []).length) {
        fresh.settings.routingRules = merged;
        invoke("update_settings", { settings: { ...fresh.settings, shareVpn: false, shareHttp: false,
          theme: fresh.settings.theme } }).catch(() => undefined);
      }
    }
    if (fresh) setData((d) => ({
      ...fresh,
      profiles: fresh.profiles.map((fp) => {
        const local = d.profiles.find((x) => x.id === fp.id);
        let merged = fp;
        // A ping result that already landed via `ping-progress`
        // must not flicker away (see above); same for an
        // optimistic pin toggle the snapshot predates.
        if (merged.pingMs == null && local?.pingMs != null)
          merged = { ...merged, pingMs: local.pingMs };
        if (merged.pinned === undefined && local?.pinned)
          merged = { ...merged, pinned: local.pinned };
        // Reuse the local object when nothing changed so memoized
        // config rows don't re-render on every refresh.
        if (local && JSON.stringify(local) === JSON.stringify(merged)) return local;
        return merged;
      }),
      settings: {
        ...fresh.settings, shareVpn: false, shareHttp: false,
        theme: d.settings.theme, // overlay wins (System support)
        perProcessMode: d.settings.perProcessMode ?? "all",
      },
    }));
  }

  useEffect(() => {
    if (!inTauri) return;
    refresh();
    // Reopen rule: connection state comes from the helper, never cache.
    // Helper service installs/repairs itself automatically on
    // first run (single UAC prompt only if missing/stopped/
    // stale); no banner, no manual step. Failure surfaces as
    // a toast with the exact reason; connect retries.
    invoke<{ reachable: boolean; repaired?: boolean }>("install_helper")
      .then((h) => { setHelperOk(h.reachable); if (h.repaired) say(t.helperInstalled, true); })
      .catch((e) => { setHelperOk(false); say(String(e)); });
    invoke<ConnStatus>("connection_status").then((s) => {
      connRef.current = s.state; connectedIdRef.current = s.profileId ?? null;
      setConn(s.state); setConnectedId(s.profileId ?? null);
      setScanLabel(s.scanLabel ?? ""); applyVerdict(s);
      syncSessionFromBackend(s);
      const { sample } = nextTraffic(null, s, Date.now());
      lastTraffic.current = sample;
      setTraffic({ down: s.downloadBytes, up: s.uploadBytes, downRate: 0, upRate: 0 });
    }).catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!inTauri || (conn !== "connected" && conn !== "paused" && conn !== "connecting"
      && conn !== "checking" && conn !== "scanning" && conn !== "failed")) return;
    const id = window.setInterval(() => {
      const seq = ++trafficPollSeq.current;
      invoke<ConnStatus>("connection_status").then((s) => {
        if (seq <= trafficAppliedSeq.current) return; // stale poll
        trafficAppliedSeq.current = seq;
        // A poll that was in flight across a manual cancel must
        // not resurrect Connecting/Failed over blue Disconnected.
        if (manualCancelRef.current && connRef.current === "disconnected") return;
        // Guard every setState: unchanged conn/id/bytes must not
        // re-render the tree (and never disturb the hero ring).
        const prevState = connRef.current;
        if (connRef.current !== s.state) { connRef.current = s.state; setConn(s.state); }
        setScanLabel((cur) => (cur === (s.scanLabel ?? "") ? cur : (s.scanLabel ?? "")));
        applyVerdict(s);
        const pid = s.profileId ?? null;
        if (connectedIdRef.current !== pid) { connectedIdRef.current = pid; setConnectedId(pid); }
        // Auto-recovery (30s no download) may switch config /
        // apply a rescan winner in the background: reload data
        // so Selected + list match the backend selection.
        if (((prevState === "connecting" || prevState === "scanning" || prevState === "checking")
              && s.state === "connected") ||
            (pid != null && prevState === "connected"
              && (s.state === "connecting" || s.state === "scanning"))) refresh();
        // Authoritative elapsed on EVERY poll: a backend-side
        // switch/Smart re-pick/resume shows its reset value here,
        // never the previous session's carried-over time.
        syncSessionFromBackend(s);
        const { rates, sample } = nextTraffic(lastTraffic.current, s, Date.now());
        lastTraffic.current = sample;
        setTraffic((tr) => ({
          down: s.downloadBytes, up: s.uploadBytes,
          downRate: rates ? rates.downRate : tr.downRate,
          upRate: rates ? rates.upRate : tr.upRate,
        }));
        if (s.state === "failed" && prevState !== "failed" && !s.failReason) say(t.failed);
      }).catch(() => undefined);
      invoke<string[]>("get_stage_log").then((lines) =>
        setLogCount((c) => (c === lines.length ? c : lines.length))).catch(() => undefined);
    }, 1000);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conn]);

  /* Local 1 s tick between backend syncs; paused freezes (the
     backend resets on resume, mirrored below). */
  useEffect(() => {
    if (conn !== "connected" && conn !== "checking" && conn !== "scanning") return;
    const id = window.setInterval(() => setSessionSec((s) => s + 1), 1000);
    return () => window.clearInterval(id);
  }, [conn]);

  /* Immediate reset on local transitions, without waiting for a
     poll: entering connecting/disconnected/failed, switching to a
     different connected profile, or resuming from pause. A change
     that arrived via a poll is exempt — syncSessionFromBackend has
     already applied the backend's reset value for the new
     profile/state in the same batch (this also preserves the
     authoritative elapsed when reopening mid-session, where
     connectedId goes null -> id with a large backend value). */
  useEffect(() => {
    const prev = prevConnRef.current;
    const sync = sessionSyncRef.current;
    const justSynced = sync != null && sync.id === connectedId && sync.state === conn
      && Date.now() - sync.at < 1000;
    if (conn === "connecting" || conn === "disconnected" || conn === "failed") resetSession();
    else if (!justSynced && ((prev.id != null && connectedId != null && prev.id !== connectedId)
      || (prev.conn === "paused" && conn === "connected"))) resetSession();
    prevConnRef.current = { conn, id: connectedId };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conn, connectedId]);

  useEffect(() => { connRef.current = conn; connectedIdRef.current = connectedId; }, [conn, connectedId]);
  useEffect(() => { pingingRef.current = pinging; }, [pinging]);

  /* Direct/exit network info for the NETWORK | COUNTRY columns
     (Android DirectInfo/ExitInfo): fetched on launch and on every
     connect-state change; exit lookup retries at 2.5/7.5/15/30/60 s
     because cores report up before the path is ready (MASQUE: a
     raced direct answer must be replaced live, never pinned).
     Stale answers for a previous state/profile are dropped. */
  useEffect(() => {
    if (!inTauri) return;
    let dead = false;
    const key = `${conn}:${connectedId ?? ""}`;
    const fetchInfo = () => {
      setNetLoading(true);
      invoke<NetworkInfo>("network_info").then((info) => {
        if (dead) return;
        if (`${connRef.current}:${connectedIdRef.current ?? ""}` !== key
          && connRef.current !== "connecting" && connRef.current !== "checking"
          && connRef.current !== "scanning") return;
        setNetInfo(info);
      }).catch(() => undefined).finally(() => { if (!dead) setNetLoading(false); });
    };
    fetchInfo();
    const timers = conn === "connected"
      ? [2500, 7500, 15000, 30000, 60000].map((ms) => window.setTimeout(fetchInfo, ms)) : [];
    // Keep retrying while connected until COUNTRY resolves; a
    // blank card must heal itself, not wait for a state change.
    const retry = conn === "connected"
      ? window.setInterval(() => {
          setNetInfo((cur) => {
            if (!cur?.countryCode) fetchInfo();
            return cur;
          });
        }, 20000)
      : undefined;
    return () => {
      dead = true;
      timers.forEach((id) => window.clearTimeout(id));
      if (retry) window.clearInterval(retry);
    };
  }, [conn, connectedId]);

  const selected = data.profiles.find((p) => p.id === data.selected[section]);
  const connectedProfile = data.profiles.find((p) => p.id === connectedId);
  const isBuiltin = (p: Profile) =>
    p.subscriptionId != null && data.subscriptions.some((s) => s.id === p.subscriptionId && s.locked);

  const groupedProfiles = useMemo(() => {
    let list = data.profiles.filter((p) => p.family === section);
    if (section === "v2ray" && group !== "all")
      list = list.filter((p) => (group === "manual" ? !p.subscriptionId : p.subscriptionId === group));
    return list;
  }, [data.profiles, section, group]);

  const sectionProfiles = useMemo(() => {
    let list = groupedProfiles;
    const q = search.trim().toLowerCase();
    if (q) list = list.filter((p) => p.name.toLowerCase().includes(q)
      || BADGE[p.protocol].toLowerCase().includes(q) || p.server.toLowerCase().includes(q));
    // Android: "By ping" does not exist on WG/MASQUE pages.
    const effectiveSort = section !== "v2ray" && sort === "ping" ? "default" : sort;
    if (effectiveSort === "ping") {
      if (pinging && livePingOrder) {
        // Live re-sort snapshot, refreshed every 5 completed
        // tests like Android (see resort effect below); ping
        // values themselves still update row-by-row instantly.
        const idx = new Map(livePingOrder.map((id, i) => [id, i]));
        list = [...list].sort((a, b) => (idx.get(a.id) ?? 1e9) - (idx.get(b.id) ?? 1e9));
      } else {
        list = sortByPingLive(list, pingOutcomes, pingTesting, data.selected[section]);
      }
    }
    if (effectiveSort === "name") list = [...list].sort((a, b) => a.name.localeCompare(b.name));
    // Every sort: selected first, then pinned, then the rest
    // (ping sort already partitions this way; re-applying is
    // idempotent and also covers the live-order snapshot).
    return orderSelectedPinned(list, data.selected[section]);
  }, [groupedProfiles, data.selected, section, search, sort, pinging, pingTesting, pingOutcomes, livePingOrder]);

  /* Android live re-sort cadence: after every 5 completed ping
     tests the list re-sorts (measured asc, untested by name,
     failed last, selected pinned first) instead of waiting for
     the whole test to finish. */
  const pingBucket = resortBucket(pingProgress.done);
  useEffect(() => {
    if (!pinging || pingBucket === 0 || pingBucket === lastResortBucket.current) return;
    lastResortBucket.current = pingBucket;
    setLivePingOrder(sortByPingLive(
      groupedProfiles, pingOutcomes, pingTesting, data.selected[section],
    ).map((p) => p.id));
    // Snapshot at the bucket crossing only; outcomes/testing are
    // read as of that moment, not on every streamed result.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pingBucket, pinging]);

  /* FLIP: rows glide to their new slot ONLY on a live ping
     re-sort. Select/pin reorders are instant — no glide, no
     entry-animation replay, no vanish/flicker — and the list
     scroll position is restored exactly (preserveListScroll). */
  const rowOrderKey = sectionProfiles.map((p) => p.id).join(",");
  useLayoutEffect(() => {
    if (pendingListScrollRef.current != null && mainRef.current) {
      mainRef.current.scrollTop = pendingListScrollRef.current;
      pendingListScrollRef.current = null;
    }
    const rects = new Map<string, number>();
    rowRefs.current.forEach((el, id) => rects.set(id, el.getBoundingClientRect().top));
    if (pingingRef.current && view === "profiles" && prevRowOrder.current && prevRowOrder.current !== rowOrderKey) {
      rowRefs.current.forEach((el, id) => {
        const prev = prevRowRects.current.get(id);
        const now = rects.get(id);
        if (prev != null && now != null && Math.abs(prev - now) > 1)
          el.animate(
            [{ transform: `translateY(${prev - now}px)` }, { transform: "translateY(0)" }],
            { duration: 280, easing: "cubic-bezier(.42,0,.58,1)" },
          );
      });
    }
    prevRowRects.current = rects;
    prevRowOrder.current = rowOrderKey;
  }, [rowOrderKey, view]);

  function updateSettings(patch: Partial<Settings>) {
    const settings = { ...data.settings, ...patch, shareVpn: false, shareHttp: false };
    setData({ ...data, settings });
    if (inTauri)
      // Backend Theme has no "system" variant yet: send the resolved value,
      // keep the user's System choice in the frontend overlay.
      invoke("update_settings", { settings: { ...settings, theme: settings.theme === "system" ? resolvedTheme : settings.theme } })
        .catch((e) => say(String(e)));
  }

  /* Per-app tunnel: choose exe(s) in the native File Explorer
     dialog. Full paths persist in tunnelProcesses beside the
     hand-typed names and apply on the next connect, same as
     any other selection entry. */
  async function pickTunnelApps() {
    if (!inTauri) { say(t.tauriOnly); return; }
    try {
      const picked = await invoke<PickedApp[]>("pick_tunnel_apps", {
        title: t.chooseAppTitle, filterLabel: t.exeFilterLabel,
      });
      if (picked.length === 0) return; // cancelled
      setAppIcons((m) => {
        const next = { ...m };
        for (const app of picked) if (app.icon) next[app.path] = app.icon;
        return next;
      });
      const { list, addedCount } = mergeProcessEntries(
        data.settings.tunnelProcesses, picked.map((a) => a.path));
      if (addedCount === 0) { say(t.appAlreadyAdded); return; }
      updateSettings({ tunnelProcesses: list });
      say(t.appsAdded, true);
    } catch (e) { say(String(e)); }
  }

  function selectProfile(id: string) {
    preserveListScroll();
    const p = data.profiles.find((x) => x.id === id);
    if (p) { setData((d) => ({ ...d, selected: { ...d.selected, [p.family]: id } })); setSection(p.family); }
    if (inTauri) invoke("select_profile", { id }).catch((e) => say(String(e)));
  }

  /* Pin toggle: optimistic local flip (row reorders to
     selected → pinned → rest instantly, scroll preserved, no
     animation), backend `toggle_pin` persists it; a backend
     error reverts the flip and says so — never silent. */
  function togglePin(p: Profile) {
    preserveListScroll();
    const next = !p.pinned;
    setData((d) => ({ ...d, profiles: d.profiles.map((x) =>
      x.id === p.id ? { ...x, pinned: next } : x) }));
    if (!inTauri) return; // browser dev: localStorage persists it
    invoke("toggle_pin", { id: p.id }).catch((e) => {
      preserveListScroll();
      setData((d) => ({ ...d, profiles: d.profiles.map((x) =>
        x.id === p.id ? { ...x, pinned: !next } : x) }));
      say(String(e));
    });
  }

  async function importText(text: string): Promise<number> {
    const trimmed = text.trim();
    if (!trimmed) throw new Error(t.clipboardEmpty);
    if (inTauri) {
      if (trimmed.includes("[Interface]")) await invoke("import_wireguard_conf", { name: "", text: trimmed });
      else {
        const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        let ok = 0, lastErr: unknown = null;
        for (const line of lines) {
          try { await invoke("import_link", { link: line }); ok++; } catch (e) { lastErr = e; }
        }
        if (!ok) throw lastErr ?? new Error(t.importError);
        await refresh(); return ok;
      }
      await refresh(); return 1;
    }
    const lines = trimmed.includes("[Interface]") ? [trimmed] : trimmed.split(/\r?\n/).filter(Boolean);
    const parsed = lines.map(parseLinkLocal).filter((p): p is Profile => !!p);
    if (!parsed.length) throw new Error(t.importError);
    setData((d) => {
      const fresh = parsed.filter((p) => !d.profiles.some((x) => x.id === p.id));
      const sel = { ...d.selected };
      fresh.forEach((p) => { if (!sel[p.family]) sel[p.family] = p.id; });
      return { ...d, profiles: [...d.profiles, ...fresh], selected: sel };
    });
    setSection(parsed[0].family);
    return parsed.length;
  }

  /* connect state machine: Connected only after backend confirms;
     manual cancel while Connecting -> blue Disconnected, never red.
     A press in Failed (or Disconnected) ALWAYS starts a fresh
     attempt — no frontend guard blocks it. Accidental double-clicks
     are debounced silently (no error toast, and the second click
     does not cancel the attempt the first one just started). If the
     backend still answers with its connect-guard rejection (the
     previous session has not finished closing), the attempt retries
     itself a few times behind a clean "retrying" notice instead of
     surfacing the raw guard message or failing instantly. */
  function toggleConnect() {
    if (conn === "connecting" || conn === "checking" || conn === "scanning") {
      // Tap while Connecting (V2Ray) or Scanning/Connecting
      // (WireGuard/MASQUE) cancels immediately — no debounce
      // window may swallow the user's cancel. Land blue
      // Disconnected, never red; stop Smart, scan and engines.
      if (connectTimer.current) window.clearTimeout(connectTimer.current);
      connectGenRef.current++;
      manualCancelRef.current = true;
      // Synchronous: an in-flight status poll landing before
      // the conn effect runs must not resurrect Connecting/
      // Scanning/Failed over the blue Disconnected.
      connRef.current = "disconnected";
      setFailReason(null); setRetryIn(null); setFailTunnelUp(false); setSmartTesting(false);
      setConn("disconnected"); setScanLabel(""); say("");
      if (inTauri) {
        invoke("cancel_smart").catch(() => undefined);
        invoke("cancel_scan").catch(() => undefined);
        invoke("request_disconnect").catch(() => undefined);
      }
      return;
    }
    if (conn === "connected" || conn === "paused"
      || (conn === "failed" && failTunnelUp)) {
      // Red health verdict with the tunnel still up: the hero
      // button is Disconnect (Android), not a fresh connect.
      connectGenRef.current++;
      setFailReason(null); setRetryIn(null); setFailTunnelUp(false);
      setConn("disconnected"); setConnectedId(null);
      setTraffic({ down: 0, up: 0, downRate: 0, upRate: 0 }); lastTraffic.current = null;
      if (inTauri) invoke("request_disconnect").catch((e) => say(String(e)));
      return;
    }
    // disconnected | failed: always attempt.
    if (!selected) { say(t.selectConfig); return; }
    manualCancelRef.current = false;
    connectStartedAtRef.current = Date.now();
    const gen = ++connectGenRef.current;
    setConn("connecting"); setTraffic({ down: 0, up: 0, downRate: 0, upRate: 0 }); lastTraffic.current = null;
    const useSmart = section === "v2ray" && data.settings.smartConnect;
    const profileId = selected.id;
    say("");
    if (!inTauri) {
      connectTimer.current = window.setTimeout(() => { setConn("failed"); say(t.tauriOnly); }, 1200);
      return;
    }
    const attempt = (retriesLeft: number) => {
      invoke(useSmart ? "smart_connect" : "request_connect", { profileId }).then(
        async () => {
          if (connectGenRef.current !== gen) return;
          // Fresh session (Smart may have picked another profile;
          // the poll then syncs the backend's id + elapsed).
          resetSession();
          setConn("connected"); setConnectedId(profileId); say(""); await refresh();
        },
        (err: unknown) => {
          if (connectGenRef.current !== gen) return;
          if (manualCancelRef.current || String(err).includes("cancelled")) {
            setConn("disconnected"); say("");
          } else if (isConnectGuard(err) && retriesLeft > 0) {
            // Previous session still closing: stay in Connecting
            // and retry — never the raw guard toast, never red yet.
            say(t.connectRetrying, false, 0);
            connectTimer.current = window.setTimeout(() => {
              if (connectGenRef.current === gen && !manualCancelRef.current) attempt(retriesLeft - 1);
            }, 900);
          } else {
            setConn("failed");
            say(isConnectGuard(err) ? t.connectionBusy : String(err));
            invoke<{ reachable: boolean }>("helper_status")
              .then((h) => setHelperOk(h.reachable)).catch(() => setHelperOk(false));
          }
        },
      );
    };
    attempt(3);
  }

  async function pauseResume() {
    if (!inTauri) { say(t.tauriOnly); return; }
    try {
      if (conn === "connected") {
        await invoke("pause_connection"); setConn("paused");
        lastTraffic.current = null;
        setTraffic((tr) => ({ ...tr, downRate: 0, upRate: 0 }));
      } else if (conn === "paused") {
        await invoke("resume_connection");
        resetSession(); // backend session restarts on resume
        lastTraffic.current = null;
        setTraffic({ down: 0, up: 0, downRate: 0, upRate: 0 });
        setConn("connected");
      }
    } catch (e) { say(String(e)); }
  }
  async function switchToSelected() {
    if (!selected || selected.id === connectedId) return;
    if (!inTauri) { say(t.tauriOnly); return; }
    manualCancelRef.current = false;
    connectStartedAtRef.current = Date.now();
    setConn("connecting");
    try {
      await invoke("switch_profile", { id: selected.id });
      resetSession(); // new server/protocol = new session, from 0
      lastTraffic.current = null;
      setTraffic({ down: 0, up: 0, downRate: 0, upRate: 0 });
      setConnectedId(selected.id); setConn("connected"); say("", true); await refresh();
    } catch (e) { setConn("failed"); say(String(e)); }
  }

  /* Ping is V2Ray-only (Android v0.9.4): WG/MASQUE have no ping
     UI anywhere; the backend also enforces this. Results stream
     in via the `ping-progress` Tauri event and land on their row
     (and the stored profile ping) the moment each arrives; the
     final ping_profiles array only reconciles (merge, never
     clear) so nothing flickers or resets. */
  const applyPingResult = useCallback((id: string, outcome: PingOutcome) => {
    if (outcome.kind === "skipped") {
      setPingTesting((prev) => { const n = new Set(prev); n.delete(id); return n; });
      return;
    }
    setPingOutcomes((prev) => ({ ...prev, [id]: outcome }));
    setPingTesting((prev) => { const n = new Set(prev); n.delete(id); return n; });
    setData((d) => ({ ...d, profiles: applyPingToProfiles(d.profiles, id, outcome) }));
  }, []);

  useEffect(() => {
    if (!inTauri) return;
    let unlisten: (() => void) | undefined;
    let dead = false;
    import("@tauri-apps/api/event").then(({ listen }) =>
      listen<PingProgressEvent>("ping-progress", (event) => {
        const { id, ms, error } = event.payload;
        applyPingResult(id, ms != null
          ? { kind: "delay", ms }
          : { kind: "failed", reason: error ?? "timeout" });
        if (pingRun.current.ids.has(id))
          setPingProgress((pr) => ({ ...pr, done: Math.min(pr.total, pr.done + 1) }));
      }).then((fn) => { if (dead) fn(); else unlisten = fn; }),
    ).catch(() => undefined);
    return () => { dead = true; unlisten?.(); };
  }, [applyPingResult]);

  /* Config-list countries: name/cache answers return at once,
     GeoIP answers stream in via `country-progress` (backend
     throttles + dedupes by host; unknown stays a dash). */
  useEffect(() => {
    if (!inTauri) return;
    let unlisten: (() => void) | undefined;
    let dead = false;
    import("@tauri-apps/api/event").then(({ listen }) =>
      listen<ProfileCountry>("country-progress", (event) => {
        const c = event.payload;
        setCountries((prev) => mergeCountry(prev, c));
      }).then((fn) => { if (dead) fn(); else unlisten = fn; }),
    ).catch(() => undefined);
    return () => { dead = true; unlisten?.(); };
  }, []);

  const profileIdsKey = data.profiles.map((p) => p.id).join(",");
  useEffect(() => {
    if (!inTauri || view !== "profiles" || !profileIdsKey) return;
    invoke<ProfileCountry[]>("profile_countries", { ids: profileIdsKey.split(",") })
      .then((rows) => setCountries((prev) => {
        const next = { ...prev };
        rows.forEach((r) => { next[r.id] = r; });
        return next;
      })).catch(() => undefined);
  }, [view, profileIdsKey]);

  async function runPing(requested: string[]) {
    // Defence in depth: only V2Ray profiles are ever measured.
    const ids = requested.filter((id) =>
      data.profiles.some((p) => p.id === id && p.family === "v2ray"));
    if (!ids.length || pinging) return;
    if (!inTauri) { say(t.tauriOnly); return; }
    const runId = pingRun.current.id + 1;
    pingRun.current = { id: runId, cancelled: false, ids: new Set(ids) };
    lastResortBucket.current = 0;
    setLivePingOrder(sortByPingLive(groupedProfiles, {}, new Set(ids), data.selected[section]).map((p) => p.id));
    setPinging(true);
    setPingProgress({ done: 0, total: ids.length });
    setPingTesting(new Set(ids));
    setPingOutcomes((prev) => {
      const next = { ...prev };
      ids.forEach((id) => delete next[id]);
      return next;
    });
    try {
      const results = await invoke<PingResult[]>("ping_profiles", { ids });
      if (pingRun.current.id !== runId) return;
      // Reconcile with what already streamed in — merge only.
      results.forEach((r) => applyPingResult(r.id, r.outcome));
      setPingProgress({ done: ids.length, total: ids.length });
      await refresh();
    } catch (e) {
      if (!pingRun.current.cancelled) say(String(e));
    } finally {
      if (pingRun.current.id === runId) {
        setPinging(false);
        setPingTesting(new Set());
        setLivePingOrder(null);
        pingRun.current.ids = new Set();
      }
    }
  }

  function cancelPing() {
    pingRun.current.cancelled = true;
    if (inTauri) invoke("cancel_ping").catch(() => undefined);
    // Results already received stay; only the pending state ends.
    setPinging(false);
    setPingTesting(new Set());
    setLivePingOrder(null);
  }

  async function backend<T>(cmd: string, args?: Record<string, unknown>): Promise<T | null> {
    if (!inTauri) { say(t.tauriOnly); return null; }
    setBusy(cmd);
    try { const r = await invoke<T>(cmd, args); await refresh(); return r; }
    catch (e) { say(String(e)); return null; } finally { setBusy(""); }
  }

  const go = (v: View) => {
    if (view === "profiles" && v !== "profiles" && pinging) cancelPing();
    if (v !== view) backStack.current.push(view);
    setView(v); setDrawer(false); say("");
  };
  const goBack = () => {
    if (view === "profiles" && pinging) cancelPing();
    const prev = backStack.current.pop() ?? "home";
    setView(prev); setDrawer(false); say("");
  };
  const goHome = () => { backStack.current = []; setView("home"); setDrawer(false); say(""); };

  /* Android selectWithReplacePrompt: picking another config while
     connected asks to replace the live connection; declining only
     changes the selection. */
  function selectFromList(p: Profile) {
    if ((conn === "connected" || conn === "paused") && connectedId && connectedId !== p.id) {
      // In-app dialog (not window.confirm) so the flag in the
      // config name renders as the real flag, like Android.
      const [before, after] = t.replaceConnection.split("{name}");
      setMenu({
        title: <>{before}<NameWithFlags name={p.name} />{after}</>,
        items: [
          { label: t.yes, action: () => {
            selectProfile(p.id);
            if (!inTauri) { say(t.tauriOnly); return; }
            setConn("connecting");
            invoke("switch_profile", { id: p.id }).then(async () => {
              resetSession(); // new server/protocol = new session, from 0
              setConnectedId(p.id); setConn("connected"); say(""); await refresh();
            }).catch((e) => { setConn("failed"); say(String(e)); });
          } },
          { label: t.cancel, action: () => selectProfile(p.id) },
        ],
      });
      return;
    }
    selectProfile(p.id);
  }

  function deleteProfile(p: Profile) {
    setMenu({
      title: <>{t.confirmDelete}{" "}<NameWithFlags name={p.name} /></>,
      items: [
        { label: t.delete, danger: true, action: () => {
          setData((d) => ({ ...d, profiles: d.profiles.filter((x) => x.id !== p.id),
            selected: Object.fromEntries(Object.entries(d.selected).filter(([, v]) => v !== p.id)) }));
          if (inTauri) invoke("delete_profile", { id: p.id }).catch((e) => say(String(e)));
          if (detailId === p.id) goBack();
        } },
        { label: t.cancel, action: () => undefined },
      ],
    });
  }
  const smartOn = section === "v2ray" ? data.settings.smartConnect : data.settings.autoScan;
  /* NETWORK column: physical mode + operator/ISP beneath (Android
     currentNetworkLabel). Backend derives mode/operator; the
     navigator fallback only distinguishes offline vs online. */
  const networkLabel = !navigator.onLine ? t.offline
    : netInfo?.mode === "Ethernet" ? t.ethernet
    : netInfo?.mode ?? t.online;
  const operatorLabel = netInfo?.operator?.trim() || null;
  /* COUNTRY column: real flag image + country name, IP beneath
     (Android locationText). No flag emoji: Windows renders regional
     indicators as bare letters ("FR France"), so the flag comes
     from the bundled sprite (flags.tsx) and an unknown code shows
     the name alone. Country name localized via Intl when the
     backend only resolved a code (Cloudflare trace fallback). */
  const countryCode = netInfo?.countryCode?.toUpperCase();
  const countryName = (() => {
    if (countryCode && /^[A-Z]{2}$/.test(countryCode)) {
      try {
        const name = new Intl.DisplayNames([data.settings.language], { type: "region" }).of(countryCode);
        if (name && name !== countryCode) return name;
      } catch { /* fall through */ }
    }
    return netInfo?.country ?? null;
  })();
  const countryLabel = countryName ?? (netLoading ? "…" : "—");
  /* IP beneath the country: prefer IPv4 whenever the backend
     provides both families (split fields, or a v4 in `ip`); the
     current backend sends a single `ip`, which may be IPv6 — that
     renders smaller and wraps at colons, never ellipsis-truncated. */
  const ipLabel = (netInfo?.ip4 ?? netInfo?.ipv4)?.trim()
    || netInfo?.ip?.trim()
    || (netInfo?.ip6 ?? netInfo?.ipv6)?.trim()
    || (netLoading ? "…" : "—");
  const ipIsV6 = ipLabel.includes(":");
  /* Long IPv6 shortened with a middle «…» (≤18 chars, full
     address in the tooltip) so the IP Point line under it
     always shows instead of being pushed/wrapped away. */
  const ipDisplay = ipIsV6 ? shortenIp(ipLabel) : ipLabel;
  /* «IP Point: N» under the IP, number coloured by band
     (80+ green / 55–79 yellow / 35–54 orange / <35 red);
     «…» while loading, «—» when unknown. A known score stays
     put during background refreshes (no … flicker). */
  const ipPoint = netInfo?.ipPoint;
  const ipPointText = typeof ipPoint === "number" && Number.isFinite(ipPoint)
    ? String(Math.round(ipPoint)) : netLoading ? "…" : "—";
  const ipPointColor = typeof ipPoint === "number" && Number.isFinite(ipPoint)
    ? { green: "var(--good)", yellow: "var(--ping-yellow)",
        orange: "var(--ping-orange)", red: "var(--red)" }[ipPointBand(ipPoint)]
    : "var(--muted)";
  const sessionLabel = sessionSec >= 3600
    ? `${Math.floor(sessionSec / 3600)}:${String(Math.floor(sessionSec / 60) % 60).padStart(2, "0")}:${String(sessionSec % 60).padStart(2, "0")}`
    : `${String(Math.floor(sessionSec / 60)).padStart(2, "0")}:${String(sessionSec % 60).padStart(2, "0")}`;
  // Android heroSwitchTarget: connected via ANOTHER family, the
  // hero button becomes SWITCH (purple) to this family's selection.
  const switchTarget = conn === "connected" && connectedProfile
    && connectedProfile.family !== section ? selected : undefined;
  /* Whole-hero state colours (Android): Scanning = orange,
     Checking = yellow — ring, status, cards and selected line
     all take ringColor / the hero state class below. */
  const ringColor = switchTarget ? "var(--purple)"
    : conn === "scanning" ? "var(--scan-orange)"
    : conn === "checking" ? "var(--check-yellow)"
    : conn === "connected" ? "var(--green)" : conn === "failed" ? "var(--red)"
    : conn === "paused" ? "var(--purple)" : "var(--neon)";
  const ringLabel = conn === "scanning" ? t.scanningBtn
    : conn === "checking" ? t.checkingWord
    : conn === "connecting" ? t.connectingWord
    : switchTarget ? t.switchBtn
    : conn === "connected" || conn === "paused"
      || (conn === "failed" && failTunnelUp) ? t.disconnect : t.connect;
  const heroPressRef = useRef<() => void>(() => undefined);
  heroPressRef.current = () => { if (switchTarget) switchToSelected(); else toggleConnect(); };
  const heroPress = useCallback(() => heroPressRef.current(), []);
  /* Stable callbacks for memoized ConfigCards: identity never
     changes, so select/pin reorders reuse row DOM as-is. */
  const cardHandlersRef = useRef<{
    select: (p: Profile) => void; pin: (p: Profile) => void;
    details: (id: string) => void; ping: (id: string) => void;
    context: (p: Profile) => void;
  }>({
    select: () => undefined, pin: () => undefined,
    details: () => undefined, ping: () => undefined,
    context: () => undefined,
  });
  cardHandlersRef.current = {
    select: selectFromList, pin: togglePin, details: openDetail,
    ping: (id: string) => { void runPing([id]); }, context: deleteProfile,
  };
  const cardOnSelect = useCallback((p: Profile) => cardHandlersRef.current.select(p), []);
  const cardOnPin = useCallback((p: Profile) => cardHandlersRef.current.pin(p), []);
  const cardOnDetails = useCallback((id: string) => cardHandlersRef.current.details(id), []);
  const cardOnPing = useCallback((id: string) => cardHandlersRef.current.ping(id), []);
  const cardOnContext = useCallback((p: Profile) => cardHandlersRef.current.context(p), []);
  const registerRowRef = useCallback((id: string, el: HTMLDivElement | null) => {
    if (el) rowRefs.current.set(id, el); else rowRefs.current.delete(id);
  }, []);

  /* Hero PING-card tap (Android onPingCardTapped): V2Ray
     re-measures; WireGuard/MASQUE are inert with a soft pulse
     only — no ping is ever run for them. (Their connected info
     card hides the PING column entirely, Android v1.3.6.) */
  function onPingCardTap(live: Profile) {
    if (live.family !== "v2ray" || pinging) { setPingPulse((n) => n + 1); return; }
    runPing([live.id]);
  }

  /* ---------------- home: hero ONLY (Android v0.9.1) ----------------
     No config list here. The selected-profile line is the only
     door to the profiles (list) screen; bottom-nav tabs only
     switch the family context and always land on home. */
  function homeView() {
    const live = conn === "connected" || conn === "paused"
      || (conn === "failed" && failTunnelUp) ? connectedProfile
      : (conn === "checking" || conn === "scanning")
        && (sessionSec > 0 || traffic.down + traffic.up > 0)
        ? connectedProfile : undefined;
    const liveIsV2ray = live?.family === "v2ray";
    const statusTitle = conn === "scanning" ? t.scanningWord
      : conn === "checking" ? t.checking
      : conn === "connecting" && smartTesting
      ? t.smartTesting : t[conn];
    /* Named health reason + retry countdown (Android
       statusSub): no-internet waits yellow, config-dead is
       red; never the "secure" sub-line on a verdict. */
    const verdictSub = failReason
      ? (failReason === "noInternet" ? t.failNoInternet : t.failConfigDead)
        + (retryIn != null ? ` · ${t.retryIn.replace("{n}", String(retryIn))}` : "")
      : null;
    const statusSub = verdictSub ?? (conn === "checking" ? t.checking
      : conn === "connecting" || conn === "scanning"
      ? (selected ? <NameWithFlags name={selected.name} /> : "")
      : live ? (live.id !== selected?.id
        ? <><NameWithFlags name={live.name} />{" · "}{t.secureSub}</> : t.secureSub)
      : conn === "failed" ? t.failConfigDead
      : selected ? t.tapToConnect : t.importToBegin);
    const pingMs = live ? (pingOutcomes[live.id]?.kind === "delay"
      ? (pingOutcomes[live.id] as { ms: number }).ms : live.pingMs) : undefined;
    const pingFailed = live != null && (pingOutcomes[live.id]?.kind === "failed"
      || (pingMs != null && pingMs < 0));
    const networkCol = (
      <div className="info-col"><span className="info-icon"><Glyph kind="signal" /></span>
        <label>{t.network}</label><strong>{networkLabel}</strong>
        {operatorLabel && <span className="info-sub">{operatorLabel}</span>}</div>
    );
    const countryCol = (
      <div className="info-col"><span className="info-icon"><Glyph kind="globe" /></span>
        <label>{t.country}</label>
        <strong className="country-value">
          <FlagIcon code={countryName ? countryCode : null} />
          <span className="country-name">{countryLabel}</span>
        </strong>
        <span className={ipIsV6 ? "info-sub num ip-v6" : "info-sub num"} dir="ltr" title={ipLabel}>
          {ipDisplay}
        </span>
        <span className="info-sub num ip-point" dir="ltr">
          IP Point: <span style={{ color: ipPointColor }}>{ipPointText}</span>
        </span></div>
    );
    return (
      <section className={conn === "scanning" || conn === "checking"
          ? `hero hero-state state-${conn}` : "hero"}
        style={{ "--state-accent": ringColor } as React.CSSProperties}>
        {/* Cards side, exact Android hero order (MainActivity
            compact bottom group): Selected line ABOVE both card
            groups, Download/Upload ABOVE the info card
            (PING/COUNTRY/LOG connected, NETWORK/COUNTRY/
            SMART/AUTO-SCAN disconnected). The group is anchored
            to the bottom (styles.css), so Download/Upload
            appearing on connect pushes only the Selected line
            up — the info card never jumps, like Android's
            spacer absorbing the slack. */}
        <div className="home-cards">
          {/* ● Selected | name › — opens the ACTIVE family's list. */}
          <button className="selected-line" onClick={() => go("profiles")}>
            <span className="dot" style={{ color: ringColor }}>●</span>
            <span className="sel-label">{t.selected}</span><span className="sel-sep">|</span>
            <span className="name" style={{ color: ringColor }}>
              {selected ? <NameWithFlags name={selected.name} /> : t.noProfileSelected}
            </span>
            {selected && <span className="sel-chevron">{rtl ? "‹" : "›"}</span>}
          </button>

          {/* Download/Upload cards exist only while connected (Android v1.8.3):
              arrow disc, label, total big, speed beneath, green chrome. */}
          {live && (
            <div className="stat-grid">
              <div className="stat-card"><span className="disc">↓</span><div>
                <label>{t.download}</label><strong className="num">{formatBytes(traffic.down)}</strong>
                <div className="speed num">{formatBytes(Math.round(traffic.downRate))}/s</div></div></div>
              <div className="stat-card"><span className="disc">↑</span><div>
                <label>{t.upload}</label><strong className="num">{formatBytes(traffic.up)}</strong>
                <div className="speed num">{formatBytes(Math.round(traffic.upRate))}/s</div></div></div>
            </div>
          )}
          <div className="info-card" style={{ borderColor: ringColor }}>
            {!live && (<>
              {networkCol}
              {countryCol}
              <button className="info-col info-toggle" aria-pressed={smartOn}
                onClick={() => section === "v2ray"
                  ? updateSettings({ smartConnect: !data.settings.smartConnect })
                  : updateSettings({ autoScan: !data.settings.autoScan })}>
                <span className="info-icon" style={{ color: smartOn ? "var(--green)" : "var(--muted)" }}>
                  <Glyph kind={section === "v2ray" ? "bolt" : "signal"} /></span>
                <label>{section === "v2ray" ? t.smart : t.autoScan}</label>
                <strong style={{ color: smartOn ? "var(--green)" : "var(--muted)" }}>
                  {smartOn ? t.on : t.off}</strong>
              </button>
            </>)}
            {live && liveIsV2ray && (
              <button key={pingPulse} className={pingPulse ? "info-col info-toggle pulse-once" : "info-col info-toggle"}
                onClick={() => onPingCardTap(live)}>
                <span className="info-icon" style={{ color: "var(--green)" }}><Glyph kind="gauge" /></span>
                <label>{t.ping}</label>
                <strong className="num" style={{ color: pingFailed ? "var(--red)" : pingColor(pingMs) }}>
                  {pingTesting.has(live.id) ? "…" : pingFailed ? t.testFailed
                    : pingMs != null && pingMs >= 0 ? `${pingMs} ms` : "—"}
                </strong>
              </button>
            )}
            {live && !liveIsV2ray && networkCol}
            {live && (<>
              {countryCol}
              <button className="info-col info-toggle" onClick={() => {
                go("log");
                if (inTauri) invoke<string[]>("get_stage_log").then(setStageLog).catch(() => undefined);
              }}>
                <span className="info-icon" style={{ color: "var(--green)" }}><Glyph kind="list" /></span>
                <label>LOG</label>
                <strong className="num">{logCount ?? "—"}</strong>
              </button>
            </>)}
          </div>

        </div>

        {/* Connect side: ring, status title (+ timer beside it only
            while connected), sub-line — Android hero order. */}
        <div className="home-connect">
          <HeroRing mode={conn === "connecting" || conn === "checking" || conn === "scanning"
              ? "connecting" : conn === "connected" ? "connected"
              : conn === "failed" ? "error" : "idle"}
            accent={ringColor} label={ringLabel}
            ariaLabel={conn === "connecting" || conn === "checking" || conn === "scanning"
              ? t.cancel : ringLabel} onPress={heroPress} />
          {/* Scan label directly under the button (Android:
              «Scanning Endpoints» / «Scanning SNI»); the empty
              placeholder keeps the status row from jumping. */}
          {conn === "scanning" && (
            <div className="scan-label" style={{ color: ringColor }}>{scanLabel || "\u00a0"}</div>
          )}
          <div className="status-row">
            <span className={`status ${conn}`} style={{ color: ringColor }}>{statusTitle}</span>
            {live && <span className="session num" style={{ color: ringColor }}>{sessionLabel}</span>}
          </div>
          <div className="status-sub">{statusSub}</div>
          {failReason && (
            <button className="retry-btn" onClick={() => {
              setRetryIn(null);
              if (inTauri) invoke<ConnStatus>("retry_connection")
                .then((st) => { setConn(st.state); applyVerdict(st); })
                .catch(() => undefined);
            }}>{t.retryNow}</button>
          )}
        </div>

      </section>
    );
  }

  /* ---------------- profiles (config list) screen ----------------
     Android makePage: header (family + count + Test all [V2Ray
     only] + Import + ⋮ cleanup), group chips / static chip,
     search + sort, Auto-select header row, cards, empty state.
     Bottom nav is hidden on this screen (Android showScreen). */
  function relativeTime(epochMs?: number): string {
    if (!epochMs) return t.relNever;
    const min = Math.floor((Date.now() - epochMs) / 60000);
    if (min < 1) return t.relJustNow;
    if (min < 60) return t.relMin.replace("{n}", String(min));
    if (min < 60 * 24) return t.relHours.replace("{n}", String(Math.floor(min / 60)));
    if (min < 60 * 24 * 7) return t.relDays.replace("{n}", String(Math.floor(min / (60 * 24))));
    return new Date(epochMs).toISOString().slice(0, 10);
  }

  async function updateSubscriptions(targets: Subscription[]) {
    for (const sub of targets) {
      const r = await backend("update_subscription", { id: sub.id });
      if (r === null) return;
    }
    if (targets.length) say(t.updated, true);
  }

  function subscriptionMenu(sub: Subscription) {
    const count = data.profiles.filter((p) => p.subscriptionId === sub.id).length;
    const items: { label: string; danger?: boolean; action: () => void }[] = [
      { label: t.updateNow, action: () => { setGroup(sub.id); updateSubscriptions([sub]); } },
      { label: t.autoUpdateState.replace("{state}", sub.autoUpdate ? t.on : t.off), action: () => {
        const enabled = !sub.autoUpdate;
        setData((d) => ({ ...d, subscriptions: d.subscriptions.map((x) => x.id === sub.id ? { ...x, autoUpdate: enabled } : x) }));
        if (inTauri) invoke("set_subscription_auto_update", { id: sub.id, enabled }).catch((e) => say(String(e)));
      } },
    ];
    if (!sub.locked) {
      if (sub.url) items.push({ label: t.exportSubscription, action: () => setSubMenuId(sub.id) });
      items.push({ label: t.delete, danger: true, action: async () => {
        if (!window.confirm(t.deleteSubMsg.replace("{name}", sub.name).replace("{n}", String(count)))) return;
        if (inTauri) { await backend("delete_subscription", { id: sub.id }); }
        else setData((d) => ({ ...d, subscriptions: d.subscriptions.filter((x) => x.id !== sub.id) }));
        setGroup("all");
      } });
    }
    setMenu({ title: sub.name, items });
  }

  /* Country name in the UI language (Intl region names, like the
     home COUNTRY card); dash while unknown/loading. */
  function localizedCountry(c?: ProfileCountry, name?: string): string {
    const code = (c?.code ?? (name ? countryCodeFromName(name) : null))?.toUpperCase();
    if (code && /^[A-Z]{2}$/.test(code)) {
      try {
        const name = new Intl.DisplayNames([data.settings.language], { type: "region" }).of(code);
        if (name && name !== code) return name;
      } catch { /* fall through to backend name */ }
    }
    return c?.country ?? "—";
  }

  function profilesView() {
    const familyLabel = section === "v2ray" ? "V2Ray" : section === "wireGuard" ? "WireGuard" : "MASQUE";
    const emptyTitle = section === "v2ray" ? t.emptyV2ray : section === "wireGuard" ? t.emptyWg : t.emptyMasque;
    const emptySub = section === "v2ray" ? t.emptyV2raySub : section === "wireGuard" ? t.emptyWgSub : t.emptyMasqueSub;
    const activeSub = data.subscriptions.find((s) => s.id === group);
    const subNote = group === "all"
      ? (data.subscriptions.length === 0 ? t.noSubsYet
        : t.subsSummary.replace("{n}", String(data.subscriptions.length)))
      : group === "manual" ? t.manualGroupNote
      : activeSub ? t.updatedAgo.replace("{rel}", relativeTime(activeSub.lastUpdatedAt))
          .replace("{n}", String(data.profiles.filter((p) => p.subscriptionId === activeSub.id).length))
      : "";
    const cleanup = async (cmd: string) => {
      const r = await backend(cmd);
      if (r !== null) say(`${t.cleanupDone}${typeof r === "number" ? `: ${r}` : ""}`, true);
    };
    return (
      <>
        <div className="page-head">
          <button className="icon-btn" onClick={goBack} aria-label={t.back}>{rtl ? "→" : "←"}</button>
          <h2>{t.profiles} · {familyLabel}</h2>
        </div>

        <div className="list-header">
          <h3>{familyLabel}</h3>
          <span className="count-pill num">{groupedProfiles.length}</span>
          <span className="spacer" />
          {section === "v2ray" && (
            <button className="outline small" disabled={!pinging && groupedProfiles.length === 0}
              onClick={() => pinging ? cancelPing() : runPing(groupedProfiles.map((p) => p.id))}>
              {pinging ? `${t.stopTest} ${pingProgress.done}/${pingProgress.total}` : t.testAll}
            </button>
          )}
          <button className="outline small" onClick={() => setImportOpen(true)}>+ {t.import}</button>
          <button className="outline small dots" aria-label={t.cleanup} onClick={() => setMenu({
            title: t.cleanup,
            items: section === "v2ray"
              ? [{ label: t.cleanupDup, action: () => cleanup("cleanup_duplicates") },
                 { label: t.cleanupBroken, action: () => cleanup("cleanup_broken") }]
              : [{ label: t.cleanupDup, action: () => cleanup("cleanup_duplicates") }],
          })}>⋮</button>
        </div>

        {section === "v2ray" ? (<>
          <div className="chips-row">
            <div className="chips">
              <button className={group === "all" ? "chip active" : "chip"} onClick={() => setGroup("all")}>{t.allProfiles}</button>
              <button className={group === "manual" ? "chip active" : "chip"} onClick={() => setGroup("manual")}>{t.defaultGroup}</button>
              {data.subscriptions.map((s) => (
                <span key={s.id} className={group === s.id ? "chip chip-sub active" : "chip chip-sub"}>
                  <button className="chip-name" onClick={() => setGroup(s.id)}><NameWithFlags name={s.name} /></button>
                  <button className="chip-dots" aria-label={s.name} onClick={() => subscriptionMenu(s)}>⋮</button>
                </span>
              ))}
              <button className="chip chip-add" onClick={() => setAddSubOpen(true)}>{t.addSubChip}</button>
            </div>
            <button className="refresh-btn" aria-label={t.updateNow} disabled={busy === "update_subscription"}
              onClick={() => {
                if (group === "manual") { say(t.manualGroupNote); return; }
                const targets = group === "all" ? data.subscriptions
                  : data.subscriptions.filter((s) => s.id === group);
                if (!targets.length) { say(t.noSubsYet); return; }
                updateSubscriptions(targets);
              }}>↻</button>
          </div>
          <p className="sub-note">{subNote}</p>
        </>) : (
          <div className="chips-row">
            <span className="chip active">{t.allProfiles}</span>
            <span className="sub-note inline">{section === "masque" ? t.masquePageNote : t.manualProfiles}</span>
          </div>
        )}

        <div className="list-tools">
          <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t.searchConfigs} />
          <select className="sort-chip" value={section !== "v2ray" && sort === "ping" ? "default" : sort}
            onChange={(e) => setSort(e.target.value as typeof sort)} aria-label={t.sort}>
            <option value="default">{t.sort}: {t.sortDefault}</option>
            {section === "v2ray" && <option value="ping">{t.sort}: {t.sortPing}</option>}
            <option value="name">{t.sort}: {t.sortName}</option>
          </select>
        </div>

        {sectionProfiles.length === 0 ? (
          <div className="empty">
            <img className="empty-logo" src={cyber6Logo} alt="" />
            <h3>{search ? t.noMatches
              : groupedProfiles.length === 0 && data.profiles.some((p) => p.family === section)
                ? t.groupEmptyTitle : emptyTitle}</h3>
            <p>{search ? t.noMatchesSub.replace("{q}", search)
              : groupedProfiles.length === 0 && data.profiles.some((p) => p.family === section)
                ? t.groupEmptySub : emptySub}</p>
            <button className="primary" onClick={() => setImportOpen(true)}>{t.importProfile}</button>
          </div>
        ) : (<>
          <button className="auto-row" aria-pressed={smartOn} onClick={() => section === "v2ray"
            ? updateSettings({ smartConnect: !data.settings.smartConnect })
            : updateSettings({ autoScan: !data.settings.autoScan })}>
            <span className="auto-icon">⚡</span>
            <span className="auto-texts"><strong>{t.autoSelect}</strong><small>{t.autoSelectSub}</small></span>
            <span className="auto-value" style={{ color: smartOn ? "var(--green)" : "var(--muted)" }}>
              {smartOn ? t.on : t.off}</span>
          </button>
          {sectionProfiles.map((p) => (
            <ConfigCard key={p.id} p={p}
              isSel={p.id === data.selected[section]} builtin={isBuiltin(p)}
              section={section} outcome={pingOutcomes[p.id]}
              testing={pingTesting.has(p.id)} pinging={pinging}
              countryCode={countries[p.id]?.code ?? countryCodeFromName(p.name)}
              countryLabel={localizedCountry(countries[p.id], p.name)} t={t}
              onSelect={cardOnSelect} onPin={cardOnPin} onDetails={cardOnDetails}
              onPing={cardOnPing} onContext={cardOnContext} registerRef={registerRowRef} />
          ))}
        </>)}
      </>
    );
  }

  function openDetail(id: string) { setDetailId(id); go("detail"); }

  /* ---------------- import sheet (Android ImportSheetPlan) ---------------- */
  function importSheet() {
    if (!importOpen && !pasteOpen && !addSubOpen) return null;
    const closeAll = () => { setImportOpen(false); setPasteOpen(false); setAddSubOpen(false); };
    const doImport = async (text: string) => {
      try { const n = await importText(text); say(`${t.added}: ${n}`, true); closeAll(); }
      catch (e) { say(String(e instanceof Error ? e.message : e)); }
    };
    const fetchProfile = async (cmd: string, args?: Record<string, unknown>) => {
      say(t.contactingCf, true, 0);
      const r = await backend(cmd, args);
      if (r !== null) { say(t.added, true); closeAll(); }
    };
    const option = (glyph: string, label: string, sub: string, onClick: () => void, disabled = false) => (
      <button className="sheet-option" disabled={disabled} onClick={onClick}>
        <span className="sheet-disc">{glyph}</span>
        <span className="sheet-texts"><strong>{label}</strong><small>{sub}</small></span>
        <span className="sheet-chevron">›</span>
      </button>
    );
    const fileOption = (glyph: string, label: string, sub: string, accept: string,
      onFile: (f: File) => void) => (
      <label className="sheet-option" style={{ cursor: "pointer" }}>
        <span className="sheet-disc">{glyph}</span>
        <span className="sheet-texts"><strong>{label}</strong><small>{sub}</small></span>
        <span className="sheet-chevron">›</span>
        <input type="file" accept={accept} hidden
          onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) onFile(f); }} />
      </label>
    );

    if (pasteOpen) return (
      <div className="sheet-scrim" onClick={closeAll}>
        <div className="sheet dialog" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={t.pasteText}>
          <h2>{t.pasteText}</h2>
          <PasteBox t={t} onImport={doImport} onCancel={closeAll} />
        </div>
      </div>
    );
    if (addSubOpen) return (
      <div className="sheet-scrim" onClick={closeAll}>
        <div className="sheet dialog" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={t.addSubscription}>
          <h2>{t.addSubscription}</h2>
          <SubscriptionForm t={t} busy={!!busy} onCancel={closeAll} onAdd={async (name, url) => {
            if (inTauri) {
              const r = await backend("add_subscription", { name, url });
              if (r !== null) { say(t.added, true); closeAll(); }
            } else {
              const host = (() => { try { return new URL(url).hostname; } catch { return url; } })();
              setData((d) => ({ ...d, subscriptions: [...d.subscriptions,
                { id: `sub-${Math.abs(hash(url))}`, name: name || host, url, autoUpdate: false, locked: false }] }));
              say(t.added, true); closeAll();
            }
          }} />
        </div>
      </div>
    );

    /* Android ImportSheetPlan order per section:
       MASQUE: H3, H2, clipboard, file, paste, QR
       WireGuard: clipboard, file, paste, QR, free WARP (last)
       V2Ray: clipboard, file, paste, QR, subscription (last) */
    return (
      <div className="sheet-scrim" onClick={closeAll}>
        <div className="sheet" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={t.addProfile}>
          <div className="sheet-handle" />
          <h2>{t.addProfile}</h2>

          {section === "masque" && (<>
            {option("☁", "MASQUE H3", t.masqueH3Sub, () => fetchProfile("fetch_masque", { transport: "h3" }), !!busy)}
            {option("☁", "MASQUE H2", t.masqueH2Sub, () => fetchProfile("fetch_masque", { transport: "h2" }), !!busy)}
          </>)}

          {option("▤", t.fromClipboard, t.fromClipboardSub, async () => {
            try { const text = await navigator.clipboard.readText(); if (!text.trim()) say(t.clipboardEmpty); else doImport(text); }
            catch { say(t.clipboardEmpty); }
          })}
          {fileOption("🗎", t.fromFile, t.fromFileSub, ".conf,.txt,.json,text/plain,application/json",
            async (f) => doImport(await f.text()))}
          {option("✎", t.pasteText, t.pasteTextSub, () => { setImportOpen(false); setPasteOpen(true); })}
          {fileOption("▦", t.qrCode, t.qrCodeSub, "image/*", async (f) => {
            const dataUrl = await new Promise<string>((res, rej) => {
              const r = new FileReader(); r.onload = () => res(String(r.result)); r.onerror = rej; r.readAsDataURL(f);
            });
            if (inTauri) {
              const r = await backend("import_qr_image", { dataUrl });
              if (r !== null) { say(t.added, true); closeAll(); }
            } else {
              const BD = (window as { BarcodeDetector?: new (o: object) => { detect: (b: ImageBitmap) => Promise<{ rawValue: string }[]> } }).BarcodeDetector;
              if (!BD) { say(t.tauriOnly); return; }
              try {
                const codes = await new BD({ formats: ["qr_code"] }).detect(await createImageBitmap(f));
                if (codes[0]?.rawValue) doImport(codes[0].rawValue); else say(t.importError);
              } catch { say(t.importError); }
            }
          })}

          {section === "wireGuard" &&
            option("☁", t.getFreeWarp, t.getFreeWarpSub, () => fetchProfile("fetch_warp"), !!busy)}
          {section === "v2ray" &&
            option("↻", t.subscription, t.subscriptionSub, () => { setImportOpen(false); setAddSubOpen(true); })}
        </div>
      </div>
    );
  }

  /* ---------------- profile detail ---------------- */
  function detailView() {
    const p = data.profiles.find((x) => x.id === detailId);
    if (!p) return <p className="empty">{t.noProfileSelected}</p>;
    const builtin = isBuiltin(p);
    const title = p.family === "masque" ? t.masqueProfile : p.family === "wireGuard" ? t.wgProfile : t.v2rayProfile;
    const exportText = async (): Promise<string | null> => {
      if (inTauri) { const r = await backend<string>("export_profile", { id: p.id }); return typeof r === "string" ? r : null; }
      return p.rawLink ?? null;
    };
    const paramRows = Object.entries(p.params).filter(([k]) =>
      !/private|password|credential|token|uuid/i.test(k));
    return (
      <>
        <div className="page-head">
          <button className="icon-btn" onClick={goBack} aria-label={t.back}>{rtl ? "→" : "←"}</button>
          <h2>{title}</h2>
        </div>
        <div className="detail-title">
          {!builtin && <span className="badge" style={{ color: TINT[BADGE[p.protocol]], borderColor: TINT[BADGE[p.protocol]] }}>{BADGE[p.protocol]}</span>}
          <strong><NameWithFlags name={p.name} /></strong>
        </div>

        <div className="section-label">{t.secProfile}</div>
        <div className="card">
          <div className="kv"><span className="k">{t.rowName}</span><span className="v"><NameWithFlags name={p.name} /></span>
            {!builtin && <button className="ghost" onClick={async () => {
              const name = window.prompt(t.renameProfile, p.name)?.trim();
              if (!name || name === p.name) return;
              setData((d) => ({ ...d, profiles: d.profiles.map((x) => x.id === p.id ? { ...x, name } : x) }));
              if (inTauri) invoke("rename_profile", { id: p.id, name }).catch((e) => say(String(e)));
            }}>{t.rename}</button>}
          </div>
          {builtin ? (<>
            {/* Built-in subscription profile: name + address + port ONLY. */}
            <div className="kv"><span className="k">{t.rowServer}</span><span className="v" dir="ltr">{p.server}</span></div>
            <div className="kv"><span className="k">{t.rowPort}</span><span className="v num">{p.port}</span></div>
          </>) : (<>
            <div className="kv"><span className="k">{t.rowProtocol}</span><span className="v">{BADGE[p.protocol]}</span></div>
            <div className="kv"><span className="k">{t.rowServer}</span><span className="v" dir="ltr">{p.server}</span>
              <button className="ghost" onClick={async () => say(await copyText(p.server) ? t.copied : t.importError, true)}>{t.copy}</button></div>
            <div className="kv"><span className="k">{t.rowPort}</span><span className="v num">{p.port}</span></div>
            {p.family === "masque" && (
              <div className="kv"><span className="k">{t.rowSni}</span>
                <span className="v" dir="ltr">{p.params.sni || "consumer-masque.cloudflareclient.com"}</span>
                <button className="ghost" onClick={async () => {
                  const sni = window.prompt(t.editSni, p.params.sni ?? "")?.trim();
                  if (sni == null) return;
                  setData((d) => ({ ...d, profiles: d.profiles.map((x) => x.id === p.id ? { ...x, params: { ...x.params, sni } } : x) }));
                  if (inTauri) invoke("set_masque_sni", { id: p.id, sni }).catch((e) => say(String(e)));
                }}>{t.edit}</button>
                <button className="ghost" onClick={() => { setScannerId(p.id); go("masqueSni"); }}>{t.scanSni}</button>
              </div>
            )}
            {paramRows.map(([k, v]) => (
              <div className="kv" key={k}><span className="k">{k}</span><span className="v" dir="ltr">{v}</span></div>
            ))}
            {p.family === "v2ray" && (
              <div className="kv"><span className="k">{t.tlsFragment}</span>
                <div className="segment" style={{ flex: 1 }}>
                  {([["off", t.fragmentOff], ["mild", t.fragmentMild], ["strong", t.fragmentStrong]] as const).map(([mode, label]) => (
                    <button key={mode} className={(p.tlsFragment ?? "off") === mode ? "active" : ""}
                      onClick={() => {
                        setData((d) => ({ ...d, profiles: d.profiles.map((x) => x.id === p.id ? { ...x, tlsFragment: mode } : x) }));
                        if (inTauri) invoke("set_tls_fragment", { id: p.id, mode }).catch((e) => say(String(e)));
                      }}>{label}</button>
                  ))}
                </div>
              </div>
            )}
          </>)}
        </div>

        {/* Android action stack: Use / Export / Delete, full-width
            outline buttons; scanner card after Delete (WG/MASQUE). */}
        <div className="detail-actions">
          <button className="outline" onClick={() => { selectProfile(p.id); goBack(); }}>{t.useThisProfile}</button>
          {!builtin && (<>
            <button className="outline" onClick={async () => {
              const text = await exportText();
              if (text) say(await copyText(text) ? t.copied : t.importError, true);
            }}>{t.exportConfig} · {p.family === "v2ray" ? t.copyLink : t.copyConfig}</button>
            <button className="outline" onClick={async () => {
              const text = await exportText();
              if (text) downloadFile(`${p.name.replace(/[^\w-]+/g, "_")}.${p.family === "wireGuard" ? "conf" : p.family === "masque" ? "json" : "txt"}`, text);
            }}>{t.saveFile}</button>
            <ExportQr t={t} getText={exportText} />
          </>)}
          <button className="danger" onClick={() => deleteProfile(p)}>{t.deleteConfig}</button>
        </div>

        {!builtin && p.family !== "v2ray" && (<>
          <div className="section-label">{t.scannerSec}</div>
          <div className="card scanner-card">
            <p className="hint">{p.family === "masque" ? t.masqueScannerDesc : t.scannerDesc}</p>
            {p.family === "masque" ? (<>
              <button className="primary" onClick={() => { setScannerId(p.id); go("masqueEndpoints"); }}>
                {t.scanEndpoints}</button>
              <button className="primary" onClick={() => { setScannerId(p.id); go("masqueSni"); }}>
                {t.scanSni}</button>
            </>) : (
              <button className="primary" onClick={() => { setScannerId(p.id); go("scanner"); }}>
                {t.openScanner}</button>
            )}
          </div>
        </>)}
      </>
    );
  }

  /* ---------------- scanner (endpoint + MASQUE SNI) ---------------- */
  function scannerView(kind: ScanKind) {
    return <Scanner key={kind} kind={kind} t={t}
      profile={data.profiles.find((p) => p.id === scannerId)}
      connected={conn === "connected" || conn === "paused" || conn === "connecting"
        || conn === "checking" || conn === "scanning"}
      inTauri={inTauri} invoke={invoke} say={say} refresh={refresh} back={goBack} rtl={rtl} />;
  }

  /* ---------------- settings grouping (Android SettingsActivity) ---------------- */
  function pageHead(title: string) {
    return (
      <div className="page-head">
        <button className="icon-btn" onClick={goBack} aria-label={t.back}>{rtl ? "→" : "←"}</button>
        <h2>{title}</h2>
      </div>
    );
  }
  const toggleSetting = (key: "iranMode" | "blockAds" | "killSwitch" | "autostart" | "autoConnectOnBoot" | "smartConnect" | "autoScan") => (
    <Toggle label={key} on={data.settings[key]} onClick={() => updateSettings({ [key]: !data.settings[key] })} />
  );

  /* Manual check shares the auto-check prompt dialog (no
     window.confirm, no toast-only dead end). */
  async function checkUpdate() {
    if (!inTauri) { say(t.tauriOnly); return; }
    setBusy("check_update");
    try {
      const info = await invoke<UpdateInfo>("check_update");
      if (info.available) setUpdateInfo(info);
      else say(t.upToDate, true);
    } catch { say(t.updateCheckFailed); } finally { setBusy(""); }
  }

  /* Download tap: backend opener only (never window.open) so
     the arch installer asset starts downloading in the
     browser. Any failure is an error toast and the prompt
     stays open for retry — never silent. */
  async function downloadUpdate() {
    if (!updateInfo || updateOpening) return;
    const url = updateInfo.assetUrl ?? updateInfo.downloadUrl ?? updateInfo.url;
    if (!inTauri) { say(t.tauriOnly); return; }
    if (!url) { say(t.updateOpenFailed); return; }
    setUpdateOpening(true);
    try {
      await invoke("open_url", { url });
      setUpdateInfo(null);
      say(t.updateOpened, true);
    } catch (e) {
      say(`${t.updateOpenFailed}: ${String(e)}`);
    } finally { setUpdateOpening(false); }
  }

  function generalView() {
    return (<>
      {pageHead(t.generalSettings)}
      <div className="card">
        <SettingRow label={t.connectionMode} sub={t.proxyNote}
          onClick={() => setMenu({ title: t.connectionMode, items: [
            { label: `${!data.settings.proxyMode ? "✓ " : ""}${t.tunnelVpn}`,
              action: () => updateSettings({ proxyMode: false }) },
            { label: `${data.settings.proxyMode ? "✓ " : ""}${t.proxyMode}`,
              action: () => updateSettings({ proxyMode: true }) },
          ] })}>
          <span className="val">{data.settings.proxyMode ? t.proxyMode : t.tunnelVpn}</span>
        </SettingRow>
        <SettingRow label={t.copySocks} sub="127.0.0.1:10808"
          onClick={async () => say(await copyText("127.0.0.1:10808") ? t.copied : t.importError, true)} />
        <SettingRow label={t.copyHttp} sub="127.0.0.1:8080"
          onClick={async () => say(await copyText("127.0.0.1:8080") ? t.copied : t.importError, true)} />
        <SettingRow label={t.autoConnect} sub={t.autoConnectSub}>{toggleSetting("autoConnectOnBoot")}</SettingRow>
        <SettingRow label={t.autostart}>{toggleSetting("autostart")}</SettingRow>
        <SettingRow label={t.trafficUsage} onClick={() => go("usage")} />
      </div>
      <div className="section-label">{t.privacySecurity}</div>
      <div className="card">
        <SettingRow label={t.killSwitch} sub={t.killSwitchSub}>{toggleSetting("killSwitch")}</SettingRow>
        <SettingRow label={t.releaseKillSwitch}>
          <button className="outline" onClick={async () => {
            if (!inTauri) { say(t.tauriOnly); return; }
            try { await invoke("release_kill_switch"); say(t.copied, true); } catch (e) { say(String(e)); }
          }}>{t.releaseKillSwitch}</button>
        </SettingRow>
      </div>
      <p className="hint">{t.changesNextConnect}</p>
    </>);
  }

  function routingView() {
    const rules = data.settings.routingRules;
    const setRules = (routingRules: RoutingRule[]) => updateSettings({ routingRules });
    return (<>
      {pageHead(t.routingTunnel)}
      <div className="card">
        <SettingRow label={t.iranMode} sub={t.iranModeSub}>{toggleSetting("iranMode")}</SettingRow>
        <SettingRow label={t.blockAds} sub={t.blockAdsSub}>{toggleSetting("blockAds")}</SettingRow>
      </div>

      <div className="section-label">{t.routingRules}</div>
      <p className="hint">{t.routingRulesSub}</p>
      <div className="card">
        {rules.length === 0 && <p className="hint">{t.noRules}</p>}
        {rules.map((rule, i) => (
          <div className="kv" key={i}>
            <span className="badge">{rule.action === "direct" ? t.ruleDirect : rule.action === "proxy" ? t.ruleProxy : t.ruleBlock}</span>
            <span className="v" dir="ltr">{rule.kind}: {rule.value}</span>
            <button className="ghost" aria-label={t.moveUp} disabled={i === 0}
              onClick={() => { const r = [...rules]; [r[i - 1], r[i]] = [r[i], r[i - 1]]; setRules(r); }}>↑</button>
            <button className="ghost" aria-label={t.moveDown} disabled={i === rules.length - 1}
              onClick={() => { const r = [...rules]; [r[i + 1], r[i]] = [r[i], r[i + 1]]; setRules(r); }}>↓</button>
            <button className="ghost" onClick={() => {
              const value = window.prompt(t.editRule, rule.value)?.trim();
              if (value) setRules(rules.map((r, j) => j === i ? { ...r, value } : r));
            }}>{t.edit}</button>
            <button className="ghost" onClick={() => setRules(rules.filter((_, j) => j !== i))}>{t.delete}</button>
          </div>
        ))}
        <RuleForm t={t} onAdd={(rule) => setRules([...rules, rule])} />
      </div>

      <div className="section-label">{t.perAppTunnel} · {t.perProcess}</div>
      <div className="card">
        <div className="section-label" style={{ marginTop: 8 }}>{t.modeLabel}</div>
        {([["all", t.modeAll], ["only", t.modeOnly], ["except", t.modeExcept]] as const).map(([mode, label]) => (
          <label className="radio-row" key={mode}>
            <input type="radio" name="perProcessMode" checked={(data.settings.perProcessMode ?? "all") === mode}
              onChange={() => updateSettings({ perProcessMode: mode })} />{label}
          </label>
        ))}
        <div className="section-label">{t.processes}</div>
        {data.settings.tunnelProcesses.map((proc) => {
          const icon = isProcessPath(proc) ? appIcons[proc] : null;
          return (
          <div className="kv" key={proc}>
            {icon
              ? <img className="proc-icon" src={icon} alt="" />
              : <span className="proc-icon proc-icon-fallback" aria-hidden="true">{processBasename(proc).charAt(0).toUpperCase()}</span>}
            <span className="v proc-meta">
              <span dir="ltr">{processBasename(proc)}</span>
              {isProcessPath(proc) && <span className="proc-path" dir="ltr">{proc}</span>}
            </span>
            <button className="ghost" onClick={() => updateSettings({
              tunnelProcesses: data.settings.tunnelProcesses.filter((x) => x !== proc) })}>{t.delete}</button></div>
          );
        })}
        <div className="inline-form">
          <button className="outline" onClick={pickTunnelApps}>{t.chooseFromExplorer}</button>
        </div>
        <AddRow placeholder={t.addProcessHint} button={t.add} onAdd={(value) => {
          const { list, addedCount } = mergeProcessEntries(data.settings.tunnelProcesses, [value]);
          if (addedCount > 0) updateSettings({ tunnelProcesses: list });
          else if (value.trim()) say(t.appAlreadyAdded);
        }} />
        <p className="hint">{t.changesNextConnect}</p>
      </div>
    </>);
  }

  function familySettingsView(family: Family) {
    const title = family === "v2ray" ? t.v2raySettings : family === "wireGuard" ? t.wgSettings : t.masqueSettings;
    const famSelected = data.profiles.find((p) => p.id === data.selected[family]);
    return (<>
      {pageHead(title)}
      <div className="card">
        {family === "v2ray" ? (<>
          <SettingRow label={t.smartConnect} sub={t.smartConnectSub}>{toggleSetting("smartConnect")}</SettingRow>
          <SettingRow label={t.tlsFragment} sub={t.tlsFragmentNote}
            onClick={() => { setSection("v2ray"); go("profiles"); }} />
          <SettingRow label={t.subscriptions} sub={t.subsNote}
            onClick={() => { setSection("v2ray"); go("profiles"); }} />
        </>) : (<>
          <SettingRow label={t.autoScanLabel} sub={t.autoScanSub}>{toggleSetting("autoScan")}</SettingRow>
          {family === "wireGuard" ? (
            <SettingRow label={t.wgScanSub}
              onClick={() => {
                if (famSelected) { setScannerId(famSelected.id); go("scanner"); }
                else say(t.selectConfig);
              }} />
          ) : (<>
            <SettingRow label={t.scanEndpoints} sub={t.masqueScanSub}
              onClick={() => {
                if (famSelected) { setScannerId(famSelected.id); go("masqueEndpoints"); }
                else say(t.selectConfig);
              }} />
            <SettingRow label={t.scanSni} sub={t.masqueScanSub}
              onClick={() => {
                if (famSelected) { setScannerId(famSelected.id); go("masqueSni"); }
                else say(t.selectConfig);
              }} />
          </>)}
        </>)}
      </div>
      <p className="hint">{family === "v2ray" ? t.xrayNote : t.changesNextConnect}</p>
    </>);
  }

  function backupView() {
    return (<>
      {pageHead(t.backupRestore)}
      <div className="card">
        <SettingRow label={t.exportBackup} sub="cyber6-backup.json">
          <button className="primary" onClick={async () => {
            if (inTauri) {
              try { downloadFile("cyber6-backup.json", await invoke<string>("export_backup")); say(t.backupSaved, true); }
              catch (e) { say(String(e)); }
            } else { downloadFile("cyber6-backup.json", JSON.stringify(data, null, 2)); say(t.backupSaved, true); }
          }}>{t.exportBackup}</button>
        </SettingRow>
        <div className="setting-row">
          <span className="grow">{t.importBackup}</span>
          <label className="outline" style={{ cursor: "pointer" }}>{t.importBackup}
            <input type="file" accept=".json,application/json" hidden onChange={async (e) => {
              const f = e.target.files?.[0]; e.target.value = "";
              if (!f) return;
              const text = await f.text();
              if (inTauri) {
                try { await invoke("import_backup", { text }); await refresh(); say(t.backupRestored, true); }
                catch { say(t.notBackup); }
              } else {
                try {
                  const parsed = JSON.parse(text);
                  if (!parsed || !Array.isArray(parsed.profiles)) throw new Error("bad");
                  setData({ ...defaultData, ...parsed, settings: { ...defaultData.settings, ...parsed.settings } });
                  say(t.backupRestored, true);
                } catch { say(t.notBackup); }
              }
            }} />
          </label>
        </div>
      </div>
    </>);
  }

  function supportView() {
    return (<>
      {pageHead(t.support)}
      <div className="card">
        <SettingRow label="Cyber6" sub={t.secureTools} />
        <SettingRow label={t.version}><span className="val num">{appVersion}</span></SettingRow>
        <SettingRow label="Telegram" sub="@the6ixbiprojects"
          onClick={() => { void invoke("open_url", { url: "https://t.me/the6ixbiprojects" }).catch(() => undefined); }} />
        <SettingRow label="GitHub" sub="6ixbidev/Cyber6-Windows"
          onClick={() => { void invoke("open_url", { url: "https://github.com/6ixbidev/Cyber6-Windows" }).catch(() => undefined); }} />
        <SettingRow label={t.checkUpdates}>
          <button className="outline" disabled={busy === "check_update"} onClick={checkUpdate}>{t.checkUpdates}</button>
        </SettingRow>
      </div>
      <p className="hint about-body"><NameWithFlags name={t.aboutBody} /></p>
    </>);
  }

  /* ---------------- drawer + shell ----------------
     Android drawer order: Configs, Speed test, Logs, Routing &
     tunnel, General settings, ONLY the current family's settings,
     Support, Backup & restore; theme + language at the bottom.
     (Battery Management is Android-only — no Windows equivalent,
     so no dummy row.) */
  const familySettingsItem: [string, string, () => void] = section === "v2ray"
    ? ["🛡", t.v2raySettings, () => go("v2raySettings")]
    : section === "wireGuard"
      ? ["🛡", t.wgSettings, () => go("wgSettings")]
      : ["🛡", t.masqueSettings, () => go("masqueSettings")];
  const drawerItems: [string, string, () => void, boolean?][] = [
    // Pause/Resume lives in the drawer on Windows (Android: the
    // notification); the approved home has no extra controls.
    ...((conn === "connected" || conn === "paused")
      ? [[conn === "paused" ? "▶" : "⏸", conn === "paused" ? t.resume : t.pause,
          () => { setDrawer(false); pauseResume(); }] as [string, string, () => void]]
      : []),
    ["▤", t.configs, () => go("profiles"), view === "profiles"],
    ["◔", t.speedTest, () => go("speed")],
    ["☰", t.logs, () => { go("log"); if (inTauri) invoke<string[]>("get_stage_log").then(setStageLog).catch(() => undefined); }],
    ["🛡", t.routingTunnel, () => go("routing")],
    ["⚙", t.generalSettings, () => go("general")],
    familySettingsItem,
    ["ⓘ", t.support, () => go("support")],
    ["⇅", t.backupRestore, () => go("backup")],
  ];
  const exportSub = data.subscriptions.find((s) => s.id === subMenuId);

  return (
    <div className="app">
      {/* Cold-start splash (Android maybeShowSplash): logo/halo/
          wordmark glow in, overlay fades at 780 ms; never blocks
          input (pointer-events none), pure CSS so it plays once
          per launch and removes itself via visibility. */}
      <div className="splash" aria-hidden>
        <div className="splash-halo" />
        <img className="splash-logo" src={cyber6Logo} alt="" />
        <div className="splash-word" dir="ltr">CYBER6</div>
      </div>
      {/* Home top bar: hamburger only (Android v2.1.2). Other
          screens carry their own back + title bar. */}
      {view === "home" && (
        <header className="topbar">
          <button className="icon-btn burger" aria-label={t.settings} onClick={() => setDrawer(true)}>☰</button>
          <div className="topbar-logo" dir="ltr">Cyber<span>6</span></div>
          <span className="topbar-spacer" />
        </header>
      )}

      {drawer && (<>
        <div className="scrim" onClick={() => setDrawer(false)} />
        <aside className="drawer" aria-label="Menu">
          <div className="drawer-head">
            <img className="brand-logo" src={cyber6Logo} alt="" />
            <div className="brand">Cyber6</div>
            <div className="sub">{t.secureTools}</div>
          </div>
          <nav>
            {drawerItems.map(([glyph, label, action, active]) => (
              <button key={label} className={active ? "drawer-item active" : "drawer-item"} onClick={action}>
                <span className="glyph">{glyph}</span><span>{label}</span>
              </button>
            ))}
          </nav>
          <div className="drawer-foot">
            <div className="drawer-seg-row">
              <label>{t.theme}</label>
              <div className="segment">
                {([["light", t.themeLight], ["dark", t.themeDark], ["system", t.themeSystem]] as const).map(([theme, label]) => (
                  <button key={theme} className={data.settings.theme === theme ? "active" : ""}
                    onClick={() => updateSettings({ theme })}>{label}</button>
                ))}
              </div>
            </div>
            <div className="drawer-seg-row">
              <label>{t.language}</label>
              <div className="segment">
                <button className={data.settings.language === "fa" ? "active" : ""}
                  onClick={() => updateSettings({ language: "fa" })}>فارسی</button>
                <button className={data.settings.language === "en" ? "active" : ""}
                  onClick={() => updateSettings({ language: "en" })}>English</button>
              </div>
            </div>
          </div>
        </aside>
      </>)}

      <main ref={mainRef} className={view === "home" ? "main home-main" : "main"}>
        {view === "log" && (
          <>
            {pageHead(t.logs)}
            <div className="card" style={{ marginBottom: 12 }}>
              <pre dir="ltr" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word", fontSize: 12, textAlign: "left" }}>
                {stageLog.length ? stageLog.join("\n") : t.logEmpty}
              </pre>
            </div>
            <div className="detail-actions">
              <button className="outline" onClick={async () => {
                const lines = inTauri ? await invoke<string[]>("get_stage_log").catch(() => stageLog) : stageLog;
                setStageLog(lines);
                try { await navigator.clipboard.writeText(lines.join("\n")); say(t.logCopied, true); }
                catch { say(lines.join("\n")); }
              }}>{t.copy}</button>
              <button className="outline" onClick={async () => {
                if (inTauri) await invoke("clear_stage_log").catch(() => undefined);
                setStageLog([]); setLogCount(0);
              }}>{t.logClear}</button>
            </div>
          </>
        )}
        {view === "home" && homeView()}
        {view === "profiles" && profilesView()}
        {view === "detail" && detailView()}
        {view === "scanner" && scannerView("wg")}
        {view === "masqueEndpoints" && scannerView("masqueEndpoints")}
        {view === "masqueSni" && scannerView("masqueSni")}
        {view === "general" && generalView()}
        {view === "routing" && routingView()}
        {view === "v2raySettings" && familySettingsView("v2ray")}
        {view === "wgSettings" && familySettingsView("wireGuard")}
        {view === "masqueSettings" && familySettingsView("masque")}
        {view === "backup" && backupView()}
        {view === "support" && supportView()}
        {view === "speed" && <SpeedView t={t} inTauri={inTauri} invoke={invoke} head={pageHead(t.speedTest)} connected={conn === "connected"} />}
        {view === "usage" && <UsageView t={t} lang={data.settings.language} inTauri={inTauri} invoke={invoke} head={pageHead(t.trafficUsage)} />}
      </main>

      {/* Bottom nav: home only — hidden on the profiles screen and
          every sub-screen (Android showScreen). A tab tap always
          lands on home and only switches the family context. */}
      {view === "home" && (
        <nav className="bottom-nav" role="tablist">
          {([["v2ray", "V2Ray", "bolt"], ["wireGuard", "WireGuard", "shield"], ["masque", "MASQUE", "mask"]] as [Family, string, string][]).map(([id, label, glyph]) => (
            <button key={id} role="tab" aria-selected={section === id}
              className={section === id ? "nav-item active" : "nav-item"}
              style={section === id ? { color: ringColor } : undefined}
              onClick={() => { setSection(id); goHome(); }}>
              <span className="nav-indicator" style={{ background: ringColor }} />
              <span className="nav-glyph"><Glyph kind={glyph} size={26} /></span>
              <span className="nav-label">{label}</span>
            </button>
          ))}
        </nav>
      )}

      {notice && (
        <div className={noticeOk ? "notice toast ok" : "notice toast"} role="status" aria-live="polite">{notice}</div>
      )}

      {updateInfo && (
        <div className="sheet-scrim update-scrim" role="dialog" aria-modal="true"
          aria-label={t.updateAvailable}>
          <div className="sheet dialog">
            <h2>{t.updateAvailable}{updateInfo.version ? ` · v${updateInfo.version}` : ""}</h2>
            <p className="hint">
              {t.updatePrompt.replace("{version}", updateInfo.version ?? "")}
            </p>
            <div className="row-actions" style={{ justifyContent: "flex-end" }}>
              <button className="outline" disabled={updateOpening}
                onClick={() => setUpdateInfo(null)}>{t.later}</button>
              <button className="primary" disabled={updateOpening}
                onClick={() => { void downloadUpdate(); }}>
                {updateOpening ? "…" : t.downloadBtn}
              </button>
            </div>
          </div>
        </div>
      )}

      {menu && (
        <div className="sheet-scrim" onClick={() => setMenu(null)}>
          <div className="sheet dialog menu-dialog" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={typeof menu.title === "string" ? menu.title : undefined}>
            <h2>{typeof menu.title === "string" ? <NameWithFlags name={menu.title} /> : menu.title}</h2>
            {menu.items.map((item) => (
              <button key={item.label} className={item.danger ? "menu-item danger-text" : "menu-item"}
                onClick={() => { setMenu(null); item.action(); }}>{item.label}</button>
            ))}
          </div>
        </div>
      )}
      {exportSub?.url && (
        <div className="sheet-scrim" onClick={() => setSubMenuId(null)}>
          <div className="sheet dialog" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={t.exportSubscription}>
            <h2>{t.exportSubscription} · <NameWithFlags name={exportSub.name} /></h2>
            <div className="detail-actions">
              <button className="outline" onClick={async () =>
                say(await copyText(exportSub.url!) ? t.copied : t.importError, true)}>{t.copy}</button>
            </div>
            <QrSvg text={exportSub.url} tooLong={t.qrTooLong} />
            <div className="row-actions" style={{ justifyContent: "flex-end" }}>
              <button className="outline" onClick={() => setSubMenuId(null)}>{t.close}</button>
            </div>
          </div>
        </div>
      )}
      {importSheet()}
    </div>
  );
}

/* ---------------- standalone sub-views / forms ---------------- */
function PasteBox({ t, onImport, onCancel }: { t: Strings; onImport: (text: string) => void; onCancel: () => void }) {
  const [text, setText] = useState("");
  return (
    <div>
      <textarea rows={5} dir="ltr" style={{ width: "100%" }} value={text}
        onChange={(e) => setText(e.target.value)} placeholder={t.pastePlaceholder} />
      <div className="row-actions" style={{ justifyContent: "flex-end" }}>
        <button className="outline" onClick={onCancel}>{t.cancel}</button>
        <button className="primary" disabled={!text.trim()} onClick={() => onImport(text)}>{t.add}</button>
      </div>
    </div>
  );
}
function SubscriptionForm({ t, busy, onAdd, onCancel }: {
  t: Strings; busy: boolean; onAdd: (name: string, url: string) => void; onCancel: () => void;
}) {
  const [name, setName] = useState(""), [url, setUrl] = useState("");
  return (
    <div>
      <input value={name} onChange={(e) => setName(e.target.value)} placeholder={t.subNameHint} style={{ width: "100%", marginBottom: 10 }} />
      <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder={t.subUrlHint} dir="ltr" style={{ width: "100%" }} />
      <div className="row-actions" style={{ justifyContent: "flex-end" }}>
        <button className="outline" onClick={onCancel}>{t.cancel}</button>
        <button className="primary" disabled={busy || !url.trim()} onClick={() => onAdd(name.trim(), url.trim())}>{t.add}</button>
      </div>
    </div>
  );
}
function ExportQr({ t, getText }: { t: Strings; getText: () => Promise<string | null> }) {
  const [text, setText] = useState<string | null>(null);
  const [shown, setShown] = useState(false);
  return (
    <div className="row-actions">
      <button className="outline" onClick={async () => {
        if (shown) { setShown(false); return; }
        setText(await getText()); setShown(true);
      }}>{t.showQr}</button>
      {shown && (text ? <QrSvg text={text} tooLong={t.qrTooLong} /> : <p className="hint">{t.qrTooLong}</p>)}
    </div>
  );
}
function AddRow({ placeholder, button, onAdd }: { placeholder: string; button: string; onAdd: (v: string) => void }) {
  const [value, setValue] = useState("");
  return (
    <div className="inline-form">
      <input value={value} onChange={(e) => setValue(e.target.value)} placeholder={placeholder} dir="ltr"
        onKeyDown={(e) => { if (e.key === "Enter" && value.trim()) { onAdd(value); setValue(""); } }} />
      <button className="primary" disabled={!value.trim()} onClick={() => { onAdd(value); setValue(""); }}>{button}</button>
    </div>
  );
}
function RuleForm({ t, onAdd }: { t: Strings; onAdd: (r: RoutingRule) => void }) {
  const [kind, setKind] = useState<RoutingRule["kind"]>("domain");
  const [action, setAction] = useState<RoutingRule["action"]>("direct");
  const [value, setValue] = useState("");
  const hint = action === "direct" ? t.ruleDirectHint : action === "proxy" ? t.ruleProxyHint : t.ruleBlockHint;
  return (
    <div style={{ padding: "10px 0" }}>
      <div className="inline-form">
        <select value={kind} onChange={(e) => setKind(e.target.value as RoutingRule["kind"])}>
          <option value="domain">{t.kindDomain}</option>
          <option value="ip">{t.kindIp}</option>
          <option value="process">{t.kindProcess}</option>
        </select>
        <select value={action} onChange={(e) => setAction(e.target.value as RoutingRule["action"])}>
          <option value="direct">{t.ruleDirect}</option>
          <option value="proxy">{t.ruleProxy}</option>
          <option value="block">{t.ruleBlock}</option>
        </select>
        <input value={value} onChange={(e) => setValue(e.target.value)} placeholder={t.ruleValueHint} dir="ltr" />
        <button className="primary" disabled={!value.trim()}
          onClick={() => { onAdd({ kind, action, value: value.trim() }); setValue(""); }}>{t.addRule}</button>
      </div>
      <p className="hint">{hint}</p>
    </div>
  );
}

type InvokeFn = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;

type ScanKind = "wg" | "masqueEndpoints" | "masqueSni";

/* Android ScannerActivity / MasqueScannerActivity parity.
   WG page: profile + current endpoint, WARP/Generic mode radios
   (preselected from profile type), generic candidates, WARP
   first-wave count, remembered custom ranges, honest note,
   Start/Stop/Rescan, progress bar + tested/found counter, live
   responders fastest-first, tap applies. MASQUE gets two
   separate pages (user rule): Scan Endpoints and Scan SNI, each
   with its own header/note/counter/results. Manual choice is
   always the user's — nothing auto-applies from these pages
   (auto-scan applies its own winner in the background). */
function Scanner({ kind, t, profile, connected, inTauri, invoke, say, refresh, back, rtl }: {
  kind: ScanKind; t: Strings; profile?: Profile; connected: boolean;
  inTauri: boolean; invoke: InvokeFn;
  say: (m: string, ok?: boolean) => void; refresh: () => Promise<void>;
  back: () => void; rtl: boolean;
}) {
  const isSni = kind === "masqueSni";
  const isMasque = kind !== "wg";
  const rangesKey = isMasque ? "cyber6-masque-custom-ranges" : "cyber6-warp-custom-ranges";
  const [customRanges, setCustomRanges] = useState(() => {
    try { return localStorage.getItem(rangesKey) ?? ""; } catch { return ""; }
  });
  const [genericText, setGenericText] = useState("");
  const [count, setCount] = useState("48");
  const warpLike = !!profile && (/warp/i.test(profile.name)
    || /cloudflare/i.test(profile.server));
  const [mode, setMode] = useState<"warp" | "generic">(warpLike ? "warp" : "generic");
  const [scanning, setScanning] = useState(false);
  const [hits, setHits] = useState<ScanHit[]>([]);
  const [sniHits, setSniHits] = useState<SniHit[]>([]);
  const [tested, setTested] = useState(0);
  const [total, setTotal] = useState(0);
  const [done, setDone] = useState(false);
  const [stopped, setStopped] = useState(false);
  const [applied, setApplied] = useState<string | null>(null);
  const [error, setError] = useState("");
  const startedRef = useRef(false);

  const responders = hits.filter((h) => h.outcome.kind === "delay")
    .sort((a, b) => (a.outcome.kind === "delay" && b.outcome.kind === "delay"
      ? a.outcome.ms - b.outcome.ms : 0));
  const sniResponders = sniHits.filter(([, o]) => o.kind === "delay")
    .sort((a, b) => (a[1].kind === "delay" && b[1].kind === "delay" ? a[1].ms - b[1].ms : 0));
  const found = isSni ? sniResponders.length : responders.length;
  const progress = (tt: number, tot: number, f: number) => t.scanProgress
    .replace("{tested}", String(tt)).replace("{total}", String(tot))
    .replace("{found}", String(f));

  /* Live results: each outcome streams in as it lands. */
  useEffect(() => {
    if (!inTauri || !profile) return;
    let unlisten: (() => void) | undefined;
    let dead = false;
    import("@tauri-apps/api/event").then(({ listen }) =>
      listen<ScanProgressEvent>("scan-progress", (event) => {
        const e = event.payload;
        if (e.profileId !== profile.id || e.kind !== kind) return;
        setTotal(e.total);
        if (e.hit) {
          setTested((n) => n + 1);
          const hit = e.hit;
          setHits((prev) => prev.some((h) =>
            h.candidate.ip === hit.candidate.ip && h.candidate.port === hit.candidate.port)
            ? prev : [...prev, hit]);
        } else if (e.sni && e.outcome) {
          setTested((n) => n + 1);
          const pair: SniHit = [e.sni, e.outcome];
          setSniHits((prev) => prev.some(([s]) => s === pair[0]) ? prev : [...prev, pair]);
        }
      }).then((fn) => { if (dead) fn(); else unlisten = fn; }),
    ).catch(() => undefined);
    return () => { dead = true; unlisten?.(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile?.id, kind]);

  async function runScan() {
    if (!profile) return;
    if (!inTauri) { say(t.tauriOnly); return; }
    if (connected) { setError(t.scanRefuseConnected); return; }
    try { localStorage.setItem(rangesKey, customRanges); } catch { /* remembered best-effort */ }
    setScanning(true); setHits([]); setSniHits([]); setTested(0); setTotal(0);
    setDone(false); setStopped(false); setApplied(null); setError("");
    try {
      if (isSni) {
        const rows = await invoke<SniHit[]>("scan_sni", { profileId: profile.id });
        setSniHits(rows); setTested(rows.length); setTotal(rows.length);
      } else {
        const rows = await invoke<ScanHit[]>("scan_endpoints", {
          profileId: profile.id, customText: customRanges,
          mode: isMasque ? null : mode,
          count: isMasque ? null : Math.min(48, Math.max(1, parseInt(count, 10) || 48)),
          genericText: isMasque ? null : genericText,
        });
        setHits(rows); setTested(rows.length); setTotal(rows.length);
      }
      setDone(true);
    } catch (e) { setError(String(e)); }
    finally { setScanning(false); }
  }

  /* Auto-start on open (user rule for these pages); a connected
     VPN shows the Android refusal instead of scanning. */
  useEffect(() => {
    if (startedRef.current || !profile) return;
    startedRef.current = true;
    if (connected) { setError(t.scanRefuseConnected); return; }
    if (kind === "wg" && mode === "generic" && !genericText.trim()) return;
    void runScan();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile?.id]);

  if (!profile) return <p className="empty">{t.selectConfig}</p>;
  const currentEndpoint = `${profile.server}:${profile.port}`;
  const currentSni = profile.params.sni || "consumer-masque.cloudflareclient.com";
  const isH2 = (profile.params.transport ?? "").toLowerCase() === "h2";
  const status = error ? error
    : scanning ? progress(tested, total, found)
    : done ? (stopped ? `${t.scanStopped} ${progress(tested, total, found)}`
      : found ? (isSni ? t.sniScanDone : t.scanDoneCount)
          .replace("{tested}", String(tested)).replace("{found}", String(found))
      : (isSni ? t.sniScanNoneFound : isMasque ? t.masqueScanNoneFound : t.scanNoneFound)
          .replace("{tested}", String(tested)))
    : t.scanIdle;

  return (
    <>
      <div className="page-head">
        <button className="icon-btn" onClick={back} aria-label={t.back}>{rtl ? "→" : "←"}</button>
        <h2>{isSni ? t.scanSni : isMasque ? t.scanEndpoints : t.scannerTitle}</h2>
      </div>
      <div className="scan-head" dir="ltr">
        <div>{t.scanProfile}: [{isMasque ? "MASQUE" : BADGE[profile.protocol]}] <NameWithFlags name={profile.name} /></div>
        {isMasque && <div>{t.scanTransport}: {isH2 ? `H2 (HTTP/2 · TCP ${profile.port})` : `H3 (QUIC · UDP ${profile.port})`}</div>}
        <div>{t.scanCurrentEndpoint}: {currentEndpoint}</div>
        {isSni && <div>SNI: {currentSni}</div>}
      </div>
      <p className="hint scan-note">
        {isSni ? t.sniScanNote : isMasque ? t.masqueScanHonestNote : t.scanHonestNote}</p>

      {kind === "wg" && (<>
        <div className="section-label">{t.scanModeLabel}</div>
        <div className="scan-radios" dir="ltr">
          <label><input type="radio" name="scan-mode" checked={mode === "warp"}
            onChange={() => setMode("warp")} /> WARP</label>
          <label><input type="radio" name="scan-mode" checked={mode === "generic"}
            onChange={() => setMode("generic")} /> Generic WireGuard</label>
        </div>
        <div className="section-label">{t.scanGenericLabel}</div>
        <textarea className="scan-input" rows={2} dir="ltr" value={genericText}
          onChange={(e) => setGenericText(e.target.value)}
          placeholder={"e.g. 203.0.113.0/24\nor 198.51.100.7\nor 198.51.100.7:51820"} />
        <div className="section-label">{t.scanWarpCountLabel}</div>
        <input className="scan-input" dir="ltr" inputMode="numeric" value={count}
          onChange={(e) => setCount(e.target.value.replace(/[^\d]/g, ""))} />
        <div className="section-label">{t.scanWarpCustomLabel}</div>
        <textarea className="scan-input" rows={2} dir="ltr" value={customRanges}
          onChange={(e) => setCustomRanges(e.target.value)}
          placeholder={"e.g. 8.6.112.0/24\nor 203.0.113.7"} />
      </>)}
      {kind === "masqueEndpoints" && (<>
        <div className="section-label">{t.masqueCustomRangesLabel}</div>
        <textarea className="scan-input" rows={2} dir="ltr" value={customRanges}
          onChange={(e) => setCustomRanges(e.target.value)}
          placeholder={"e.g. 162.159.198.0/24\nor 203.0.113.7\nor 203.0.113.7:8443"} />
      </>)}

      <button className="primary scan-main-btn" onClick={() => {
        if (scanning) {
          setStopped(true);
          if (inTauri) invoke("cancel_scan").catch(() => undefined);
        } else void runScan();
      }}>{scanning ? t.stop : done ? t.rescan : isSni ? t.scanSni : isMasque ? t.scanEndpoints : t.startScan}</button>

      <p className={error ? "notice" : "hint scan-status"}>{status}</p>
      {(scanning || done) && total > 0 && (<>
        {isMasque && !isSni && <p className="hint scan-counter">
          {t.scanCandidates.replace("{n}", String(total))}</p>}
        <div className="scan-progress"><div style={{
          width: `${total ? Math.min(100, (tested / total) * 100) : 0}%` }} /></div>
        <p className="hint scan-counter">{progress(tested, total, found)}</p>
      </>)}

      <div className="scan-results">
        {!isSni && responders.map((h, i) => {
          const ep = `${h.candidate.ip}:${h.candidate.port}`;
          const tag = applied === ep ? `✓ ${t.appliedTag}`
            : ep === currentEndpoint ? `● ${t.currentTag}` : "";
          return (
            <button key={ep} className={`config scan-row${tag ? " selected" : ""}`}
              onClick={async () => {
                try {
                  await invoke("apply_scan_winner", {
                    profileId: profile.id, ip: h.candidate.ip,
                    port: h.candidate.port, sni: null });
                  setApplied(ep); await refresh();
                  say(t.scanAppliedMsg.replace("{endpoint}", ep)
                    .replace("{name}", profile.name), true);
                } catch (e) { say(String(e)); }
              }}>
              <span className="config-main">
                <strong dir="ltr">#{i + 1}&nbsp;&nbsp;{ep}</strong>
                {tag && <small className="scan-tag">{tag}</small>}
              </span>
              <span className="ping num" style={{
                color: pingColor(h.outcome.kind === "delay" ? h.outcome.ms : undefined) }}>
                {h.outcome.kind === "delay" ? `${h.outcome.ms} ms` : "—"}</span>
            </button>
          );
        })}
        {isSni && sniResponders.map(([sni, outcome], i) => {
          const tag = applied === sni ? `✓ ${t.appliedTag}`
            : sni === currentSni ? `● ${t.currentTag}` : "";
          return (
            <button key={sni} className={`config scan-row${tag ? " selected" : ""}`}
              onClick={async () => {
                try {
                  await invoke("set_masque_sni", { id: profile.id, sni });
                  setApplied(sni); await refresh();
                  say(t.sniAppliedMsg.replace("{endpoint}", sni)
                    .replace("{name}", profile.name), true);
                } catch (e) { say(String(e)); }
              }}>
              <span className="config-main">
                <strong dir="ltr">#{i + 1}&nbsp;&nbsp;{sni}</strong>
                {tag && <small className="scan-tag">{tag}</small>}
              </span>
              <span className="ping num" style={{
                color: pingColor(outcome.kind === "delay" ? outcome.ms : undefined) }}>
                {outcome.kind === "delay" ? `${outcome.ms} ms` : "—"}</span>
            </button>
          );
        })}
      </div>
    </>
  );
}

function SpeedView({ t, inTauri, invoke, head, connected }: {
  t: Strings; inTauri: boolean; invoke: InvokeFn; head: React.ReactNode; connected: boolean;
}) {
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<SpeedResult | null>(null);
  const [error, setError] = useState("");
  return (
    <>
      {head}
      <p className="hint">{connected ? t.speedTunnel : t.speedDirect}</p>
      {error && <p className="notice">{error}</p>}
      {!result && !running && <p className="hint">{t.speedIdle}</p>}
      <div className="row-actions">
        <button className="primary" disabled={running} onClick={async () => {
          if (!inTauri) { setError(t.tauriOnly); return; }
          setRunning(true); setResult(null); setError("");
          try { setResult(await invoke<SpeedResult>("speed_test")); }
          catch { setError(t.speedFailed); } finally { setRunning(false); }
        }}>{running ? t.speedRunning : result ? t.speedAgain : t.runSpeedTest}</button>
        {running && <button className="outline" onClick={() => inTauri && invoke("cancel_speed_test").catch(() => undefined)}>{t.cancel}</button>}
      </div>
      {result && (
        <div className="stat-grid" style={{ marginTop: 16 }}>
          <div className="stat-card"><div><label>{t.ping}</label><strong className="num">{result.pingMs} ms</strong></div></div>
          <div className="stat-card"><div><label>{t.download}</label><strong className="num">{result.downloadMbps.toFixed(1)} {t.mbps}</strong></div></div>
          <div className="stat-card"><div><label>{t.upload}</label><strong className="num">{result.uploadMbps.toFixed(1)} {t.mbps}</strong></div></div>
          <div className="stat-card"><div><label>{t.network}</label><strong>{result.path === "tunnel" ? t.speedTunnel : t.speedDirect}</strong></div></div>
        </div>
      )}
    </>
  );
}

/* Android UsageActivity parity: daily = last 7 days, weekly =
   last 4 x 7 days, monthly = last 6 calendar months; bars stacked
   per protocol family in Android's colors (V2Ray #38BDF8,
   WireGuard #34D17B, MASQUE #A855F7). Backend `usage_stats` rows
   are per-day-per-family; buckets are fixed windows ending today
   (local dates, matching the backend's day keys), so days with no
   traffic render as honest zero bars instead of vanishing. */
const USAGE_FAMILIES = [
  { key: "v2ray", label: "V2Ray", color: "#38bdf8" },
  { key: "wireguard", label: "WireGuard", color: "#34d17b" },
  { key: "masque", label: "MASQUE", color: "#a855f7" },
] as const;
type UsageFamilyKey = (typeof USAGE_FAMILIES)[number]["key"];
type UsageTotals = Record<UsageFamilyKey, { down: number; up: number }>;
const emptyUsageTotals = (): UsageTotals => ({
  v2ray: { down: 0, up: 0 },
  wireguard: { down: 0, up: 0 },
  masque: { down: 0, up: 0 },
});

function UsageView({ t, lang, inTauri, invoke, head }: {
  t: Strings; lang: Language; inTauri: boolean; invoke: InvokeFn; head: React.ReactNode;
}) {
  const [days, setDays] = useState<UsageDay[] | null>(null);
  const [period, setPeriod] = useState<"daily" | "weekly" | "monthly">("daily");
  const [error, setError] = useState("");
  useEffect(() => {
    if (!inTauri) { setError(t.tauriOnly); setDays([]); return; }
    invoke<UsageDay[]>("usage_stats").then(setDays).catch((e) => { setError(String(e)); setDays([]); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const buckets = useMemo(() => {
    const byDay = new Map<string, UsageTotals>();
    for (const d of days ?? []) {
      // Tolerate casing drift ("wireGuard") without inventing data:
      // unknown families are dropped, never folded into another one.
      const fam = String(d.family).toLowerCase() as UsageFamilyKey;
      if (!USAGE_FAMILIES.some((f) => f.key === fam)) continue;
      const day = byDay.get(d.day) ?? emptyUsageTotals();
      if (Number.isFinite(d.down)) day[fam].down += Math.max(0, d.down);
      if (Number.isFinite(d.up)) day[fam].up += Math.max(0, d.up);
      byDay.set(d.day, day);
    }
    // Gregorian month/weekday names in the UI language (fa-IR alone
    // would name Jalali months for Gregorian buckets).
    const locale = lang === "fa" ? "fa-IR-u-ca-gregory" : "en-US";
    const pad = (n: number) => String(n).padStart(2, "0");
    const dayKey = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
    const today = new Date(); today.setHours(0, 0, 0, 0);
    const daysAgo = (n: number) => {
      const d = new Date(today); d.setDate(d.getDate() - n); return d;
    };
    const specs: { key: string; label: string; title: string; days: string[] }[] = [];
    if (period === "daily") {
      for (let i = 6; i >= 0; i--) {
        const d = daysAgo(i), key = dayKey(d);
        specs.push({
          key, title: key, days: [key],
          label: new Intl.DateTimeFormat(locale, { weekday: "short" }).format(d),
        });
      }
    } else if (period === "weekly") {
      for (let w = 3; w >= 0; w--) {
        const keys = Array.from({ length: 7 }, (_, i) => dayKey(daysAgo(w * 7 + 6 - i)));
        specs.push({
          key: keys[0], label: `W${4 - w}`, days: keys,
          title: `${keys[0]} … ${keys[6]}`,
        });
      }
    } else {
      for (let m = 5; m >= 0; m--) {
        const first = new Date(today.getFullYear(), today.getMonth() - m, 1);
        const lastDate = new Date(first.getFullYear(), first.getMonth() + 1, 0).getDate();
        const prefix = `${first.getFullYear()}-${pad(first.getMonth() + 1)}`;
        specs.push({
          key: prefix, title: prefix,
          label: new Intl.DateTimeFormat(locale, { month: "short" }).format(first),
          days: Array.from({ length: lastDate }, (_, i) => `${prefix}-${pad(i + 1)}`),
        });
      }
    }
    return specs.map((spec) => {
      const totals = emptyUsageTotals();
      for (const key of spec.days) {
        const day = byDay.get(key);
        if (!day) continue;
        for (const f of USAGE_FAMILIES) {
          totals[f.key].down += day[f.key].down;
          totals[f.key].up += day[f.key].up;
        }
      }
      const down = USAGE_FAMILIES.reduce((s, f) => s + totals[f.key].down, 0);
      const up = USAGE_FAMILIES.reduce((s, f) => s + totals[f.key].up, 0);
      return { ...spec, totals, down, up };
    });
  }, [days, period, lang]);
  const max = Math.max(1, ...buckets.map((b) => b.down + b.up));
  const totalDown = buckets.reduce((s, b) => s + b.down, 0);
  const totalUp = buckets.reduce((s, b) => s + b.up, 0);
  const familyTotals = USAGE_FAMILIES.map((f) => ({
    ...f,
    down: buckets.reduce((s, b) => s + b.totals[f.key].down, 0),
    up: buckets.reduce((s, b) => s + b.totals[f.key].up, 0),
  }));
  const hasRows = (days?.length ?? 0) > 0;
  return (
    <>
      {head}
      {error && <p className="notice">{error}</p>}
      <div className="segment" style={{ maxWidth: 420, marginBottom: 14 }}>
        {([["daily", t.daily], ["weekly", t.weekly], ["monthly", t.monthly]] as const).map(([p, label]) => (
          <button key={p} className={period === p ? "active" : ""} onClick={() => setPeriod(p)}>{label}</button>
        ))}
      </div>
      {days === null ? <p className="hint">{t.testing}</p>
        : !hasRows ? <p className="empty">{t.noUsage}</p> : (<>
          <div className="chart">
            {buckets.map((b) => {
              // DOM order is top-first in the column: MASQUE on
              // top, V2Ray at the base (Android stack order).
              // Zero segments are omitted — the .bar min-height
              // would otherwise paint a fake sliver.
              const segments = [...USAGE_FAMILIES].reverse()
                .map((f) => ({ f, value: b.totals[f.key].down + b.totals[f.key].up }))
                .filter((s) => s.value > 0);
              const title = `${b.title}\n`
                + USAGE_FAMILIES.map((f) =>
                  `${f.label}: ${formatBytes(b.totals[f.key].down + b.totals[f.key].up)}`).join("\n")
                + `\n↓ ${formatBytes(b.down)}  ↑ ${formatBytes(b.up)}`;
              return (
                <div className="bar-wrap" key={b.key} title={title}>
                  {segments.map((s, i) => (
                    <div key={s.f.key} className="bar" style={{
                      height: `${(s.value / max) * 72}%`, background: s.f.color,
                      borderRadius: i === 0 ? "5px 5px 0 0" : "0",
                    }} />
                  ))}
                  <small>{b.label}</small>
                </div>
              );
            })}
          </div>
          <div className="legend" style={{ flexWrap: "wrap" }}>
            <span>↓ {t.download}: <strong className="num">{formatBytes(totalDown)}</strong></span>
            <span>↑ {t.upload}: <strong className="num">{formatBytes(totalUp)}</strong></span>
          </div>
          <div className="legend" style={{ flexWrap: "wrap" }}>
            {familyTotals.map((f) => (
              <span key={f.key}>
                <span style={{ color: f.color }}>■</span> {f.label}:{" "}
                <strong className="num">{formatBytes(f.down + f.up)}</strong>{" "}
                <span className="num">↓ {formatBytes(f.down)} ↑ {formatBytes(f.up)}</span>
              </span>
            ))}
          </div>
        </>)}
    </>
  );
}
