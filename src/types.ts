export type Family = "v2ray" | "wireGuard" | "masque";
export type Protocol =
  | "vless" | "vmess" | "trojan" | "shadowsocks"
  | "hysteria2" | "tuic" | "wireGuard" | "amneziaWg" | "masque";
export type Language = "fa" | "en";
/** Android drawer theme segment: Light / Dark / System. */
export type Theme = "dark" | "light" | "system";
export type ConnState =
  | "disconnected" | "connecting" | "connected" | "failed" | "paused"
  | "checking" | "scanning";

export interface Profile {
  id: string;
  name: string;
  family: Family;
  protocol: Protocol;
  server: string;
  port: number;
  credential?: string;
  params: Record<string, string>;
  rawLink?: string;
  subscriptionId?: string;
  pingMs?: number;
  /** Pinned configs sort right after the selected one (backend
   *  `toggle_pin`); absent = not pinned. */
  pinned?: boolean;
  createdAt: number;
  tlsFragment?: "off" | "mild" | "strong";
  lastScanAtMs?: number;
}

export interface Subscription {
  id: string;
  name: string;
  /** Never present/shown for the locked built-in Cyber6 subscription. */
  url?: string;
  autoUpdate: boolean;
  locked: boolean;
  lastUpdatedAt?: number;
}

export interface RoutingRule {
  kind: "domain" | "ip" | "process";
  value: string;
  action: "direct" | "proxy" | "block";
}

export type PerProcessMode = "all" | "only" | "except";
/** Config-list sort mode, persisted in Settings. */
export type ConfigSortMode = "default" | "ping" | "name";

export interface Settings {
  language: Language;
  theme: Theme;
  iranMode: boolean;
  blockAds: boolean;
  smartConnect: boolean;
  autoScan: boolean;
  killSwitch: boolean;
  proxyMode: boolean;
  /** Backend-compat fields only — Share UI is excluded on Windows. */
  shareVpn: boolean;
  shareHttp: boolean;
  autostart: boolean;
  autoConnectOnBoot: boolean;
  routingRules: RoutingRule[];
  /** Per-app tunnel entries: bare exe names (chrome.exe) and/or
   *  full exe paths picked in File Explorer. */
  tunnelProcesses: string[];
  /** Per-process tunnel mode (Windows per-app equivalent). */
  perProcessMode?: PerProcessMode;
  /** Config-list sort mode; restored on launch. */
  configSortMode?: ConfigSortMode;
}

/** One app returned by the native File Explorer picker
 *  (`pick_tunnel_apps`): full path, basename, best-effort icon
 *  as a PNG data URL (null/absent = show name + path only). */
export interface PickedApp {
  path: string;
  name: string;
  icon?: string | null;
}

export interface SelectedProfiles {
  v2ray?: string;
  wireGuard?: string;
  masque?: string;
}

export interface AppData {
  profiles: Profile[];
  subscriptions: Subscription[];
  settings: Settings;
  selected: SelectedProfiles;
}

export const BUILTIN_SUB_ID = "builtin-cyber6";

export const defaultSettings: Settings = {
  language: "fa",
  theme: "dark",
  iranMode: false,
  blockAds: false,
  smartConnect: false,
  autoScan: false,
  killSwitch: false,
  proxyMode: false,
  shareVpn: false,
  shareHttp: false,
  autostart: false,
  autoConnectOnBoot: false,
  routingRules: [],
  tunnelProcesses: [],
  perProcessMode: "all",
  configSortMode: "default",
};

export const defaultData: AppData = {
  profiles: [],
  subscriptions: [
    { id: BUILTIN_SUB_ID, name: "Cyber6", autoUpdate: false, locked: true },
  ],
  settings: defaultSettings,
  selected: {},
};

export type PingOutcome =
  | { kind: "delay"; ms: number }
  | { kind: "failed"; reason: string }
  | { kind: "skipped"; reason: string };

export interface PingResult {
  id: string;
  outcome: PingOutcome;
}

/** Tauri event `ping-progress`, emitted per V2Ray profile as its
 *  result lands (ms set on success, error set on failure). */
export interface PingProgressEvent {
  id: string;
  ms: number | null;
  error: string | null;
}

export interface ScanHit {
  candidate: { ip: string; port: number };
  outcome: PingOutcome;
}

/** scan_sni returns [sni, outcome] pairs. */
export type SniHit = [string, PingOutcome];

/** Tauri event `scan-progress`: one scanner outcome as it lands
 *  (Android live results). kind = scanner page. */
export interface ScanProgressEvent {
  profileId: string;
  kind: "wg" | "masqueEndpoints" | "masqueSni";
  total: number;
  hit: ScanHit | null;
  sni: string | null;
  outcome: PingOutcome | null;
}

export interface SpeedResult {
  pingMs: number;
  downloadMbps: number;
  uploadMbps: number;
  path: "direct" | "tunnel";
}

export interface NetworkInfo {
  mode?: string | null;
  country?: string | null;
  countryCode?: string | null;
  /** Single resolved address (v4 or v6) — the current backend shape. */
  ip?: string | null;
  /** Optional split fields: if the backend ever provides both
   *  families, the COUNTRY card prefers the IPv4 form. */
  ip4?: string | null;
  ipv4?: string | null;
  ip6?: string | null;
  ipv6?: string | null;
  operator?: string | null;
  /** IP cleanliness score 0–100 shown as «IP Point: N» under the
   *  IP; null/absent = unknown (dash), never a guessed score. */
  ipPoint?: number | null;
}

export interface ConnStatus {
  state: ConnState;
  profileId?: string | null;
  downloadBytes: number;
  uploadBytes: number;
  /** Authoritative session age in seconds; the backend resets it on
   *  every successful connect / switch / Smart re-pick / resume, so
   *  the UI timer syncs from this instead of counting on its own. */
  sessionElapsedSecs: number;
  proxyMode?: boolean;
  /** While state === "scanning": what is being scanned, shown
   *  under the connect button (e.g. «Scanning Endpoints»). */
  scanLabel?: string;
  /** Named health reason while Checking/Failed on a health
   *  verdict (Android healthFailReason); null otherwise. */
  failReason?: "noInternet" | "configDead" | null;
  /** Seconds until the auto-retry re-check; null = manual
   *  Retry only / no verdict. */
  retryInSecs?: number | null;
  /** Tunnel still up behind a red Failed verdict (hero
   *  button = Disconnect, cards stay live). */
  failTunnelUp?: boolean;
  /** Smart ping-testing phase (hero title); false while
   *  dialling the ranked candidate. */
  smartTesting?: boolean;
  killSwitchEngaged?: boolean;
  killSwitchPending?: boolean;
  systemProxyApplied?: boolean;
}

export interface UpdateInfo {
  available: boolean;
  version?: string;
  /** Download URL for this machine's arch installer asset
   *  (backend picks the arch); opened via `open_url`. */
  url?: string;
  /** Optional explicit arch-asset fields; preferred over `url`
   *  when the backend provides them. */
  assetUrl?: string;
  downloadUrl?: string;
}

/** One `usage_stats` row: a single day for a single protocol
 *  family (note the backend's lowercase "wireguard" here, unlike
 *  the camelCase `Family` used for profiles). */
export interface UsageDay {
  day: string;
  family: "v2ray" | "wireguard" | "masque";
  down: number;
  up: number;
}

/** Per-config country for list rows (backend `profile_countries` +
 *  `country-progress` events). code/country null = honestly
 *  unknown (dash in the UI), never a guessed country. */
export interface ProfileCountry {
  id: string;
  code?: string | null;
  country?: string | null;
}
