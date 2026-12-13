//! Traffic usage model + chart aggregation (pure, no I/O).
//!
//! Mirrors Android: a per-day history keyed `yyyy-MM-dd` ->
//! protocol (`v2ray` / `wireguard` / `masque`) -> bytes, kept for
//! the last 400 days, charted as daily (last 7 days), weekly
//! (last 4 x 7-day buckets) and monthly (last 6 months), stacked
//! per family with an overall total on top (`UsageActivity`).
//! Windows additionally keeps per-session records (profile,
//! start/end, up/down) so a session list can be shown; sessions
//! are capped, daily totals are the chart's source of truth.
//!
//! Dates are local-calendar date keys supplied by the caller
//! (the app knows the user's timezone; core stays timezone-free).
//! [`date_key_from_epoch_ms`] converts with an explicit UTC
//! offset for callers that only have epoch millis.

use crate::models::Family;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Android keeps the last 400 days of traffic history.
pub const MAX_DAILY_DAYS: usize = 400;
/// Session records kept (oldest dropped first).
pub const MAX_SESSIONS: usize = 500;

/// Download/upload byte pair.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BytePair {
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub upload_bytes: u64,
}

impl BytePair {
    pub fn total(&self) -> u64 {
        self.download_bytes.saturating_add(self.upload_bytes)
    }
    pub fn add(&mut self, other: BytePair) {
        self.download_bytes = self.download_bytes.saturating_add(other.download_bytes);
        self.upload_bytes = self.upload_bytes.saturating_add(other.upload_bytes);
    }
    pub fn is_zero(&self) -> bool {
        self.download_bytes == 0 && self.upload_bytes == 0
    }
}

/// Turns session-cumulative core/helper counters into per-poll
/// deltas plus running session totals (pure, no I/O).
///
/// Contract: the counters fed in are cumulative *since the
/// tunnel came up* — the helper baseline-subtracts its interface
/// counters (and re-baselines internally if the adapter is
/// recreated, so its reported counters never decrease) and the
/// cores' stats start at zero on core start — so the first
/// sample's delta is the full value, not zero (treating it as a
/// baseline would silently drop everything transferred before
/// the first poll). Within one session a source therefore never
/// legitimately decreases: a lower sample is a stale /
/// out-of-order poll (overlapping status polls resolving late)
/// or a partial stats read, NOT a reset. It contributes a zero
/// delta and the high-water mark is kept, so the next in-order
/// sample counts only the bytes past the mark. (The previous
/// "decrease = reset, count the full value" rule double-counted
/// the whole session whenever an older poll landed after a
/// newer one.) A genuinely new core/adapter session always
/// starts a fresh tracker via connect/switch/resume. Directions
/// are judged independently. Session totals saturate instead of
/// wrapping. One tracker per tunnel session: create
/// (or [`reset`](CounterTracker::reset)) it on connect and on
/// every server/family switch, feed it each poll, fold each
/// returned delta into [`UsageData::record_daily`], and use
/// [`session_totals`](CounterTracker::session_totals) for the
/// session record pushed at disconnect/switch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CounterTracker {
    last: Option<BytePair>,
    session_totals: BytePair,
}

impl CounterTracker {
    pub fn new() -> Self {
        CounterTracker::default()
    }

    /// Feed the latest session-cumulative counters; returns the
    /// delta since the previous sample (full value on the first
    /// sample, zero for a direction whose counter decreased —
    /// a stale/out-of-order sample, see the type docs) and adds
    /// it to the session totals.
    pub fn feed(&mut self, download_bytes: u64, upload_bytes: u64) -> BytePair {
        let delta = match self.last {
            None => BytePair {
                download_bytes,
                upload_bytes,
            },
            Some(prev) => BytePair {
                download_bytes: counter_delta(prev.download_bytes, download_bytes),
                upload_bytes: counter_delta(prev.upload_bytes, upload_bytes),
            },
        };
        // High-water mark per direction: a stale sample must not
        // lower the baseline, or the next in-order sample would
        // recount the bytes between the two.
        self.last = Some(match self.last {
            None => BytePair {
                download_bytes,
                upload_bytes,
            },
            Some(prev) => BytePair {
                download_bytes: prev.download_bytes.max(download_bytes),
                upload_bytes: prev.upload_bytes.max(upload_bytes),
            },
        });
        self.session_totals.add(delta);
        delta
    }

    /// Bytes attributed to this session so far (sum of deltas).
    pub fn session_totals(&self) -> BytePair {
        self.session_totals
    }

    /// Last counters fed in; `None` before the first sample.
    pub fn last(&self) -> Option<BytePair> {
        self.last
    }

    /// Forget counters and totals (new session / switch): the
    /// next sample is again a first sample, counted in full.
    pub fn reset(&mut self) {
        *self = CounterTracker::default();
    }
}

fn counter_delta(previous: u64, current: u64) -> u64 {
    // A decrease is a stale/out-of-order or partial sample
    // within this session (sources are monotonic per session;
    // see the type docs), never new traffic.
    current.saturating_sub(previous)
}

/// Parse `xray api statsquery` JSON into (download, upload) of
/// the `proxy` outbound ONLY. Summing inbounds (the old code)
/// counted direct/block/DNS-module traffic as VPN usage and
/// could double-count: app DNS appears on `socks-in` and again
/// as the DNS module's internal queries. Outbound `proxy`
/// uplink = bytes sent to the node (user upload), downlink =
/// bytes received from it (user download) — Android parity.
/// A valid response with no proxy counters yet (no proxied
/// traffic so far; Xray omits zero counters) is `(0, 0)`, not
/// an error. Malformed entries are skipped, not fatal to the
/// whole sample.
pub fn parse_xray_stats(text: &str) -> Option<(u64, u64)> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let Some(stats) = value.get("stat") else {
        // protojson omits an empty repeated field entirely.
        return if value.is_object() {
            Some((0, 0))
        } else {
            None
        };
    };
    let stats = stats.as_array()?;
    let (mut down, mut up) = (0u64, 0u64);
    for entry in stats {
        let Some(name) = entry.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        let bytes = entry
            .get("value")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
            .unwrap_or(0);
        match name {
            "outbound>>>proxy>>>traffic>>>downlink" => {
                down = down.saturating_add(bytes);
            }
            "outbound>>>proxy>>>traffic>>>uplink" => {
                up = up.saturating_add(bytes);
            }
            _ => {}
        }
    }
    Some((down, up))
}

/// Parse a sing-box clash_api `/connections` HTTP response into
/// (downloadTotal, uploadTotal): cumulative payload bytes since
/// core start, download = received from destinations, upload =
/// sent to them. Missing/negative fields are `None` (a broken
/// read), never zero.
pub fn parse_clash_connections(body: &str) -> Option<(u64, u64)> {
    let json_start = body.find('{')?;
    let value: serde_json::Value = serde_json::from_str(&body[json_start..]).ok()?;
    Some((
        value.get("downloadTotal")?.as_u64()?,
        value.get("uploadTotal")?.as_u64()?,
    ))
}

/// Connect-timer clock (pure, epoch-millis based).
///
/// [`restart`](SessionClock::restart) on every (re)connect —
/// including a server/family switch while already connected —
/// so the displayed duration always measures the current
/// session, never the previous one. [`clear`](SessionClock::clear)
/// on disconnect. Elapsed is 0 while cleared and never negative
/// (a `now_ms` before the start, e.g. a clock adjustment, reads
/// as 0 rather than wrapping).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SessionClock {
    started_at_ms: Option<i64>,
}

impl SessionClock {
    pub fn new() -> Self {
        SessionClock::default()
    }

    /// (Re)start the timer at `now_ms`, discarding any previous
    /// start (connect, reconnect, server/family switch).
    pub fn restart(&mut self, now_ms: i64) {
        self.started_at_ms = Some(now_ms);
    }

    /// Stop the timer (disconnect); elapsed reads 0 afterwards.
    pub fn clear(&mut self) {
        self.started_at_ms = None;
    }

    pub fn is_running(&self) -> bool {
        self.started_at_ms.is_some()
    }

    pub fn started_at_ms(&self) -> Option<i64> {
        self.started_at_ms
    }

    /// Whole seconds since the (re)start; 0 when cleared or
    /// when `now_ms` precedes the start.
    pub fn elapsed_secs(&self, now_ms: i64) -> u64 {
        match self.started_at_ms {
            Some(start) if now_ms > start => ((now_ms - start) / 1_000) as u64,
            _ => 0,
        }
    }

    /// Milliseconds since the (re)start; 0 when cleared or when
    /// `now_ms` precedes the start.
    pub fn elapsed_ms(&self, now_ms: i64) -> i64 {
        match self.started_at_ms {
            Some(start) if now_ms > start => now_ms - start,
            _ => 0,
        }
    }
}

/// One finished (or in-progress, `ended_at_ms: None`) tunnel session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageSession {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    pub family: Family,
    pub started_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<i64>,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub upload_bytes: u64,
}

impl UsageSession {
    pub fn total_bytes(&self) -> u64 {
        self.download_bytes.saturating_add(self.upload_bytes)
    }
    /// Session length in ms; `None` while still running or when
    /// the timestamps are inconsistent.
    pub fn duration_ms(&self) -> Option<i64> {
        self.ended_at_ms
            .map(|end| end - self.started_at_ms)
            .filter(|d| *d >= 0)
    }
}

/// One day's totals for one family.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyUsage {
    /// Local calendar date key, `yyyy-MM-dd`.
    pub date: String,
    pub family: Family,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub upload_bytes: u64,
}

impl DailyUsage {
    pub fn total_bytes(&self) -> u64 {
        self.download_bytes.saturating_add(self.upload_bytes)
    }
}

/// Persisted usage history, stored inside `AppData`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageData {
    #[serde(default)]
    pub sessions: Vec<UsageSession>,
    #[serde(default)]
    pub daily: Vec<DailyUsage>,
}

impl UsageData {
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty() && self.daily.is_empty()
    }

    /// Fold a byte delta into one day/family bucket (created if
    /// absent), then prune to the newest [`MAX_DAILY_DAYS`] days.
    /// Returns `false` (recording nothing) for a malformed date key.
    pub fn record_daily(
        &mut self,
        date: &str,
        family: Family,
        download_bytes: u64,
        upload_bytes: u64,
    ) -> bool {
        if parse_date_key(date).is_none() {
            return false;
        }
        match self
            .daily
            .iter_mut()
            .find(|d| d.date == date && d.family == family)
        {
            Some(entry) => {
                entry.download_bytes = entry.download_bytes.saturating_add(download_bytes);
                entry.upload_bytes = entry.upload_bytes.saturating_add(upload_bytes);
            }
            None => self.daily.push(DailyUsage {
                date: date.to_string(),
                family,
                download_bytes,
                upload_bytes,
            }),
        }
        self.prune_daily();
        true
    }

    /// Record a finished session and fold its bytes into the
    /// daily bucket for `date` (the session's local start date;
    /// a session crossing midnight is attributed to its start
    /// day, matching Android's delta attribution closely enough
    /// for the chart). Returns `false` for a malformed date key,
    /// in which case the session is still kept.
    pub fn record_session(&mut self, session: UsageSession, date: &str) -> bool {
        let folded = self.record_daily(
            date,
            session.family,
            session.download_bytes,
            session.upload_bytes,
        );
        self.push_session(session);
        folded
    }

    /// Append a session record WITHOUT folding its bytes into
    /// the daily buckets. Use when the caller already recorded
    /// the bytes incrementally via [`record_daily`](Self::record_daily)
    /// as they were polled (the live-counter path: each
    /// [`CounterTracker`] delta is folded as it arrives, so a
    /// crash or kill mid-session loses at most one poll
    /// interval); folding again here would double-count.
    /// Oldest sessions are dropped past [`MAX_SESSIONS`].
    pub fn push_session(&mut self, session: UsageSession) {
        self.sessions.push(session);
        if self.sessions.len() > MAX_SESSIONS {
            let excess = self.sessions.len() - MAX_SESSIONS;
            self.sessions.drain(..excess);
        }
    }

    /// Keep only the newest [`MAX_DAILY_DAYS`] distinct dates.
    pub fn prune_daily(&mut self) {
        let mut dates: Vec<&str> = self.daily.iter().map(|d| d.date.as_str()).collect();
        dates.sort_unstable();
        dates.dedup();
        if dates.len() <= MAX_DAILY_DAYS {
            return;
        }
        let cutoff = dates[dates.len() - MAX_DAILY_DAYS].to_string();
        self.daily.retain(|d| d.date >= cutoff);
    }

    /// Grand total over all daily buckets.
    pub fn total(&self) -> BytePair {
        let mut out = BytePair::default();
        for d in &self.daily {
            out.add(BytePair {
                download_bytes: d.download_bytes,
                upload_bytes: d.upload_bytes,
            });
        }
        out
    }

    /// Android-shaped history: date -> family key -> total bytes.
    pub fn history_map(&self) -> BTreeMap<String, BTreeMap<String, u64>> {
        let mut out: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        for d in &self.daily {
            *out.entry(d.date.clone())
                .or_default()
                .entry(d.family.as_str().to_string())
                .or_default() += d.total_bytes();
        }
        out
    }
}

/// One chart bucket: per-family stacked totals plus the sum.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageBucket {
    /// Bucket key: `yyyy-MM-dd` (daily), the bucket's last day
    /// (weekly), or `yyyy-MM` (monthly). The UI formats labels.
    pub key: String,
    pub v2ray: BytePair,
    pub wire_guard: BytePair,
    pub masque: BytePair,
}

impl UsageBucket {
    fn new(key: String) -> Self {
        UsageBucket {
            key,
            v2ray: BytePair::default(),
            wire_guard: BytePair::default(),
            masque: BytePair::default(),
        }
    }
    fn add(&mut self, family: Family, pair: BytePair) {
        match family {
            Family::V2ray => self.v2ray.add(pair),
            Family::WireGuard => self.wire_guard.add(pair),
            Family::Masque => self.masque.add(pair),
        }
    }
    pub fn total(&self) -> BytePair {
        let mut out = self.v2ray;
        out.add(self.wire_guard);
        out.add(self.masque);
        out
    }
    pub fn total_bytes(&self) -> u64 {
        self.total().total()
    }
}

/// Daily buckets for the `days` days ending at `end_date`
/// (inclusive), oldest first. Empty buckets are included so the
/// chart axis is stable. `None` for a malformed `end_date`.
pub fn aggregate_daily(data: &UsageData, end_date: &str, days: usize) -> Option<Vec<UsageBucket>> {
    let end = parse_date_key(end_date)?;
    let mut buckets = Vec::with_capacity(days);
    for back in (0..days).rev() {
        let date = format_date_key(add_days(end, -(back as i64)));
        let mut bucket = UsageBucket::new(date.clone());
        for d in data.daily.iter().filter(|d| d.date == date) {
            bucket.add(
                d.family,
                BytePair {
                    download_bytes: d.download_bytes,
                    upload_bytes: d.upload_bytes,
                },
            );
        }
        buckets.push(bucket);
    }
    Some(buckets)
}

/// Weekly buckets: `weeks` consecutive 7-day buckets ending at
/// `end_date` (the newest bucket is `end_date-6 ..= end_date`),
/// oldest first, keyed by each bucket's last day. This matches
/// Android's weekly mode (4 buckets of the last 7/14/21/28 days).
pub fn aggregate_weekly(
    data: &UsageData,
    end_date: &str,
    weeks: usize,
) -> Option<Vec<UsageBucket>> {
    let end = parse_date_key(end_date)?;
    let mut buckets = Vec::with_capacity(weeks);
    for back in (0..weeks).rev() {
        let bucket_end = add_days(end, -(back as i64) * 7);
        let bucket_start = add_days(bucket_end, -6);
        let mut bucket = UsageBucket::new(format_date_key(bucket_end));
        for d in &data.daily {
            if let Some(date) = parse_date_key(&d.date) {
                if date >= bucket_start && date <= bucket_end {
                    bucket.add(
                        d.family,
                        BytePair {
                            download_bytes: d.download_bytes,
                            upload_bytes: d.upload_bytes,
                        },
                    );
                }
            }
        }
        buckets.push(bucket);
    }
    Some(buckets)
}

/// Monthly buckets for the `months` calendar months ending with
/// `end_date`'s month, oldest first, keyed `yyyy-MM`.
pub fn aggregate_monthly(
    data: &UsageData,
    end_date: &str,
    months: usize,
) -> Option<Vec<UsageBucket>> {
    let (year, month, _) = parse_date_key(end_date)?;
    let mut buckets = Vec::with_capacity(months);
    for back in (0..months).rev() {
        let (y, m) = add_months(year, month, -(back as i64));
        let key = format!("{y:04}-{m:02}");
        let mut bucket = UsageBucket::new(key.clone());
        for d in data.daily.iter().filter(|d| d.date.starts_with(&key)) {
            // Guard against malformed stored keys sharing a prefix.
            if parse_date_key(&d.date).is_some() {
                bucket.add(
                    d.family,
                    BytePair {
                        download_bytes: d.download_bytes,
                        upload_bytes: d.upload_bytes,
                    },
                );
            }
        }
        buckets.push(bucket);
    }
    Some(buckets)
}

// ---------------------------------------------------------------------
// Civil-date helpers (Howard Hinnant's algorithms; no chrono dep).
// A date is (year, month 1-12, day 1-31) and converts to/from a
// day count relative to 1970-01-01 for arithmetic.
// ---------------------------------------------------------------------

/// (year, month 1-12, day 1-31).
pub type CivilDate = (i64, u32, u32);

pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = ((month + 9) % 12) as i64; // Mar=0 .. Feb=11
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub(crate) fn civil_from_days(days: i64) -> CivilDate {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; // Mar=0 .. Feb=11
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Parse and validate a `yyyy-MM-dd` date key.
pub fn parse_date_key(key: &str) -> Option<CivilDate> {
    let mut parts = key.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) {
        return None;
    }
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }
    // Reject non-canonical widths ("2026-1-5") so stored keys
    // always sort lexicographically.
    if key.len() != 10 {
        return None;
    }
    Some((year, month, day))
}

pub(crate) fn format_date_key(date: CivilDate) -> String {
    format!("{:04}-{:02}-{:02}", date.0, date.1, date.2)
}

fn add_days(date: CivilDate, delta: i64) -> CivilDate {
    civil_from_days(days_from_civil(date.0, date.1, date.2) + delta)
}

fn add_months(year: i64, month: u32, delta: i64) -> (i64, u32) {
    let total = year * 12 + (month as i64 - 1) + delta;
    (total.div_euclid(12), (total.rem_euclid(12) + 1) as u32)
}

/// `date_key` shifted by `delta` days; `None` if malformed.
pub fn add_days_to_date_key(date_key: &str, delta: i64) -> Option<String> {
    Some(format_date_key(add_days(parse_date_key(date_key)?, delta)))
}

/// Local date key for an epoch-millis instant at a fixed UTC
/// offset (minutes east of UTC, e.g. Tehran = 210).
pub fn date_key_from_epoch_ms(epoch_ms: i64, utc_offset_minutes: i64) -> String {
    let shifted = epoch_ms + utc_offset_minutes * 60_000;
    format_date_key(civil_from_days(shifted.div_euclid(86_400_000)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> UsageData {
        let mut data = UsageData::default();
        // 2026-12-10 is "today" for the aggregation tests.
        assert!(data.record_daily("2026-12-10", Family::V2ray, 1_000, 100));
        assert!(data.record_daily("2026-12-10", Family::V2ray, 500, 50));
        assert!(data.record_daily("2026-12-10", Family::Masque, 200, 20));
        assert!(data.record_daily("2026-12-09", Family::WireGuard, 300, 30));
        assert!(data.record_daily("2026-12-01", Family::V2ray, 700, 70));
        assert!(data.record_daily("2026-11-15", Family::V2ray, 900, 90));
        assert!(data.record_daily("2026-07-04", Family::Masque, 400, 40));
        data
    }

    #[test]
    fn record_daily_merges_and_rejects_bad_dates() {
        let mut data = sample();
        assert_eq!(data.daily.len(), 6);
        assert_eq!(data.total().download_bytes, 4_000);
        assert_eq!(data.total().total(), 4_400);
        assert!(!data.record_daily("2026-13-01", Family::V2ray, 1, 1));
        assert!(!data.record_daily("2026-1-5", Family::V2ray, 1, 1));
        assert!(!data.record_daily("junk", Family::V2ray, 1, 1));
        let map = data.history_map();
        assert_eq!(map["2026-12-10"]["v2ray"], 1_650);
        assert_eq!(map["2026-12-10"]["masque"], 220);
    }

    #[test]
    fn daily_aggregation_last_seven_days() {
        let buckets = aggregate_daily(&sample(), "2026-12-10", 7).unwrap();
        assert_eq!(buckets.len(), 7);
        assert_eq!(buckets[0].key, "2026-12-04");
        assert_eq!(buckets[6].key, "2026-12-10");
        assert_eq!(buckets[6].v2ray.total(), 1_650);
        assert_eq!(buckets[6].masque.total(), 220);
        assert_eq!(buckets[6].total_bytes(), 1_870);
        assert_eq!(buckets[5].wire_guard.total(), 330);
        assert_eq!(buckets[0].total_bytes(), 0); // empty day kept
        assert!(aggregate_daily(&sample(), "nope", 7).is_none());
    }

    #[test]
    fn weekly_and_monthly_aggregation() {
        let data = sample();
        let weekly = aggregate_weekly(&data, "2026-12-10", 4).unwrap();
        assert_eq!(weekly.len(), 4);
        assert_eq!(weekly[3].key, "2026-12-10");
        // Newest week: 12-04..=12-10 -> 12-09 WG + 12-10 totals.
        assert_eq!(weekly[3].total_bytes(), 330 + 1_870);
        // Second week: 11-27..=12-03 -> 12-01 V2Ray.
        assert_eq!(weekly[2].total_bytes(), 770);
        // Oldest week: 11-13..=11-19 -> 11-15 V2Ray.
        assert_eq!(weekly[0].key, "2026-11-19");
        assert_eq!(weekly[0].total_bytes(), 990);
        assert_eq!(weekly[1].total_bytes(), 0);

        let monthly = aggregate_monthly(&data, "2026-12-10", 6).unwrap();
        assert_eq!(monthly.len(), 6);
        assert_eq!(monthly[0].key, "2026-07");
        assert_eq!(monthly[0].masque.total(), 440);
        assert_eq!(monthly[5].key, "2026-12");
        assert_eq!(monthly[5].total_bytes(), 1_870 + 330 + 770);
        assert_eq!(monthly[4].key, "2026-11");
        assert_eq!(monthly[4].total_bytes(), 990);
    }

    #[test]
    fn session_recording_folds_into_daily() {
        let mut data = UsageData::default();
        let session = UsageSession {
            profile_id: Some("p1".into()),
            family: Family::WireGuard,
            started_at_ms: 1_000,
            ended_at_ms: Some(61_000),
            download_bytes: 2_000,
            upload_bytes: 200,
        };
        assert_eq!(session.duration_ms(), Some(60_000));
        assert!(data.record_session(session, "2026-12-10"));
        assert_eq!(data.sessions.len(), 1);
        assert_eq!(data.total().total(), 2_200);
        // Serde round-trip (AppData persistence shape).
        let text = serde_json::to_string(&data).unwrap();
        let back: UsageData = serde_json::from_str(&text).unwrap();
        assert_eq!(back, data);
    }

    #[test]
    fn date_math_round_trips() {
        assert_eq!(
            add_days_to_date_key("2026-12-31", 1).as_deref(),
            Some("2027-01-01")
        );
        assert_eq!(
            add_days_to_date_key("2024-02-28", 1).as_deref(),
            Some("2024-02-29")
        );
        assert_eq!(
            add_days_to_date_key("2026-03-01", -1).as_deref(),
            Some("2026-02-28")
        );
        assert!(parse_date_key("2026-02-29").is_none());
        // 2026-12-10T00:00:00Z = 1796860800000 ms.
        assert_eq!(date_key_from_epoch_ms(1_796_860_800_000, 0), "2026-12-10");
        assert_eq!(
            date_key_from_epoch_ms(1_796_860_800_000 - 1, 210),
            "2026-12-10"
        );
        assert_eq!(
            date_key_from_epoch_ms(1_796_860_800_000 - 1, 0),
            "2026-12-09"
        );
    }

    #[test]
    fn prune_keeps_newest_400_days() {
        let mut data = UsageData::default();
        for i in 0..405 {
            let date = add_days_to_date_key("2025-01-01", i).unwrap();
            data.daily.push(DailyUsage {
                date,
                family: Family::V2ray,
                download_bytes: 1,
                upload_bytes: 0,
            });
        }
        data.prune_daily();
        assert_eq!(data.daily.len(), MAX_DAILY_DAYS);
        assert_eq!(
            data.daily[0].date,
            add_days_to_date_key("2025-01-01", 5).unwrap()
        );
    }

    #[test]
    fn counter_tracker_first_feed_counts_in_full_then_deltas() {
        let mut tracker = CounterTracker::new();
        assert_eq!(tracker.last(), None);
        assert!(tracker.session_totals().is_zero());
        // Counters are session-cumulative, so the first sample
        // is all new traffic, not a baseline.
        assert_eq!(
            tracker.feed(1_000, 100),
            BytePair {
                download_bytes: 1_000,
                upload_bytes: 100
            }
        );
        assert_eq!(
            tracker.feed(1_500, 130),
            BytePair {
                download_bytes: 500,
                upload_bytes: 30
            }
        );
        // Unchanged counters: zero delta, totals unchanged.
        assert!(tracker.feed(1_500, 130).is_zero());
        assert_eq!(
            tracker.session_totals(),
            BytePair {
                download_bytes: 1_500,
                upload_bytes: 130
            }
        );
        assert_eq!(
            tracker.last(),
            Some(BytePair {
                download_bytes: 1_500,
                upload_bytes: 130
            })
        );
    }

    #[test]
    fn counter_tracker_stale_sample_never_double_counts() {
        let mut tracker = CounterTracker::new();
        tracker.feed(5_000, 500);
        // An older poll landing after a newer one (download
        // behind the high-water mark, upload ahead): the stale
        // direction contributes nothing, the fresh direction
        // counts its real delta. The old "decrease = reset"
        // rule added the full 200 again here.
        assert_eq!(
            tracker.feed(200, 600),
            BytePair {
                download_bytes: 0,
                upload_bytes: 100
            }
        );
        // Still below the download high-water mark: nothing
        // recounts until the counter passes 5_000 again.
        assert_eq!(
            tracker.feed(350, 650),
            BytePair {
                download_bytes: 0,
                upload_bytes: 50
            }
        );
        assert_eq!(
            tracker.feed(5_100, 650),
            BytePair {
                download_bytes: 100,
                upload_bytes: 0
            }
        );
        // A zeroed/partial read is stale too, not a new session.
        assert!(tracker.feed(0, 0).is_zero());
        assert!(tracker.feed(10, 1).is_zero());
        assert_eq!(
            tracker.session_totals(),
            BytePair {
                download_bytes: 5_100,
                upload_bytes: 650
            }
        );
        assert_eq!(
            tracker.last(),
            Some(BytePair {
                download_bytes: 5_100,
                upload_bytes: 650
            })
        );
        // Explicit reset (switch): next sample counts in full.
        tracker.reset();
        assert_eq!(tracker.last(), None);
        assert!(tracker.session_totals().is_zero());
        assert_eq!(
            tracker.feed(42, 4),
            BytePair {
                download_bytes: 42,
                upload_bytes: 4
            }
        );
    }

    #[test]
    fn counter_tracker_saturates_near_u64_max() {
        let mut tracker = CounterTracker::new();
        let first = tracker.feed(u64::MAX - 10, u64::MAX);
        assert_eq!(first.download_bytes, u64::MAX - 10);
        assert_eq!(first.upload_bytes, u64::MAX);
        // Small further increments saturate the totals instead
        // of wrapping to a tiny number.
        let delta = tracker.feed(u64::MAX, u64::MAX);
        assert_eq!(delta.download_bytes, 10);
        assert_eq!(delta.upload_bytes, 0);
        assert_eq!(tracker.session_totals().download_bytes, u64::MAX);
        assert_eq!(tracker.session_totals().total(), u64::MAX);
        // A stale sample after the ceiling adds nothing.
        assert!(tracker.feed(5, 7).is_zero());
        assert_eq!(tracker.session_totals().download_bytes, u64::MAX);
        assert_eq!(tracker.session_totals().upload_bytes, u64::MAX);
    }

    #[test]
    fn switch_mid_day_two_families_same_day_no_double_count() {
        // Live path: each poll's delta folds into daily at once;
        // at switch/disconnect only the session record is pushed.
        let date = "2026-12-11";
        let mut data = UsageData::default();

        let mut v2ray = CounterTracker::new();
        for (down, up) in [(1_000, 100), (2_500, 250)] {
            let delta = v2ray.feed(down, up);
            assert!(data.record_daily(
                date,
                Family::V2ray,
                delta.download_bytes,
                delta.upload_bytes
            ));
        }
        let totals = v2ray.session_totals();
        data.push_session(UsageSession {
            profile_id: Some("v1".into()),
            family: Family::V2ray,
            started_at_ms: 1_000,
            ended_at_ms: Some(61_000),
            download_bytes: totals.download_bytes,
            upload_bytes: totals.upload_bytes,
        });
        // push_session must not fold again.
        assert_eq!(data.total().total(), 2_750);

        // Switch to WireGuard the same day: fresh tracker, its
        // counters restart from the new tunnel.
        let mut wg = CounterTracker::new();
        for (down, up) in [(400, 40), (900, 90)] {
            let delta = wg.feed(down, up);
            assert!(data.record_daily(
                date,
                Family::WireGuard,
                delta.download_bytes,
                delta.upload_bytes
            ));
        }
        let totals = wg.session_totals();
        data.push_session(UsageSession {
            profile_id: Some("w1".into()),
            family: Family::WireGuard,
            started_at_ms: 61_000,
            ended_at_ms: Some(121_000),
            download_bytes: totals.download_bytes,
            upload_bytes: totals.upload_bytes,
        });

        assert_eq!(data.sessions.len(), 2);
        assert_eq!(data.daily.len(), 2); // one bucket per family
        let buckets = aggregate_daily(&data, date, 1).unwrap();
        assert_eq!(buckets[0].key, date);
        assert_eq!(buckets[0].v2ray.total(), 2_750);
        assert_eq!(buckets[0].wire_guard.total(), 990);
        assert_eq!(buckets[0].masque.total(), 0);
        assert_eq!(buckets[0].total_bytes(), 3_740);
        assert_eq!(data.total().total(), 3_740);
    }

    #[test]
    fn persistence_roundtrip_and_restart_continues_same_day() {
        let date = "2026-12-11";
        let mut data = UsageData::default();
        let mut tracker = CounterTracker::new();
        let delta = tracker.feed(3_000, 300);
        assert!(data.record_daily(
            date,
            Family::Masque,
            delta.download_bytes,
            delta.upload_bytes
        ));
        data.push_session(UsageSession {
            profile_id: Some("m1".into()),
            family: Family::Masque,
            started_at_ms: 5_000,
            ended_at_ms: Some(65_000),
            download_bytes: 3_000,
            upload_bytes: 300,
        });

        // App restart: serialize, reload, keep recording.
        let text = serde_json::to_string(&data).unwrap();
        let mut restored: UsageData = serde_json::from_str(&text).unwrap();
        assert_eq!(restored, data);

        let mut tracker = CounterTracker::new();
        let delta = tracker.feed(700, 70);
        assert!(restored.record_daily(
            date,
            Family::Masque,
            delta.download_bytes,
            delta.upload_bytes
        ));
        restored.push_session(UsageSession {
            profile_id: Some("m1".into()),
            family: Family::Masque,
            started_at_ms: 3_600_000,
            ended_at_ms: Some(3_660_000),
            download_bytes: 700,
            upload_bytes: 70,
        });
        // Same day/family merged into the restored bucket, not
        // duplicated; both sessions survive.
        assert_eq!(restored.daily.len(), 1);
        assert_eq!(restored.sessions.len(), 2);
        assert_eq!(restored.total().total(), 4_070);
        let buckets = aggregate_daily(&restored, date, 1).unwrap();
        assert_eq!(buckets[0].masque.total(), 4_070);

        // Legacy/empty payloads still load.
        let empty: UsageData = serde_json::from_str("{}").unwrap();
        assert!(empty.is_empty());
        // Tracker/clock serde shapes round-trip too.
        let tracker: CounterTracker =
            serde_json::from_str(&serde_json::to_string(&tracker).unwrap()).unwrap();
        assert_eq!(tracker.session_totals().total(), 770);
    }

    #[test]
    fn session_clock_restart_on_switch_and_clear() {
        let mut clock = SessionClock::new();
        assert!(!clock.is_running());
        assert_eq!(clock.elapsed_secs(10_000), 0);

        clock.restart(10_000);
        assert!(clock.is_running());
        assert_eq!(clock.started_at_ms(), Some(10_000));
        assert_eq!(clock.elapsed_secs(10_000), 0);
        assert_eq!(clock.elapsed_secs(11_500), 1);
        assert_eq!(clock.elapsed_secs(70_000), 60);
        assert_eq!(clock.elapsed_ms(70_250), 60_250);

        // Server/family switch while connected: the timer
        // restarts from the switch, it does not keep counting
        // the previous session.
        clock.restart(70_000);
        assert_eq!(clock.elapsed_secs(70_999), 0);
        assert_eq!(clock.elapsed_secs(71_000), 1);
        assert_eq!(clock.elapsed_secs(130_000), 60);

        // Backwards wall clock never yields a negative/huge age.
        assert_eq!(clock.elapsed_secs(60_000), 0);
        assert_eq!(clock.elapsed_ms(60_000), 0);

        clock.clear();
        assert!(!clock.is_running());
        assert_eq!(clock.started_at_ms(), None);
        assert_eq!(clock.elapsed_secs(999_999), 0);
    }

    #[test]
    fn xray_stats_count_proxy_outbound_only() {
        // Inbound sums (the old code) counted direct/block/DNS
        // traffic and double-counted app DNS (socks-in + the
        // DNS module's internal queries). Only the proxy
        // outbound is VPN usage; uplink = upload, downlink =
        // download.
        let body = r#"{"stat":[
        {"name":"inbound>>>socks-in>>>traffic>>>uplink","value":"9000"},
        {"name":"inbound>>>socks-in>>>traffic>>>downlink","value":"99000"},
        {"name":"inbound>>>http-in>>>traffic>>>uplink","value":"100"},
        {"name":"inbound>>>dns-module>>>traffic>>>uplink","value":"500"},
        {"name":"inbound>>>api>>>traffic>>>downlink","value":"700"},
        {"name":"outbound>>>direct>>>traffic>>>uplink","value":"8000"},
        {"name":"outbound>>>direct>>>traffic>>>downlink","value":"88000"},
        {"name":"outbound>>>block>>>traffic>>>uplink","value":"60"},
        {"name":"outbound>>>dns-out>>>traffic>>>downlink","value":"400"},
        {"name":"outbound>>>proxy>>>traffic>>>uplink","value":"1234"},
        {"name":"outbound>>>proxy>>>traffic>>>downlink","value":"56789"},
        {"name":"user>>>someone>>>traffic>>>downlink","value":"56789"}
    ]}"#;
        assert_eq!(parse_xray_stats(body), Some((56_789, 1_234)));
    }

    #[test]
    fn xray_stats_empty_and_malformed() {
        // No proxied traffic yet: Xray omits zero counters /
        // the whole stat field. That is (0, 0), not an error.
        assert_eq!(parse_xray_stats("{}"), Some((0, 0)));
        assert_eq!(parse_xray_stats(r#"{"stat":[]}"#), Some((0, 0)));
        // Numeric values and one malformed entry among good
        // ones: the good counters still count.
        let body = r#"{"stat":[
        {"value":"5"},
        {"name":"outbound>>>proxy>>>traffic>>>downlink","value":42},
        {"name":"outbound>>>proxy>>>traffic>>>uplink","value":"7"}
    ]}"#;
        assert_eq!(parse_xray_stats(body), Some((42, 7)));
        // Garbage is a failed read, never fake zero.
        assert_eq!(parse_xray_stats(""), None);
        assert_eq!(parse_xray_stats("not json"), None);
        assert_eq!(parse_xray_stats(r#"{"stat":42}"#), None);
    }

    #[test]
    fn clash_connections_totals_direction_and_validation() {
        let body = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n\
        {\"downloadTotal\": 56789, \"uploadTotal\": 1234, \"connections\": []}";
        assert_eq!(parse_clash_connections(body), Some((56_789, 1_234)));
        // Missing or negative totals are a broken read, not 0.
        assert_eq!(parse_clash_connections(r#"{"downloadTotal": 5}"#), None);
        assert_eq!(
            parse_clash_connections(r#"{"downloadTotal": -5, "uploadTotal": 1}"#),
            None
        );
        assert_eq!(parse_clash_connections("no json here"), None);
    }
}
