use std::time::Instant;

/// Current Unix timestamp in whole seconds (`jiff::Timestamp::now().as_second()`).
pub fn current_unix_seconds() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// Convert a `jiff::Timestamp` to floor Unix epoch seconds.
pub fn timestamp_unix_seconds(ts: jiff::Timestamp) -> i64 {
    if ts.subsec_nanosecond() < 0 {
        ts.as_second() - 1
    } else {
        ts.as_second()
    }
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DD[Tt]HH:MM:SS[.frac](Z|z|[+-]HH:MM)`) using `jiff`.
pub fn parse_rfc3339_timestamp(raw: &str) -> Option<jiff::Timestamp> {
    let b = raw.as_bytes();
    if b.len() < 20
        || !matches!(b[10], b'T' | b't')
        || b.iter()
            .any(|c| c.is_ascii_whitespace() || matches!(c, b'[' | b','))
    {
        return None;
    }
    let has_rfc3339_offset =
        matches!(b[b.len() - 1], b'Z' | b'z') || (b.len() >= 25 && b[b.len() - 3] == b':');
    if !has_rfc3339_offset {
        return None;
    }
    raw.parse::<jiff::Timestamp>().ok()
}

/// Parse an RFC 3339 timestamp directly into floor Unix epoch seconds.
pub fn parse_rfc3339_unix_seconds(raw: &str) -> Option<i64> {
    parse_rfc3339_timestamp(raw).map(timestamp_unix_seconds)
}

/// Format Unix seconds as UTC RFC 3339 with microsecond precision (`YYYY-MM-DDTHH:MM:SS.000000Z`).
pub fn format_unix_rfc3339_micros_utc(unix_secs: i64) -> Option<String> {
    jiff::Timestamp::from_second(unix_secs)
        .ok()
        .map(|ts| format!("{ts:.6}"))
}

/// Format a `jiff::Timestamp` in the system local timezone as `YYYY-MM-DD HH:MM`.
pub fn format_timestamp_local_minute(ts: jiff::Timestamp) -> String {
    ts.to_zoned(jiff::tz::TimeZone::system())
        .strftime("%Y-%m-%d %H:%M")
        .to_string()
}

/// Strictly parse a calendar date in `YYYY-MM-DD` format.
pub fn parse_strict_ymd_date(raw: &str) -> Option<jiff::civil::Date> {
    let b = raw.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    raw.parse::<jiff::civil::Date>().ok()
}

/// Injectable Unix-seconds clock abstraction for freshness checks.
pub trait Clock: Send + Sync {
    fn now_unix(&self) -> i64;
}

/// Real system wall clock (`jiff::Timestamp::now().as_second()`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        current_unix_seconds()
    }
}

/// Monotonic clock anchored at `base_unix`, advancing with `Instant::elapsed()`.
#[derive(Debug, Clone)]
pub struct AnchoredClock {
    base_unix: i64,
    anchor: Instant,
}

impl AnchoredClock {
    pub fn new(base_unix: i64) -> Self {
        Self {
            base_unix,
            anchor: Instant::now(),
        }
    }
}

impl Clock for AnchoredClock {
    fn now_unix(&self) -> i64 {
        self.base_unix
            .saturating_add(self.anchor.elapsed().as_secs() as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_and_ymd_date_parsing_cover_standard_and_invalid_inputs() {
        assert_eq!(
            parse_rfc3339_unix_seconds("2026-11-23T11:34:28Z"),
            Some(1_795_433_668)
        );
        assert_eq!(
            parse_rfc3339_unix_seconds("2026-11-23T19:34:28+08:00"),
            Some(1_795_433_668)
        );
        assert_eq!(
            parse_rfc3339_unix_seconds("2026-11-23t11:34:28.250000z"),
            Some(1_795_433_668)
        );
        assert_eq!(
            parse_rfc3339_unix_seconds("1969-12-31T23:59:59.500Z"),
            Some(-1)
        );
        for bad in [
            "",
            "2026-11-23",
            "2026-11-23 11:34:28Z",
            " 2026-11-23T11:34:28Z",
            "2026-11-23T11:34:28",
            "2026-11-23T11:34:28+08",
            "2026-11-23T19:34:28+08:00[Asia/Shanghai]",
        ] {
            assert_eq!(parse_rfc3339_timestamp(bad), None, "should reject {bad:?}");
        }
        assert_eq!(
            format_unix_rfc3339_micros_utc(1_700_000_000).as_deref(),
            Some("2023-11-14T22:13:20.000000Z")
        );
        assert!(parse_strict_ymd_date("2026-11-17").is_some());
        assert!(parse_strict_ymd_date("2024-02-29").is_some());
        assert_eq!(parse_strict_ymd_date("2026-02-29"), None);
        assert_eq!(parse_strict_ymd_date("2026-1-7"), None);
    }
}
