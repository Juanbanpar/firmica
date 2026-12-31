//! Pure-Rust ISO-8601 / XML Schema `xs:dateTime` UTC and offset timestamp helpers.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Return the current wall-clock [`SystemTime`] safely across native and `wasm32` targets.
///
/// On `wasm32-unknown-unknown`, `std::time::SystemTime::now()` panics at runtime; this
/// helper reads `js_sys::Date::now()` instead. Callers requiring deterministic or trusted
/// time should still pass an explicit [`SystemTime`] into `*_at` / policy parameters.
#[cfg(not(target_arch = "wasm32"))]
pub fn current_time() -> SystemTime {
    SystemTime::now()
}

/// Return the current wall-clock [`SystemTime`] via `Date.now()` on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub fn current_time() -> SystemTime {
    let millis = js_sys::Date::now();
    if millis.is_finite() && millis >= 0.0 {
        UNIX_EPOCH + Duration::from_millis(millis as u64)
    } else {
        UNIX_EPOCH
    }
}

/// Parse an RFC 3339 / XML Schema `xs:dateTime` string into a [`SystemTime`].
///
/// Accepts `YYYY-MM-DDTHH:MM:SS` with optional fractional seconds (`.fff...`) and
/// a required timezone specifier (`Z`, `z`, `+HH:MM`, or `-HH:MM`). Years before
/// 1970 or outside valid calendar ranges return `None`.
pub fn parse_iso8601_time(input: &str) -> Option<SystemTime> {
    let s = input.trim();
    if s.len() < 20 || s.len() > 64 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }

    let year: i32 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;

    if year < 1970 || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day < 1 || day > max_day || hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return None;
        }
        rest = &after_dot[frac_len..];
    }

    let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign: i64 = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let tz_h: i64 = rest[1..3].parse().ok()?;
        let tz_m: i64 = rest[4..6].parse().ok()?;
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day)?;
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?;
    let utc_secs = local_secs.checked_sub(tz_offset_secs)?;
    if utc_secs < 0 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::from_secs(utc_secs as u64))
}

/// Format a [`SystemTime`] (at or after 1970-01-01T00:00:00Z) as ISO-8601 UTC
/// (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_iso8601_time(time: SystemTime) -> String {
    match der::DateTime::from_system_time(time) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minutes(),
            dt.seconds()
        ),
        Err(_) => String::new(),
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    Some(match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return None,
    })
}

/// Howard Hinnant's `days_from_civil` algorithm returning days since 1970-01-01.
fn days_from_civil(year: i32, month: u32, day: u32) -> Option<i64> {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days >= 0).then_some(days)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utc_offsets_fractional_and_leap_days() {
        assert_eq!(parse_iso8601_time("1970-01-01T00:00:00Z"), Some(UNIX_EPOCH));

        let t_utc = parse_iso8601_time("2026-07-01T10:30:00Z").unwrap();
        let t_offset = parse_iso8601_time("2026-07-01T12:30:00+02:00").unwrap();
        let t_frac = parse_iso8601_time("2026-07-01T10:30:00.987Z").unwrap();
        assert_eq!(t_utc, t_offset);
        assert_eq!(t_utc, t_frac);
        assert_eq!(format_iso8601_time(t_utc), "2026-07-01T10:30:00Z");

        assert!(parse_iso8601_time("2024-02-29T23:59:59Z").is_some());
        assert!(parse_iso8601_time("2025-02-29T00:00:00Z").is_none());
        assert!(parse_iso8601_time("2026-07-01T10:30:00").is_none());
        assert!(parse_iso8601_time("2026-13-01T00:00:00Z").is_none());
    }
}
