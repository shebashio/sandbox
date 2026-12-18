//! UTC timestamps without a date-time dependency.

use std::time::{SystemTime, UNIX_EPOCH};

/// Now as RFC 3339 UTC with milliseconds: `2026-12-16T10:31:32.876Z`.
pub fn now_rfc3339() -> String {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_millis(since.as_millis() as i64)
}

/// Unix milliseconds as RFC 3339 UTC with milliseconds, as
/// [`now_rfc3339`] writes them.
pub fn format_millis(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        ms.rem_euclid(1000)
    )
}

/// Parses the timestamps this module writes (`2026-12-16T10:31:32.876Z`)
/// back into Unix milliseconds. Also takes whole seconds and other
/// fraction lengths; anything else, offsets included, is `None`.
pub fn parse_millis(s: &str) -> Option<i64> {
    let (date, time) = s.strip_suffix('Z')?.split_once('T')?;
    let mut d = date.splitn(3, '-');
    let (y, m, day) = (
        digits(d.next(), 4)?,
        digits(d.next(), 2)?,
        digits(d.next(), 2)?,
    );
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut t = hms.splitn(3, ':');
    let (h, min, sec) = (
        digits(t.next(), 2)?,
        digits(t.next(), 2)?,
        digits(t.next(), 2)?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) || h > 23 || min > 59 || sec > 60 {
        return None;
    }
    let ms = match frac.len() {
        0 if !time.contains('.') => 0,
        1..=9 if frac.bytes().all(|b| b.is_ascii_digit()) => {
            format!("{frac:0<3}")[..3].parse::<i64>().ok()?
        }
        _ => return None,
    };
    let days = days_from_civil(y, m, day);
    Some((days * 86_400 + h * 3600 + min * 60 + sec) * 1000 + ms)
}

/// Exactly `len` ASCII digits as a number.
fn digits(part: Option<&str>, len: usize) -> Option<i64> {
    let part = part?;
    if part.len() != len || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

/// A proleptic Gregorian date to days since 1970-01-01, after Howard
/// Hinnant's `days_from_civil`.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Days since 1970-01-01 to a proleptic Gregorian (year, month, day), after
/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_instants() {
        assert_eq!(format_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_millis(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(format_millis(1_797_330_692_876), "2026-12-15T10:31:32.876Z");
        assert_eq!(format_millis(4_107_542_399_999), "2100-02-28T23:59:59.999Z");
    }

    #[test]
    fn parses_what_it_formats() {
        for ms in [
            0,
            951_782_400_000,
            1_797_330_692_876,
            4_107_542_399_999,
            -86_400_001,
        ] {
            assert_eq!(parse_millis(&format_millis(ms)), Some(ms), "{ms}");
        }
        assert_eq!(
            parse_millis("2026-12-15T10:31:32Z"),
            Some(1_797_330_692_000)
        );
        assert_eq!(
            parse_millis("2026-12-15T10:31:32.8Z"),
            Some(1_797_330_692_800)
        );
        assert_eq!(
            parse_millis("2026-12-15T10:31:32.876543Z"),
            Some(1_797_330_692_876)
        );
    }

    #[test]
    fn refuses_what_it_does_not_write() {
        for bad in [
            "",
            "2026-12-15",
            "2026-12-15T10:31:32",
            "2026-12-15T10:31:32+01:00",
            "2026-13-15T10:31:32Z",
            "2026-12-15T24:00:00Z",
            "2026-12-15T10:31:32.Z",
            "2026-12-15T10:31:32.x1Z",
            "26-12-15T10:31:32Z",
            "+026-12-15T10:31:32Z",
        ] {
            assert_eq!(parse_millis(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn now_looks_like_rfc3339() {
        let s = now_rfc3339();
        assert_eq!(s.len(), 24);
        assert!(s.ends_with('Z') && s.as_bytes()[10] == b'T');
    }
}
