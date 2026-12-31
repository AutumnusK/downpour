//! Parser for the HTTP `Retry-After` field.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{ParseError, ParseErrorKind};

/// A parsed `Retry-After` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryAfter {
    /// A relative delay in seconds.
    Delay(Duration),
    /// An absolute UTC date from an IMF-fixdate HTTP date.
    Date(SystemTime),
}

impl RetryAfter {
    /// Computes the remaining delay relative to `now`.
    ///
    /// Relative delays are returned unchanged. Dates at or before `now` yield
    /// a zero duration. The parser never reads the system clock.
    #[cfg(test)]
    pub(crate) fn remaining_delay(self, now: SystemTime) -> Duration {
        match self {
            Self::Delay(delay) => delay,
            Self::Date(date) => date.duration_since(now).unwrap_or(Duration::ZERO),
        }
    }
}

/// Parses an RFC 9110 `Retry-After` value.
///
/// `value` must be either delay-seconds (`1*DIGIT`) or an IMF-fixdate HTTP
/// date. Obsolete HTTP date formats, surrounding whitespace, and non-ASCII
/// input are rejected.
pub(crate) fn parse_retry_after(value: &str) -> Result<RetryAfter, ParseError> {
    if value.is_empty() {
        return Err(error(ParseErrorKind::InvalidRetryAfterSyntax));
    }

    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        let seconds = parse_delay_seconds(value)?;
        return Ok(RetryAfter::Delay(Duration::from_secs(seconds)));
    }

    parse_imf_fixdate(value).map(RetryAfter::Date)
}

fn parse_delay_seconds(value: &str) -> Result<u64, ParseError> {
    let mut seconds = 0_u64;
    for byte in value.bytes() {
        if !byte.is_ascii_digit() {
            return Err(error(ParseErrorKind::InvalidRetryAfterSyntax));
        }
        let digit = u64::from(byte - b'0');
        seconds = seconds
            .checked_mul(10)
            .and_then(|seconds| seconds.checked_add(digit))
            .ok_or_else(|| error(ParseErrorKind::RetryAfterNumberOverflow))?;
    }
    Ok(seconds)
}

fn parse_imf_fixdate(value: &str) -> Result<SystemTime, ParseError> {
    if !value.is_ascii() || value.len() != 29 {
        return Err(error(ParseErrorKind::InvalidRetryAfterSyntax));
    }

    let bytes = value.as_bytes();
    if bytes[3] != b','
        || bytes[4] != b' '
        || bytes[7] != b' '
        || bytes[11] != b' '
        || bytes[16] != b' '
        || bytes[19] != b':'
        || bytes[22] != b':'
        || bytes[25] != b' '
        || bytes[26] != b'G'
        || bytes[27] != b'M'
        || bytes[28] != b'T'
    {
        return Err(error(ParseErrorKind::InvalidRetryAfterSyntax));
    }

    let weekday = parse_weekday(&bytes[0..3])
        .ok_or_else(|| error(ParseErrorKind::InvalidRetryAfterSyntax))?;
    let day = parse_fixed_digits(&bytes[5..7])
        .ok_or_else(|| error(ParseErrorKind::InvalidRetryAfterSyntax))?;
    let month =
        parse_month(&bytes[8..11]).ok_or_else(|| error(ParseErrorKind::InvalidRetryAfterSyntax))?;
    let year = parse_fixed_digits(&bytes[12..16])
        .ok_or_else(|| error(ParseErrorKind::InvalidRetryAfterSyntax))?;
    let hour = parse_fixed_digits(&bytes[17..19])
        .ok_or_else(|| error(ParseErrorKind::InvalidRetryAfterSyntax))?;
    let minute = parse_fixed_digits(&bytes[20..22])
        .ok_or_else(|| error(ParseErrorKind::InvalidRetryAfterSyntax))?;
    let second = parse_fixed_digits(&bytes[23..25])
        .ok_or_else(|| error(ParseErrorKind::InvalidRetryAfterSyntax))?;

    if year == 0 || day == 0 || day > days_in_month(year, month) {
        return Err(error(ParseErrorKind::InvalidRetryAfterDate));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(error(ParseErrorKind::InvalidRetryAfterDate));
    }

    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    let actual_weekday = (days + 3).rem_euclid(7);
    if i64::from(weekday) != actual_weekday {
        return Err(error(ParseErrorKind::InvalidRetryAfterDate));
    }

    let seconds =
        days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    let magnitude = Duration::from_secs(seconds.unsigned_abs());
    let timestamp = if seconds < 0 {
        UNIX_EPOCH.checked_sub(magnitude)
    } else {
        UNIX_EPOCH.checked_add(magnitude)
    };

    timestamp.ok_or_else(|| error(ParseErrorKind::RetryAfterDateOutOfRange))
}

fn parse_weekday(value: &[u8]) -> Option<u8> {
    match value {
        b"Mon" => Some(0),
        b"Tue" => Some(1),
        b"Wed" => Some(2),
        b"Thu" => Some(3),
        b"Fri" => Some(4),
        b"Sat" => Some(5),
        b"Sun" => Some(6),
        _ => None,
    }
}

fn parse_month(value: &[u8]) -> Option<u32> {
    match value {
        b"Jan" => Some(1),
        b"Feb" => Some(2),
        b"Mar" => Some(3),
        b"Apr" => Some(4),
        b"May" => Some(5),
        b"Jun" => Some(6),
        b"Jul" => Some(7),
        b"Aug" => Some(8),
        b"Sep" => Some(9),
        b"Oct" => Some(10),
        b"Nov" => Some(11),
        b"Dec" => Some(12),
        _ => None,
    }
}

fn parse_fixed_digits(value: &[u8]) -> Option<u32> {
    let mut parsed = 0_u32;
    for &byte in value {
        let digit = byte.checked_sub(b'0')?;
        if digit > 9 {
            return None;
        }
        parsed = parsed * 10 + u32::from(digit);
    }
    Some(parsed)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

const fn is_leap_year(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

const fn error(kind: ParseErrorKind) -> ParseError {
    ParseError::new(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_error(input: &str, expected: ParseErrorKind) {
        let error = parse_retry_after(input).unwrap_err();
        assert_eq!(error.kind(), expected, "input: {input:?}");
    }

    fn parsed_date(input: &str) -> SystemTime {
        match parse_retry_after(input).unwrap() {
            RetryAfter::Date(date) => date,
            RetryAfter::Delay(_) => panic!("expected an HTTP date for {input:?}"),
        }
    }

    #[test]
    fn parses_delay_seconds() {
        assert_eq!(
            parse_retry_after("0").unwrap(),
            RetryAfter::Delay(Duration::ZERO)
        );
        assert_eq!(
            parse_retry_after("120").unwrap(),
            RetryAfter::Delay(Duration::from_secs(120))
        );
        assert_eq!(
            parse_retry_after("00042").unwrap(),
            RetryAfter::Delay(Duration::from_secs(42))
        );
        assert_eq!(
            parse_retry_after("18446744073709551615").unwrap(),
            RetryAfter::Delay(Duration::from_secs(u64::MAX))
        );
    }

    #[test]
    fn rejects_delay_overflow_and_non_digits() {
        assert_error(
            "18446744073709551616",
            ParseErrorKind::RetryAfterNumberOverflow,
        );
        assert_error(
            "999999999999999999999999999999999999999999",
            ParseErrorKind::RetryAfterNumberOverflow,
        );

        for input in ["+5", "-1", "5.0", "5s", "5 ", " 5", "5,0", "5\t"] {
            assert_error(input, ParseErrorKind::InvalidRetryAfterSyntax);
        }
    }

    #[test]
    fn parses_imf_fixdate_boundaries() {
        assert_eq!(parsed_date("Thu, 01 Jan 1970 00:00:00 GMT"), UNIX_EPOCH);
        assert_eq!(
            parsed_date("Fri, 02 Jan 1970 00:00:00 GMT"),
            UNIX_EPOCH + Duration::from_secs(86_400)
        );
        assert_eq!(
            parsed_date("Wed, 31 Dec 1969 23:59:59 GMT"),
            UNIX_EPOCH - Duration::from_secs(1)
        );
        assert_eq!(
            parsed_date("Fri, 31 Dec 9999 23:59:59 GMT"),
            UNIX_EPOCH + Duration::from_secs(253_402_300_799)
        );
    }

    #[test]
    fn parses_rfc_example_date() {
        let date = parsed_date("Sun, 06 Nov 1994 08:49:37 GMT");
        let expected = UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(date, expected);
    }

    #[test]
    fn handles_gregorian_leap_years() {
        let leap_2000 = parsed_date("Tue, 29 Feb 2000 00:00:00 GMT");
        let march_2000 = parsed_date("Wed, 01 Mar 2000 00:00:00 GMT");
        assert_eq!(
            march_2000.duration_since(leap_2000).unwrap(),
            Duration::from_secs(86_400)
        );

        let leap_2004 = parsed_date("Sun, 29 Feb 2004 00:00:00 GMT");
        let march_2004 = parsed_date("Mon, 01 Mar 2004 00:00:00 GMT");
        assert_eq!(
            march_2004.duration_since(leap_2004).unwrap(),
            Duration::from_secs(86_400)
        );

        assert_error(
            "Wed, 29 Feb 1900 00:00:00 GMT",
            ParseErrorKind::InvalidRetryAfterDate,
        );
        assert_error(
            "Mon, 29 Feb 2100 00:00:00 GMT",
            ParseErrorKind::InvalidRetryAfterDate,
        );
    }

    #[test]
    fn rejects_invalid_calendar_dates_and_times() {
        for input in [
            "Mon, 00 Jan 2024 00:00:00 GMT",
            "Sun, 31 Apr 2024 00:00:00 GMT",
            "Wed, 01 Jan 0000 00:00:00 GMT",
            "Tue, 01 Jan 2024 24:00:00 GMT",
            "Tue, 01 Jan 2024 23:60:00 GMT",
            "Tue, 01 Jan 2024 23:59:60 GMT",
        ] {
            assert_error(input, ParseErrorKind::InvalidRetryAfterDate);
        }
    }

    #[test]
    fn rejects_mismatched_weekday() {
        assert_error(
            "Mon, 06 Nov 1994 08:49:37 GMT",
            ParseErrorKind::InvalidRetryAfterDate,
        );
    }

    #[test]
    fn rejects_bad_date_syntax_and_obsolete_formats() {
        for input in [
            "",
            "Sun, 06 Nov 1994 08:49:37 GMT ",
            "Sun, 06 Nov 1994  08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "sun, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 gmt",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 6 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 94 08:49:37 GMT",
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "Sün, 06 Nov 1994 08:49:37 GMT",
        ] {
            assert_error(input, ParseErrorKind::InvalidRetryAfterSyntax);
        }
    }

    #[test]
    fn computes_remaining_delay_without_reading_the_clock() {
        assert_eq!(
            RetryAfter::Delay(Duration::from_secs(9)).remaining_delay(UNIX_EPOCH),
            Duration::from_secs(9)
        );

        let date = parsed_date("Thu, 01 Jan 1970 00:00:10 GMT");
        assert_eq!(
            RetryAfter::Date(date).remaining_delay(UNIX_EPOCH + Duration::from_secs(3)),
            Duration::from_secs(7)
        );
        assert_eq!(
            RetryAfter::Date(date).remaining_delay(UNIX_EPOCH + Duration::from_secs(10)),
            Duration::ZERO
        );
        assert_eq!(
            RetryAfter::Date(date).remaining_delay(UNIX_EPOCH + Duration::from_secs(20)),
            Duration::ZERO
        );
    }
}
