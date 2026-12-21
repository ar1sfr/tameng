//! A calendar date without time or time zone.

use std::fmt;

use crate::ValidationError;

/// A calendar date, e.g. the day a CVE was added to CISA KEV.
///
/// The fields are private, so every `Date` is a real date: `new` and
/// `parse_iso` reject 2025-02-30. Deriving `Ord` is correct here because the
/// fields are declared from most to least significant (year, month, day).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

impl Date {
    /// Creates a date, or fails if it does not exist in the calendar.
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self, ValidationError> {
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return Err(ValidationError::Date);
        }
        if day == 0 || day > days_in_month(year, month) {
            return Err(ValidationError::Date);
        }
        Ok(Self { year, month, day })
    }

    /// Parses `YYYY-MM-DD`, the format used by CISA KEV and EPSS.
    pub fn parse_iso(text: &str) -> Result<Self, ValidationError> {
        let bytes = text.as_bytes();
        let shape_ok = bytes.len() == 10
            && bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
        if !shape_ok {
            return Err(ValidationError::Date);
        }
        let number = |range: std::ops::Range<usize>| -> Result<u16, ValidationError> {
            text.get(range)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or(ValidationError::Date)
        };
        let month = u8::try_from(number(5..7)?).map_err(|_| ValidationError::Date)?;
        let day = u8::try_from(number(8..10)?).map_err(|_| ValidationError::Date)?;
        Self::new(number(0..4)?, month, day)
    }

    /// The year.
    pub const fn year(&self) -> u16 {
        self.year
    }

    /// The month, 1–12.
    pub const fn month(&self) -> u8 {
        self.month
    }

    /// The day of the month, 1–31.
    pub const fn day(&self) -> u8 {
        self.day
    }
}

/// A validated date contains only digits and dashes, so displaying it is safe.
impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        2 if is_leap_year(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_real_dates() {
        assert!(Date::new(2024, 2, 29).is_ok()); // leap year
        assert_eq!(
            Date::parse_iso("2021-12-10").unwrap().to_string(),
            "2021-12-10"
        );
    }

    #[test]
    fn rejects_impossible_dates() {
        for bad in [
            "2025-02-29",
            "1900-02-29",
            "2025-13-01",
            "2025-04-31",
            "2025-00-10",
        ] {
            assert_eq!(Date::parse_iso(bad), Err(ValidationError::Date), "{bad}");
        }
    }

    #[test]
    fn rejects_malformed_text() {
        for bad in [
            "",
            "2025-1-01",
            "2025/01/01",
            "２０２５-01-01",
            "2025-01-01T00:00",
            "+025-01-01",
        ] {
            assert_eq!(Date::parse_iso(bad), Err(ValidationError::Date), "{bad}");
        }
    }

    #[test]
    fn orders_chronologically() {
        let a = Date::parse_iso("2024-12-31").unwrap();
        let b = Date::parse_iso("2025-01-01").unwrap();
        assert!(a < b);
    }
}
