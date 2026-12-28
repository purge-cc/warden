//! [`Schedule`] — time-window profile override for a device or group.
//!
//! Schedules override the underlying device/group/subnet resolution for
//! the duration of their active window (resolver level 2).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::id::Id;

/// What kind of entity the schedule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleTargetType {
    Device,
    Group,
}

/// ```toml
/// [[schedules]]
/// id = "kids-night"
/// display_name = "Kids: night lockdown"
/// target_type = "group"
/// target_id = "kids"
/// profile = "kids-night"
/// days = ["all"]
/// hours = "21:00-07:00"
/// expires_at = "2026-12-31T23:59:59Z"
/// ```
///
/// `days` accepts the same vocabulary as the legacy schedule engine:
/// `all` / `weekdays` / `weekends` or a list of abbreviations
/// (`mon`, `tue`, …). `hours` is `HH:MM-HH:MM` with midnight wrap
/// (`22:00-06:00` spans two calendar days). Both fields are validated
/// semantically in [`super::validator`].
///
/// `expires_at` is optional. When set, the schedule stops matching after
/// that instant (`ParsedSchedule::is_active` checks expiry first), so an
/// expired row on disk is inert. The validator WARNs on — never refuses —
/// an already-expired entry: refusing would brick boot/reload/CLI for a
/// row that no longer does anything. Nothing prunes expired rows on a
/// timer: the daemon's 60-second schedule tick only refreshes the
/// schedules. `warden device quiet` prunes them before it adds its own,
/// and `warden schedule remove <id>` drops one on demand.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub id: Id,
    pub display_name: String,
    pub target_type: ScheduleTargetType,
    pub target_id: Id,
    /// Profile to overlay during the active window.
    pub profile: Id,
    pub days: Vec<String>,
    pub hours: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

/// Parse a nonempty day set with Monday in bit 0 and Sunday in bit 6.
pub(crate) fn parse_days(specs: &[String]) -> Option<u8> {
    let mut mask: u8 = 0;
    for spec in specs {
        match spec.to_ascii_lowercase().as_str() {
            "mon" => mask |= 1 << 0,
            "tue" => mask |= 1 << 1,
            "wed" => mask |= 1 << 2,
            "thu" => mask |= 1 << 3,
            "fri" => mask |= 1 << 4,
            "sat" => mask |= 1 << 5,
            "sun" => mask |= 1 << 6,
            "weekdays" => mask |= 0b0011111,
            "weekends" => mask |= 0b1100000,
            "all" => mask |= 0b1111111,
            _ => return None,
        }
    }
    if mask == 0 {
        return None;
    }
    Some(mask)
}

/// Return the start and end hour and minute, allowing windows across midnight.
pub(crate) fn parse_hours(hours: &str) -> Option<(u8, u8, u8, u8)> {
    let (a, b) = hours.split_once('-')?;
    let (sh, sm) = parse_time(a)?;
    let (eh, em) = parse_time(b)?;
    Some((sh, sm, eh, em))
}

fn parse_time(s: &str) -> Option<(u8, u8)> {
    let (h, m) = s.trim().split_once(':')?;
    let h: u8 = h.parse().ok()?;
    let m: u8 = m.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some((h, m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_parser_contract() {
        for (hours, expected) in [
            ("24:00-10:00", None),
            ("09:00-23:60", None),
            ("00:00-23:59", Some((0, 0, 23, 59))),
            ("09:00-10:00-11:00", None),
            ("9:0:0-10:00", None),
            ("+9:00-10:00", Some((9, 0, 10, 0))),
            (" 09:00 - 10:00 ", Some((9, 0, 10, 0))),
            ("09 : 00-10:00", None),
            ("22:00-06:00", Some((22, 0, 6, 0))),
        ] {
            assert_eq!(parse_hours(hours), expected, "{hours:?}");
        }

        for (days, expected) in [
            (&["mOn", "FrI"][..], Some(0b0010001)),
            (&["weekdays"], Some(0b0011111)),
            (&["weekends"], Some(0b1100000)),
            (&["all"], Some(0b1111111)),
            (&["mon", "unknown"], None),
            (&[], None),
        ] {
            let specs: Vec<String> = days.iter().map(|day| day.to_string()).collect();
            assert_eq!(parse_days(&specs), expected, "{days:?}");
        }
    }

    #[test]
    fn minimal_schedule_deserialises() {
        let toml_src = r#"
id = "kids-night"
display_name = "Kids night"
target_type = "group"
target_id = "kids"
profile = "kids-night"
days = ["all"]
hours = "21:00-07:00"
"#;
        let s: Schedule = toml::from_str(toml_src).unwrap();
        assert_eq!(s.id.as_str(), "kids-night");
        assert_eq!(s.target_type, ScheduleTargetType::Group);
        assert_eq!(s.target_id.as_str(), "kids");
        assert_eq!(s.days, vec!["all"]);
        assert_eq!(s.hours, "21:00-07:00");
        assert!(s.expires_at.is_none());
    }

    #[test]
    fn device_target_parses() {
        let s: Schedule = toml::from_str(
            r#"
id = "focus"
display_name = "Focus mode"
target_type = "device"
target_id = "edo-laptop"
profile = "focus-only"
days = ["weekdays"]
hours = "09:00-12:00"
"#,
        )
        .unwrap();
        assert_eq!(s.target_type, ScheduleTargetType::Device);
    }

    #[test]
    fn expires_at_parses_rfc3339() {
        let s: Schedule = toml::from_str(
            r#"
id = "holiday"
display_name = "Holiday"
target_type = "group"
target_id = "kids"
profile = "kids-holiday"
days = ["all"]
hours = "00:00-23:59"
expires_at = "2026-12-31T23:59:59Z"
"#,
        )
        .unwrap();
        assert!(s.expires_at.is_some());
    }

    #[test]
    fn unknown_field_rejected() {
        let err = toml::from_str::<Schedule>(
            r#"
id = "x"
display_name = "x"
target_type = "group"
target_id = "k"
profile = "k"
days = ["all"]
hours = "00:00-23:59"
bogus = 1
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn unknown_target_type_rejected() {
        let err = toml::from_str::<Schedule>(
            r#"
id = "x"
display_name = "x"
target_type = "panel"
target_id = "k"
profile = "k"
days = ["all"]
hours = "00:00-23:59"
"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown variant"));
    }
}
