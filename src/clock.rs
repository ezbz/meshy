//! Local wall-clock time, in the system's zone (the `TZ` variable, else /etc/localtime), through the C library's
//! `localtime_r`: schedules ("weekdays 07:30"), quiet windows ("08:30-16:00") and durations ("25m"). A container
//! without a zone runs on UTC; set `TZ` (for example `TZ=America/New_York`) where the daemon starts.

#[cfg(test)]
use crate::civil;

#[cfg(test)]
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;

/// Days since 1970-01-01 of a civil date (inverse of `civil`).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// 0 = Sunday .. 6 = Saturday.
pub fn weekday(days: i64) -> u32 {
    (days + 4).rem_euclid(7) as u32
}

/// UTC offset of local time at a UTC instant, in seconds. Tests use a fixed zone (US Eastern), so their
/// expectations hold on any machine.
pub fn offset(ts: i64) -> i64 {
    #[cfg(test)]
    return us_eastern(ts);
    #[cfg(not(test))]
    system_offset(ts)
}

/// The system zone's UTC offset at a UTC instant (0 if the C library can't tell).
fn system_offset(ts: i64) -> i64 {
    let t = ts as libc::time_t;
    // SAFETY: an all-zero `tm` is a valid value; localtime_r (the thread-safe variant) writes only into it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() { 0 } else { tm.tm_gmtoff as i64 }
}

/// "+05:30", "-04:00": an offset for a prompt.
pub fn fmt_offset(off: i64) -> String {
    let a = off.abs();
    format!("{}{:02}:{:02}", if off < 0 { '-' } else { '+' }, a / 3600, a % 3600 / 60)
}

/// Day number of the n-th Sunday (n >= 1) of a month.
#[cfg(test)]
fn nth_sunday(y: i64, m: u32, n: i64) -> i64 {
    let first = days_from_civil(y, m, 1);
    let to_sunday = (7 - weekday(first) as i64) % 7;
    first + to_sunday + 7 * (n - 1)
}

/// The tests' zone: US Eastern rules since 2007 (DST from the second Sunday of March 02:00 to the first Sunday of
/// November 02:00).
#[cfg(test)]
fn us_eastern(ts: i64) -> i64 {
    let (y, _, _) = civil(ts.div_euclid(DAY));
    let start = nth_sunday(y, 3, 2) * DAY + 7 * HOUR; // 02:00 EST
    let end = nth_sunday(y, 11, 1) * DAY + 6 * HOUR; // 02:00 EDT
    if ts >= start && ts < end { -4 * HOUR } else { -5 * HOUR }
}

/// Local date (days since epoch) and minute of the day.
pub fn local(ts: i64) -> (i64, u32) {
    let l = ts + offset(ts);
    (l.div_euclid(DAY), (l.rem_euclid(DAY) / 60) as u32)
}

/// The UTC instant of a local wall-clock time. A time in a spring-forward gap maps to the instant an hour later on
/// the clock; one in an autumn overlap to the earlier of the two. (Zone changes are taken to be more than a day
/// apart.)
pub fn to_utc(days: i64, minute: u32) -> i64 {
    let wall = days * DAY + minute as i64 * 60;
    let (before, after) = (offset(wall - DAY), offset(wall + DAY));
    let mut candidates = [wall - before, wall - after];
    candidates.sort();
    candidates.into_iter().find(|t| t + offset(*t) == wall).unwrap_or(wall - before)
}

/// Days of the week as a bitmask (bit 0 = Sunday).
fn parse_days(s: &str) -> Result<u8, String> {
    let names = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
    match s {
        "daily" | "every" | "all" => return Ok(0x7f),
        "weekdays" => return Ok(0b0011_1110),
        "weekends" => return Ok(0b0100_0001),
        _ => {}
    }
    let mut m = 0u8;
    for part in s.split(',') {
        let p = part.trim().to_lowercase();
        let i = names.iter().position(|n| p.starts_with(n)).ok_or_else(|| format!("unknown day {part:?}"))?;
        m |= 1 << i;
    }
    Ok(m)
}

fn parse_hhmm(s: &str) -> Result<u32, String> {
    let (h, m) = s.split_once(':').ok_or_else(|| format!("expected HH:MM, got {s:?}"))?;
    let (h, m): (u32, u32) = (h.trim().parse().map_err(|_| format!("bad hour in {s:?}"))?, m.trim().parse().map_err(|_| format!("bad minute in {s:?}"))?);
    if h > 23 || m > 59 {
        return Err(format!("bad time {s:?}"));
    }
    Ok(h * 60 + m)
}

/// A recurring local time: "weekdays 07:30", "daily 18:00", "mon,thu 09:15", or just "07:30" (daily).
#[derive(Debug, Clone, PartialEq)]
pub struct Schedule {
    pub days: u8,
    pub minute: u32,
}

impl Schedule {
    pub fn parse(spec: &str) -> Result<Schedule, String> {
        let spec = spec.trim();
        let (days, time) = match spec.rsplit_once(' ') {
            Some((d, t)) => (parse_days(d.trim())?, t),
            None => (0x7f, spec),
        };
        Ok(Schedule { days, minute: parse_hhmm(time)? })
    }

    /// The first occurrence strictly after `ts`.
    pub fn next_after(&self, ts: i64) -> i64 {
        let (today, _) = local(ts);
        for k in 0..9 {
            let d = today + k;
            if self.days & (1 << weekday(d)) != 0 {
                let t = to_utc(d, self.minute);
                if t > ts {
                    return t;
                }
            }
        }
        ts + 7 * DAY // unreachable with a non-empty day set
    }
}

/// A daily local window, "08:30-16:00", on some days.
#[derive(Debug, Clone)]
pub struct Window {
    pub days: u8,
    pub from: u32,
    pub to: u32,
}

impl Window {
    pub fn parse(range: &str, days: &str) -> Result<Window, String> {
        let (a, b) = range.split_once('-').ok_or_else(|| format!("expected HH:MM-HH:MM, got {range:?}"))?;
        Ok(Window { days: parse_days(days.trim())?, from: parse_hhmm(a)?, to: parse_hhmm(b)? })
    }

    /// When `ts` is inside the window: the instant it ends.
    pub fn end_if_inside(&self, ts: i64) -> Option<i64> {
        let (d, minute) = local(ts);
        if self.days & (1 << weekday(d)) == 0 || minute < self.from || minute >= self.to {
            return None;
        }
        Some(to_utc(d, self.to))
    }
}

/// "90s", "25m", "2h", "1d" (or a bare number of minutes) to seconds.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().map_err(|_| format!("bad duration {s:?} (examples: 90s, 25m, 2h, 1d)"))?;
    let mult = match unit.trim() {
        "s" => 1,
        "" | "m" | "min" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("bad duration unit in {s:?} (s, m, h, d)")),
    };
    Ok(n * mult)
}

/// A point in time: "2h" (that long ago), UTC seconds, "2026-12-01T09:30Z" (UTC) or "2026-12-01 09:30" (local).
pub fn parse_when(s: &str, now: u64) -> Result<u64, String> {
    let s = s.trim();
    if s.len() >= 9 && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse().map_err(|_| format!("bad time {s:?}"));
    }
    let Some((date, time)) = s.split_once(['T', ' ']) else {
        return parse_duration(s).map(|d| now.saturating_sub(d)).map_err(|_| {
            format!("bad time {s:?} (examples: 2h, 1d, 2026-12-01T09:30Z, \"2026-12-01 09:30\", UTC seconds)")
        });
    };
    let bad = || format!("bad time {s:?}");
    let num = |p: &str| p.parse::<u32>().map_err(|_| bad());
    let d: Vec<&str> = date.split('-').collect();
    let [y, m, day] = d[..] else { return Err(bad()) };
    let (y, m, day) = (num(y)? as i64, num(m)?, num(day)?);
    let days = days_from_civil(y, m, day);
    if !(1..=12).contains(&m) || !(1970..=9999).contains(&y) || crate::civil(days) != (y, m, day) {
        return Err(bad());
    }
    let (clock, utc) = (time.strip_suffix('Z').unwrap_or(time), time.ends_with('Z'));
    let (hm, sec) = match clock.matches(':').count() {
        2 => clock.rsplit_once(':').map(|(hm, sec)| (hm, num(sec))).ok_or_else(bad)?,
        _ => (clock, Ok(0)),
    };
    let (minute, sec) = (parse_hhmm(hm)?, sec?);
    if sec > 59 {
        return Err(bad());
    }
    let at = if utc { days * DAY + minute as i64 * 60 } else { to_utc(days, minute) };
    Ok((at + sec as i64) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(y: i64, m: u32, d: u32, h: i64, mi: i64) -> i64 {
        days_from_civil(y, m, d) * DAY + h * HOUR + mi * 60
    }

    #[test]
    fn civil_round_trip() {
        for days in [-1000, 0, 1, 19_000, 20_779, 30_000] {
            let (y, m, d) = civil(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(weekday(days_from_civil(2026, 11, 22)), 0, "2026-11-22 is a Sunday");
    }

    #[test]
    fn points_in_time() {
        let now = utc(2026, 12, 1, 12, 0) as u64;
        assert_eq!(parse_when("2h", now).unwrap(), now - 7200);
        assert_eq!(parse_when("1800000000", now).unwrap(), 1_800_000_000);
        assert_eq!(parse_when("2026-12-01T09:30Z", now).unwrap(), utc(2026, 12, 1, 9, 30) as u64);
        assert_eq!(parse_when("2026-12-01T09:30:15Z", now).unwrap(), utc(2026, 12, 1, 9, 30) as u64 + 15);
        assert_eq!(parse_when("2026-12-01 09:30", now).unwrap(), utc(2026, 12, 1, 14, 30) as u64, "local (EST in tests)");
        for bad in ["", "x", "2026-13-01T00:00Z", "2026-02-30T00:00Z", "2026-00-01T00:00Z", "2026-12-01T25:00Z", "2026-12-01T09:30:99Z", "T", "1969-12-31T23:00Z"] {
            assert!(parse_when(bad, now).is_err(), "{bad}");
        }
    }

    #[test]
    fn dst_switches_at_the_us_rules() {
        // 2026: DST from 2026-03-08 07:00 UTC to 2026-11-01 06:00 UTC.
        assert_eq!(us_eastern(utc(2026, 3, 8, 6, 59)), -5 * HOUR);
        assert_eq!(us_eastern(utc(2026, 3, 8, 7, 0)), -4 * HOUR);
        assert_eq!(us_eastern(utc(2026, 11, 1, 5, 59)), -4 * HOUR);
        assert_eq!(us_eastern(utc(2026, 11, 1, 6, 0)), -5 * HOUR);
        assert_eq!(us_eastern(utc(2026, 7, 1, 12, 0)), -4 * HOUR);
        assert_eq!(us_eastern(utc(2026, 1, 15, 12, 0)), -5 * HOUR);
    }

    #[test]
    fn the_system_zone_gives_a_sane_offset() {
        let o = system_offset(1_795_359_600);
        assert!(o.abs() <= 14 * HOUR && o % 900 == 0, "{o}");
        assert_eq!(fmt_offset(-4 * HOUR), "-04:00");
        assert_eq!(fmt_offset(19_800), "+05:30");
    }

    #[test]
    fn local_and_back() {
        let t = utc(2026, 11, 23, 12, 30); // Monday 07:30 EST
        let (d, minute) = local(t);
        assert_eq!(minute, 7 * 60 + 30);
        assert_eq!(to_utc(d, minute), t);
        let summer = utc(2026, 7, 6, 11, 30); // 07:30 EDT
        let (d, minute) = local(summer);
        assert_eq!(minute, 450);
        assert_eq!(to_utc(d, minute), summer);
    }

    #[test]
    fn gap_and_overlap() {
        let gap = days_from_civil(2026, 3, 8);
        assert_eq!(to_utc(gap, 2 * 60 + 30), utc(2026, 3, 8, 7, 30), "02:30 does not exist: 03:30 EDT");
        let overlap = days_from_civil(2026, 11, 1);
        assert_eq!(to_utc(overlap, 60 + 30), utc(2026, 11, 1, 5, 30), "01:30 happens twice: the first (EDT)");
    }

    #[test]
    fn schedule_next_occurrence() {
        let s = Schedule::parse("weekdays 07:30").unwrap();
        // Friday 2026-11-20 08:00 EST -> Monday 2026-11-23 07:30 EST
        assert_eq!(s.next_after(utc(2026, 11, 20, 13, 0)), utc(2026, 11, 23, 12, 30));
        // Monday 07:00 EST -> same day 07:30
        assert_eq!(s.next_after(utc(2026, 11, 23, 12, 0)), utc(2026, 11, 23, 12, 30));
        // exactly at the time -> the next day
        assert_eq!(s.next_after(utc(2026, 11, 23, 12, 30)), utc(2026, 11, 24, 12, 30));
        let d = Schedule::parse("07:30").unwrap();
        assert_eq!(d.days, 0x7f);
        let m = Schedule::parse("mon,thu 09:15").unwrap();
        assert_eq!(m.days, 0b0001_0010);
        assert!(Schedule::parse("weekdays 25:00").is_err());
        assert!(Schedule::parse("someday 07:00").is_err());
    }

    #[test]
    fn schedule_across_dst() {
        let s = Schedule::parse("daily 07:30").unwrap();
        // Saturday 2026-03-07 08:00 EST -> Sunday 2026-03-08 07:30 EDT (= 11:30 UTC)
        assert_eq!(s.next_after(utc(2026, 3, 7, 13, 0)), utc(2026, 3, 8, 11, 30));
    }

    #[test]
    fn quiet_window() {
        let w = Window::parse("08:30-16:00", "weekdays").unwrap();
        let mon_10 = utc(2026, 11, 23, 15, 0); // 10:00 EST
        assert_eq!(w.end_if_inside(mon_10), Some(utc(2026, 11, 23, 21, 0)));
        assert_eq!(w.end_if_inside(utc(2026, 11, 23, 21, 0)), None, "16:00 is outside");
        assert_eq!(w.end_if_inside(utc(2026, 11, 22, 15, 0)), None, "Sunday");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("25m").unwrap(), 1500);
        assert_eq!(parse_duration("2h").unwrap(), 7200);
        assert_eq!(parse_duration("90s").unwrap(), 90);
        assert_eq!(parse_duration("1d").unwrap(), 86_400);
        assert_eq!(parse_duration("10").unwrap(), 600);
        assert!(parse_duration("5y").is_err());
        assert!(parse_duration("m").is_err());
    }
}
