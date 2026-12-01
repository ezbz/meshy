//! Timers: follow-ups (a deadline set mid-task: "check in 2 h whether dashboard answered") and schedules
//! ("weekdays 07:30", local time). They live in `timers.json`; a scheduler thread turns each due one into an
//! inbox event. A timer never starts a run itself.

use crate::clock::Schedule;
use crate::{new_id, state_dir, store};
use serde::{Deserialize, Serialize};

pub const MIN_SECS: u64 = 60;
pub const MAX_SECS: u64 = 30 * 86_400;
pub const MAX_PER_THREAD: usize = 20;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Timer {
    pub id: String,
    pub thread: String,
    pub text: String,
    /// Next firing (UTC seconds).
    pub due: u64,
    /// A schedule spec; empty for a one-shot follow-up.
    #[serde(default)]
    pub every: String,
    /// "cli" (you or a chat set it: it also shows in the chat inbox) or "worker".
    pub by: String,
}

fn path() -> std::path::PathBuf {
    state_dir().join("timers.json")
}
fn lock() -> Result<store::Lock, String> {
    store::lock(&state_dir().join("timers.lock"))
}

pub fn list() -> Vec<Timer> {
    let mut v: Vec<Timer> = store::read_json(&path()).unwrap_or_default();
    v.sort_by_key(|t| t.due);
    v
}

/// A follow-up `in_secs` from `t`.
pub fn add_followup(thread: &str, text: &str, in_secs: u64, by: &str, t: u64) -> Result<Timer, String> {
    add_followup_once(&new_id(), thread, text, in_secs, by, t)
}

/// The same with the caller's id: a timer that is already there is returned as it is.
pub fn add_followup_once(id: &str, thread: &str, text: &str, in_secs: u64, by: &str, t: u64) -> Result<Timer, String> {
    if !(MIN_SECS..=MAX_SECS).contains(&in_secs) {
        return Err(format!("a follow-up must be between 1 minute and 30 days away (got {in_secs}s)"));
    }
    add(Timer { id: id.into(), thread: thread.into(), text: crate::clip(text, 1000), due: t + in_secs, every: String::new(), by: by.into() })
}

pub fn add_schedule(thread: &str, text: &str, spec: &str, by: &str, t: u64) -> Result<Timer, String> {
    let s = Schedule::parse(spec)?;
    add(Timer { id: new_id(), thread: thread.into(), text: crate::clip(text, 1000), due: s.next_after(t as i64) as u64, every: spec.trim().into(), by: by.into() })
}

fn add(mut timer: Timer) -> Result<Timer, String> {
    let _l = lock()?;
    let mut v = list();
    if let Some(x) = v.iter().find(|x| x.id == timer.id) {
        return Ok(x.clone());
    }
    if v.iter().filter(|x| x.thread == timer.thread).count() >= MAX_PER_THREAD {
        return Err(format!("thread {:?} already has {MAX_PER_THREAD} timers", timer.thread));
    }
    if timer.thread.is_empty() {
        timer.thread = format!("timer:{}", &timer.id[..8]);
    }
    v.push(timer.clone());
    store::write_json(&path(), &v)?;
    Ok(timer)
}

pub fn remove(id: &str) -> Result<bool, String> {
    let _l = lock()?;
    let mut v = list();
    let n = v.len();
    v.retain(|t| id.is_empty() || !t.id.starts_with(id));
    store::write_json(&path(), &v)?;
    Ok(v.len() < n)
}

/// Fire the timers due at `t`: each is handed to `fire` first, and only then removed (a follow-up) or moved to its
/// next occurrence (a schedule). One that could not be handed over stays and is tried again. A crash in between fires
/// it again, with the same `due`: the receiver (an event or inbox file named after both) takes it once.
pub fn fire_due(t: u64, mut fire: impl FnMut(&Timer) -> Result<(), String>) {
    let Ok(_l) = lock() else { return };
    let mut v = list();
    let mut changed = false;
    v.retain_mut(|x| {
        if x.due > t {
            return true;
        }
        if let Err(e) = fire(x) {
            crate::log(&format!("timer {}: {e}; trying again", x.id));
            return true;
        }
        changed = true;
        // A follow-up has no schedule (an empty spec does not parse): it goes.
        match Schedule::parse(&x.every) {
            Ok(s) => {
                x.due = s.next_after(t as i64) as u64;
                true
            }
            Err(_) => false,
        }
    });
    if changed {
        if let Err(e) = store::write_json(&path(), &v) {
            crate::log(&format!("timers: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take_due(t: u64) -> Vec<Timer> {
        let mut v = vec![];
        fire_due(t, |x| {
            v.push(x.clone());
            Ok(())
        });
        v
    }

    #[test]
    fn a_timer_stays_until_it_was_handed_over() {
        let d = crate::tests_support::tmp("timers-keep");
        let f = add_followup("t", "check", 60, "worker", 1000).unwrap();
        fire_due(2000, |_| Err("no space".into()));
        assert_eq!(list(), std::slice::from_ref(&f), "a failed hand-over keeps it");
        // a crash while firing: the file still has it, with the same due
        let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fire_due(2000, |_| panic!("crash"))));
        assert!(crash.is_err());
        assert_eq!(take_due(2000), [f]);
        assert!(list().is_empty());
        let again = add_followup_once("same", "t", "x", 60, "worker", 1000).unwrap();
        assert_eq!(add_followup_once("same", "t", "x", 60, "worker", 5000).unwrap(), again, "an id is added once");
        assert_eq!(list().len(), 1);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn followups_fire_once_and_schedules_repeat() {
        let d = crate::tests_support::tmp("timers");
        let mon_0700 = 1_795_435_200u64; // 2026-11-23 07:00 EST
        let f = add_followup("ISSUE-1 x", "check", 25 * 60, "worker", mon_0700).unwrap();
        let s = add_schedule("", "morning", "weekdays 07:30", "cli", mon_0700).unwrap();
        assert!(s.thread.starts_with("timer:"));
        assert_eq!(s.due, mon_0700 + 1800);
        assert!(add_followup("t", "x", 10, "cli", mon_0700).is_err(), "under a minute");
        assert!(take_due(mon_0700 + 60).is_empty());
        let due = take_due(mon_0700 + 1800);
        assert_eq!(due.len(), 2);
        assert!(due.iter().any(|t| t.id == f.id));
        let left = list();
        assert_eq!(left.len(), 1, "the follow-up is gone, the schedule stays");
        assert_eq!(left[0].due, mon_0700 + 1800 + 86_400, "next weekday 07:30");
        assert!(take_due(mon_0700 + 1801).is_empty(), "fires once");
        assert!(remove(&s.id[..6]).unwrap());
        assert!(list().is_empty());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn at_most_20_per_thread() {
        let d = crate::tests_support::tmp("timers-cap");
        for _ in 0..MAX_PER_THREAD {
            add_followup("t", "x", 120, "worker", 1000).unwrap();
        }
        assert!(add_followup("t", "x", 120, "worker", 1000).is_err());
        assert!(add_followup("other", "x", 120, "worker", 1000).is_ok());
        let _ = std::fs::remove_dir_all(d);
    }
}
