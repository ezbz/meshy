//! Pulses and the outside watcher. A pulse says "this ran at <last>, and should again within <every>":
//! `meshy pulse <name> --every 10m` from a watch script, `worker` from the daemon. `ping` replies carry them,
//! and a peer's watcher alerts when a pulse is late or failed, or the peer is unreachable: a dead workspace is
//! reported by a live one.

use crate::{state_dir, store};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Pulse {
    pub last: u64,
    /// Expected interval in seconds; 0 = not watched for lateness (only for failure).
    #[serde(default)]
    pub every: u64,
    #[serde(default = "crate::yes")]
    pub ok: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Deserialize, Clone)]
pub struct Cfg {
    #[serde(default = "crate::yes")]
    pub enabled: bool,
    /// Peers to watch; empty = every listening peer.
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default = "default_down_after")]
    pub down_after_secs: u64,
}
impl Default for Cfg {
    fn default() -> Self {
        Cfg { enabled: true, peers: vec![], down_after_secs: default_down_after() }
    }
}
fn default_down_after() -> u64 {
    600
}

fn path() -> std::path::PathBuf {
    state_dir().join("pulses.json")
}

pub fn record(name: &str, every: u64, ok: bool, note: &str, t: u64) -> Result<(), String> {
    let _l = store::lock(&state_dir().join("pulses.lock"))?;
    let mut m: BTreeMap<String, Pulse> = store::read_json(&path()).unwrap_or_default();
    m.insert(name.into(), Pulse { last: t, every, ok, note: crate::clip(note, 300) });
    store::write_json(&path(), &m)
}

pub fn all() -> BTreeMap<String, Pulse> {
    store::read_json(&path()).unwrap_or_default()
}

/// The most pulses taken from one peer's ping reply.
const MAX_PEER_PULSES: usize = 32;

/// A peer's pulses from its ping reply. The peer decides what it sends, so this is bounded: at most 32 pulses (in
/// name order), names clipped to 64 characters and notes to 200. A pulse that can't be read is left out alone.
pub fn from_reply(v: &serde_json::Value) -> BTreeMap<String, Pulse> {
    v.as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, p)| {
            let mut p: Pulse = serde_json::from_value(p.clone()).ok()?;
            p.note = crate::clip(&p.note, 200);
            Some((crate::clip(name, 64), p))
        })
        .take(MAX_PEER_PULSES)
        .collect()
}

/// Late: no beat within `every` plus half of it (at least 60 s) of grace.
pub fn late(p: &Pulse, t: u64) -> bool {
    p.every > 0 && t > p.last + p.every + (p.every / 2).max(60)
}

#[derive(Debug, PartialEq)]
pub struct Alert {
    pub key: String,
    /// peer-down, pulse-late, pulse-failed, or recovered.
    pub kind: &'static str,
    pub text: String,
}

/// What a watcher remembers between checks.
#[derive(Default)]
pub struct Watcher {
    down_since: HashMap<String, u64>,
    /// Open problems: key -> when it was last reported.
    alerted: HashMap<String, u64>,
}

impl Watcher {
    /// One check of one peer: its ping reply's pulses, or the error. A problem is returned when it starts and again
    /// every `realert` seconds while it lasts; its recovery once.
    pub fn check(&mut self, peer: &str, ping: Result<&BTreeMap<String, Pulse>, String>, t: u64, down_after: u64, realert: u64) -> Vec<Alert> {
        let down = ping.is_err();
        let mut bad = Vec::new();
        match ping {
            Err(e) => {
                let since = *self.down_since.entry(peer.to_string()).or_insert(t);
                if t.saturating_sub(since) >= down_after {
                    bad.push(Alert { key: format!("down:{peer}"), kind: "peer-down", text: format!("{peer} unreachable for {} min: {}", (t - since) / 60, crate::clip(&e, 200)) });
                }
            }
            Ok(pulses) => {
                self.down_since.remove(peer);
                for (name, p) in pulses {
                    let key = format!("pulse:{peer}:{name}");
                    if !p.ok {
                        bad.push(Alert { key, kind: "pulse-failed", text: format!("{peer}: {name} reported a failure at {}: {}", crate::iso(p.last), p.note) });
                    } else if late(p, t) {
                        bad.push(Alert { key, kind: "pulse-late", text: format!("{peer}: {name} silent since {} (expected every {} min)", crate::iso(p.last), p.every / 60) });
                    }
                }
            }
        }
        // Recovered: an open problem of this peer that is no longer one. While the peer is down its pulses are
        // unknown, so their problems stay open.
        let pulse_prefix = format!("pulse:{peer}:");
        let mut gone: Vec<String> = self
            .alerted
            .keys()
            .filter(|k| (**k == format!("down:{peer}") || k.starts_with(&pulse_prefix)) && !bad.iter().any(|b| b.key == **k) && !(down && k.starts_with(&pulse_prefix)))
            .cloned()
            .collect();
        gone.sort();
        let mut out: Vec<Alert> = gone
            .into_iter()
            .map(|k| {
                self.alerted.remove(&k);
                Alert { text: format!("{} is fine again", k.replace(':', " ")), key: k, kind: "recovered" }
            })
            .collect();
        for a in bad {
            if self.alerted.get(&a.key).is_none_or(|last| t >= last + realert) {
                self.alerted.insert(a.key.clone(), t);
                out.push(a);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H12: u64 = 12 * 3600;

    fn p(last: u64, every: u64, ok: bool) -> Pulse {
        Pulse { last, every, ok, note: "n".into() }
    }

    #[test]
    fn lateness_has_grace() {
        assert!(!late(&p(1000, 600, true), 1000 + 600 + 300));
        assert!(late(&p(1000, 600, true), 1000 + 600 + 301));
        assert!(!late(&p(1000, 60, true), 1000 + 60 + 60), "at least 60 s grace");
        assert!(!late(&p(0, 0, true), 99_999), "every = 0 is never late");
    }

    #[test]
    fn watcher_alerts_once_repeats_after_the_interval_and_recovers() {
        let mut w = Watcher::default();
        let mut m = BTreeMap::new();
        m.insert("watch_ecs".to_string(), p(1000, 600, true));
        assert!(w.check("dash", Ok(&m), 1500, 600, H12).is_empty());
        let a = w.check("dash", Ok(&m), 2000, 600, H12);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].key.as_str(), a[0].kind), ("pulse:dash:watch_ecs", "pulse-late"));
        assert!(w.check("dash", Ok(&m), 2100, 600, H12).is_empty(), "not every minute while it lasts");
        assert_eq!(w.check("dash", Ok(&m), 2000 + H12, 600, H12).len(), 1, "again after the interval");
        // the peer goes down: the pulse's problem stays open (its state is unknown), no recovery is claimed
        assert!(w.check("dash", Err("refused".into()), 2000 + H12 + 60, 600, H12).is_empty());
        m.insert("watch_ecs".to_string(), p(2000 + H12 + 100, 600, true));
        let r = w.check("dash", Ok(&m), 2000 + H12 + 120, 600, H12);
        assert_eq!(r, vec![Alert { key: "pulse:dash:watch_ecs".into(), kind: "recovered", text: "pulse dash watch_ecs is fine again".into() }]);
        assert!(w.check("dash", Ok(&m), 2000 + H12 + 180, 600, H12).is_empty());
        m.insert("worker".to_string(), p(2300, 0, false));
        assert_eq!(w.check("dash", Ok(&m), 2000 + H12 + 240, 600, H12)[0].kind, "pulse-failed");
    }

    #[test]
    fn watcher_reports_a_peer_down_after_the_grace() {
        let mut w = Watcher::default();
        assert!(w.check("infra", Err("refused".into()), 100, 600, H12).is_empty());
        assert!(w.check("infra", Err("refused".into()), 600, 600, H12).is_empty());
        let a = w.check("infra", Err("refused".into()), 700, 600, H12);
        assert_eq!((a[0].key.as_str(), a[0].kind), ("down:infra", "peer-down"));
        assert!(w.check("infra", Err("refused".into()), 760, 600, H12).is_empty());
        let m = BTreeMap::new();
        let r = w.check("infra", Ok(&m), 800, 600, H12);
        assert_eq!((r[0].key.as_str(), r[0].kind), ("down:infra", "recovered"));
        // a peer whose name starts the same is a different peer
        let mut late = BTreeMap::new();
        late.insert("x".to_string(), p(0, 60, true));
        assert_eq!(w.check("infra", Ok(&late), 900, 600, H12).len(), 1);
        assert!(w.check("infr", Ok(&m), 900, 600, H12).is_empty());
        assert!(w.check("infra", Ok(&m), 950, 600, H12)[0].kind == "recovered", "infra's own alert was still open");
    }
}
